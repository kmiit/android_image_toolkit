use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

use anyhow::{Context, Result, ensure};
use fs_core::FileDevice;
use fs_erofs::{
    Filesystem,
    mkfs::{self, BuildOptions, Compression, Content, Node, NodeMeta, XattrSpec},
    superblock::{EROFS_FEATURE_COMPAT_SB_CHKSUM, EROFS_SUPER_OFFSET, offsets},
};
use rayon::prelude::*;

use crate::files;

use super::{
    metadata_policy::ExportOptions,
    workspace::{
        self, BLOCK, CHAR, DIR, Entry, FILE_BUFFER_SIZE, FileJob, Image, LINK, PackMetadata, REG,
        Stat, Tree, Volume,
    },
};

#[derive(clap::Subcommand)]
pub enum Command {
    /// Extract a raw EROFS image and its filesystem metadata
    Unpack {
        image: PathBuf,
        workspace: PathBuf,
        /// Use files for symlink targets and record hardlink groups in metadata
        #[arg(long)]
        portable: bool,
        /// Limit the number of workers extracting files
        #[arg(long)]
        threads: Option<NonZeroUsize>,
        #[command(flatten)]
        metadata: ExportOptions,
    },
    /// Build a raw EROFS image from an unpacked workspace
    Pack {
        workspace: PathBuf,
        image: PathBuf,
        /// Compress file data using LZ4HC
        #[arg(long)]
        lz4hc: bool,
        #[command(flatten)]
        metadata: PackMetadata,
    },
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Unpack {
            image,
            workspace,
            portable,
            threads,
            metadata,
        } => unpack(
            &image,
            &workspace,
            portable,
            metadata.mount_point()?,
            threads,
        ),
        Command::Pack {
            workspace,
            image,
            lz4hc,
            metadata,
        } => pack(&workspace, &image, lz4hc, &metadata),
    }
}

fn open(path: &Path) -> Result<Filesystem> {
    Filesystem::open(open_device(path)?).context("open EROFS image")
}

fn open_device(path: &Path) -> Result<Arc<FileDevice>> {
    ensure!(
        path.metadata()?.is_file(),
        "EROFS input must be a regular raw image file"
    );
    Ok(Arc::new(FileDevice::open(path)?))
}

pub fn unpack(
    path: &Path,
    workspace: &Path,
    portable: bool,
    mount_point: String,
    threads: Option<NonZeroUsize>,
) -> Result<()> {
    unpack_workspace(path, workspace, portable, mount_point, threads, false)
}

#[cfg(feature = "dump")]
pub(crate) fn dump(
    path: &Path,
    workspace: &Path,
    portable: bool,
    threads: Option<NonZeroUsize>,
) -> Result<()> {
    unpack_workspace(path, workspace, portable, "/".into(), threads, true)
}

fn unpack_workspace(
    path: &Path,
    workspace: &Path,
    portable: bool,
    mount_point: String,
    threads: Option<NonZeroUsize>,
    flat: bool,
) -> Result<()> {
    let device = open_device(path)?;
    let image = Filesystem::open(device.clone()).context("open EROFS image")?;
    let sb = image.superblock();
    let volume = Volume {
        block_size: sb.block_size(),
        image_size: path.metadata()?.len(),
        uuid: sb.uuid,
        name: sb.volume_name_str().to_owned(),
    };
    let workers = threads
        .or_else(|| thread::available_parallelism().ok())
        .map_or(1, NonZeroUsize::get);
    workspace::unpack(
        &image,
        volume,
        workspace,
        portable,
        mount_point,
        flat,
        |jobs, progress| {
            let workers = workers.min(jobs.len());
            if workers <= 1 {
                workspace::write_files(&image, jobs, progress)
            } else {
                write_parallel(&device, jobs, workers, progress)
            }
        },
    )
}

fn write_parallel(
    device: &Arc<FileDevice>,
    jobs: &[FileJob],
    workers: usize,
    progress: &crate::progress::Counter,
) -> Result<()> {
    let reporter = crate::progress::reporter();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()
        .context("create EROFS extraction workers")?;
    pool.install(|| {
        jobs.par_iter().try_for_each_init(
            || {
                // Keep the metadata and decompressed-cluster caches local to each reader.
                let reader = Filesystem::open_with_cache(device.clone(), 128)
                    .map(|image| image.with_pcluster_cache_capacity(4));
                (reader, vec![0; FILE_BUFFER_SIZE])
            },
            |(reader, buffer), job| {
                let image = reader
                    .as_ref()
                    .map_err(|error| anyhow::anyhow!("open EROFS worker: {error}"))?;
                job.write(image, buffer, progress, &reporter)
            },
        )
    })
}

impl Image for Filesystem {
    fn root(&self) -> u64 {
        self.superblock().root_nid.into()
    }

    fn kind_size(&self, inode: u64) -> Result<(u16, u64)> {
        let inode = self.read_inode(inode)?;
        Ok((inode.mode & 0o170000, inode.size))
    }

    fn stat(&self, inode: u64) -> Result<Stat> {
        let inode = self.read_inode(inode)?;
        Ok(Stat {
            size: inode.size,
            entry: Entry {
                mode: inode.mode,
                uid: inode.uid,
                gid: inode.gid,
                mtime: i64::try_from(inode.mtime)?,
                mtime_nsec: inode.mtime_nsec,
                device: inode.rdev(),
                xattrs: workspace::attrs(self.xattrs(&inode)?)?,
            },
        })
    }

    fn children(&self, inode: u64) -> Result<Vec<(Vec<u8>, u64)>> {
        Ok(self
            .read_dir(&self.read_inode(inode)?)?
            .into_iter()
            .map(|entry| (entry.name, entry.nid))
            .collect())
    }

    fn read(&self, inode: u64, offset: u64, buffer: &mut [u8]) -> Result<()> {
        Ok(self.read_file(&self.read_inode(inode)?, offset, buffer)?)
    }

    fn symlink(&self, inode: u64) -> Result<Vec<u8>> {
        Ok(self.read_symlink_target(&self.read_inode(inode)?)?)
    }
}

fn pack(workspace: &Path, path: &Path, lz4hc: bool, metadata: &PackMetadata) -> Result<()> {
    let tree = Tree::read(workspace, metadata.load()?)?;
    let block = tree.volume.block_size;
    ensure!(
        block.is_power_of_two() && (512..=65536).contains(&block),
        "invalid EROFS block size"
    );
    let compression = lz4hc.then_some(Compression {
        lz4hc_level: 12,
        max_pcluster_bytes: u32::try_from((32 * 1024).max(block))?,
    });
    let options = BuildOptions {
        compression,
        uuid: tree.volume.uuid,
        share_xattrs: true,
        ..Default::default()
    };

    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for path in tree.nodes.keys().filter(|path| !path.is_empty()) {
        let (parent, _) = workspace::split_path(path);
        children.entry(parent).or_default().push(path);
    }
    let root = make_node(&tree, &children, "")?;
    files::write_named(path, |output| {
        let progress = crate::progress::count(
            format_args!("Building EROFS image {path:?}"),
            crate::progress::Unit::Bytes,
            None,
        );
        mkfs::build_image_to(
            root,
            block.trailing_zeros() as u8,
            options,
            &mut progress.track(output.as_file_mut()),
        )?;
        set_volume_name(output.as_file_mut(), block, &tree.volume.name)?;
        tree.verify_labels(&open(output.path())?)?;
        Ok(())
    })
}

fn make_node(
    tree: &Tree,
    children: &BTreeMap<&str, Vec<&str>>,
    path: &str,
) -> Result<Node<'static>> {
    let node = &tree.nodes[path];
    if let Some(target) = &node.hardlink {
        return Ok(Node::HardLink {
            target: target.clone(),
        });
    }
    let Entry {
        mode,
        uid,
        gid,
        mtime,
        mtime_nsec,
        device,
        xattrs,
    } = &node.entry;
    let mode = *mode;
    let meta = NodeMeta {
        uid: *uid,
        gid: *gid,
        mtime: u64::try_from(*mtime).context("EROFS timestamps must be non-negative")?,
        mtime_nsec: *mtime_nsec,
    };
    let xattrs = xattrs
        .iter()
        .map(|(name, attr)| XattrSpec::from_full_name(name, attr.bytes()))
        .collect::<fs_erofs::Result<Vec<_>>>()
        .with_context(|| format!("encode xattrs on {path:?}"))?;
    Ok(match node.entry.kind() {
        DIR => {
            let mut entries = BTreeMap::new();
            for &child in children.get(path).into_iter().flatten() {
                let (_, name) = workspace::split_path(child);
                entries.insert(name.to_owned(), make_node(tree, children, child)?);
            }
            Node::Dir {
                mode,
                entries,
                meta,
                xattrs,
            }
        }
        REG => {
            let source = tree.root.join(path);
            Node::StreamedFile {
                mode,
                content: Content::new(node.size, move || File::open(source)),
                meta,
                xattrs,
            }
        }
        LINK => {
            let target = String::from_utf8(tree.link_target(path)?)
                .with_context(|| format!("non-UTF-8 symlink target on {path:?}"))?;
            Node::Symlink {
                mode,
                target,
                meta,
                xattrs,
            }
        }
        BLOCK | CHAR => {
            let (major, minor) = device.context("missing device numbers")?;
            ensure!(
                major <= 0xfff && minor <= 0xfffff,
                "EROFS device numbers are out of range"
            );
            let rdev = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
            Node::Device {
                mode,
                rdev,
                meta,
                xattrs,
            }
        }
        _ => Node::Special { mode, meta, xattrs },
    })
}

fn set_volume_name(file: &mut File, block: u64, name: &str) -> Result<()> {
    ensure!(
        name.len() <= offsets::VOLUME_NAME.len() && !name.contains('\0'),
        "invalid EROFS volume name"
    );
    let offset = EROFS_SUPER_OFFSET as usize;
    let block = block as usize;
    let mut bytes = vec![0; block - offset % block];
    file.seek(SeekFrom::Start(EROFS_SUPER_OFFSET))?;
    file.read_exact(&mut bytes)?;
    let name_field = &mut bytes[offsets::VOLUME_NAME];
    name_field.fill(0);
    name_field[..name.len()].copy_from_slice(name.as_bytes());
    let features = u32::from_le_bytes(bytes[offsets::FEATURE_COMPAT].try_into()?);
    if features & EROFS_FEATURE_COMPAT_SB_CHKSUM != 0 {
        bytes[offsets::CHECKSUM].fill(0);
        let checksum = !crc32c::crc32c(&bytes);
        bytes[offsets::CHECKSUM].copy_from_slice(&checksum.to_le_bytes());
    }
    file.seek(SeekFrom::Start(EROFS_SUPER_OFFSET))?;
    file.write_all(&bytes)?;
    Ok(())
}
