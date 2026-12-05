use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use fs_ext4::{
    Filesystem, Superblock,
    block_io::{BlockDevice, FileDevice},
    checksum::linux_crc32c,
    features::{Compat, Incompat, RoCompat},
    inode::Inode,
    mkfs,
    superblock::SUPERBLOCK_OFFSET,
    xattr,
};

use crate::files;

use super::{
    metadata_policy::ExportOptions,
    workspace::{
        self, BLOCK, CHAR, DIR, Entry, Image, LINK, PackMetadata, REG, Stat, Tree, Volume,
    },
};

const ROOT_INODE: u32 = 2;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Extract a raw ext4 image and its filesystem metadata
    Unpack {
        image: PathBuf,
        workspace: PathBuf,
        /// Use files for symlink targets and record hardlink groups in metadata
        #[arg(long)]
        portable: bool,
        #[command(flatten)]
        metadata: ExportOptions,
    },
    /// Build a raw ext4 image from an unpacked workspace
    Pack {
        workspace: PathBuf,
        image: PathBuf,
        /// Filesystem size in bytes. Defaults to the original filesystem size.
        #[arg(long)]
        size: Option<u64>,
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
            metadata,
        } => unpack(&image, &workspace, portable, metadata.mount_point()?),
        Command::Pack {
            workspace,
            image,
            size,
            metadata,
        } => pack(&workspace, &image, size, &metadata),
    }
}

fn open(path: &Path) -> Result<Filesystem> {
    ensure!(
        path.metadata()?.is_file(),
        "ext4 input must be a regular raw image file"
    );
    mount(Arc::new(FileDevice::open_path(path)?))
}

pub(super) fn mount(device: Arc<dyn BlockDevice>) -> Result<Filesystem> {
    let image = Filesystem::mount(device).context("open ext4 image")?;
    ensure!(
        image.sb.feature_incompat & Incompat::RECOVER.bits() == 0,
        "ext4 journal needs recovery; run a filesystem check on a copy before unpacking"
    );
    Ok(image)
}

pub fn unpack(path: &Path, workspace: &Path, portable: bool, mount_point: String) -> Result<()> {
    unpack_workspace(path, workspace, portable, mount_point, false)
}

#[cfg(feature = "dump")]
pub(crate) fn dump(path: &Path, workspace: &Path, portable: bool) -> Result<()> {
    unpack_workspace(path, workspace, portable, "/".into(), true)
}

fn unpack_workspace(
    path: &Path,
    workspace: &Path,
    portable: bool,
    mount_point: String,
    flat: bool,
) -> Result<()> {
    let image = open(path)?;
    let sb = &image.sb;
    let volume = Volume {
        block_size: u64::from(sb.block_size()),
        image_size: sb
            .blocks_count
            .checked_mul(u64::from(sb.block_size()))
            .context("ext4 size overflow")?,
        uuid: sb.uuid,
        name: sb.volume_name.clone(),
    };
    workspace::unpack(
        &image,
        volume,
        workspace,
        portable,
        mount_point,
        flat,
        |jobs, progress| workspace::write_files(&image, jobs, progress),
    )
}

impl Image for Filesystem {
    fn root(&self) -> u64 {
        ROOT_INODE.into()
    }

    fn kind_size(&self, inode: u64) -> Result<(u16, u64)> {
        let (inode, _) = self.read_inode_verified(u32::try_from(inode)?)?;
        Ok((inode.mode & 0o170000, inode.size))
    }

    fn stat(&self, inode: u64) -> Result<Stat> {
        let (inode, raw) = self.read_inode_verified(u32::try_from(inode)?)?;
        let xattrs = xattr::read_all_resolved(self, &inode, &raw)?
            .into_iter()
            .filter(|attr| !(inode.has_inline_data() && attr.name == "system.data"))
            .map(|attr| (attr.name.into_bytes(), attr.value))
            .collect();
        Ok(Stat {
            size: inode.size,
            entry: Entry {
                mode: inode.mode,
                uid: inode.uid,
                gid: inode.gid,
                mtime: inode.mtime,
                mtime_nsec: inode.mtime_nsec,
                device: device_numbers(&inode),
                xattrs: workspace::attrs(xattrs)?,
            },
        })
    }

    fn children(&self, inode: u64) -> Result<Vec<(Vec<u8>, u64)>> {
        Ok(self
            .read_dir_ino(u32::try_from(inode)?)?
            .into_iter()
            .map(|entry| (entry.name, entry.inode.into()))
            .collect())
    }

    fn read(&self, inode: u64, offset: u64, buffer: &mut [u8]) -> Result<()> {
        let count = self.read_ino(u32::try_from(inode)?, offset, buffer)?;
        ensure!(count == buffer.len(), "truncated ext4 file data");
        Ok(())
    }

    fn symlink(&self, inode: u64) -> Result<Vec<u8>> {
        Ok(self.read_link_ino(u32::try_from(inode)?)?)
    }
}

fn device_numbers(inode: &Inode) -> Option<(u32, u32)> {
    if !matches!(inode.mode & 0o170000, BLOCK | CHAR) {
        return None;
    }
    // ext4 stores either the old 8:8 device encoding or the newer 12:20 encoding.
    let old = u32::from_le_bytes(inode.block[..4].try_into().unwrap());
    if old != 0 {
        Some(((old >> 8) & 0xff, old & 0xff))
    } else {
        let dev = u32::from_le_bytes(inode.block[4..8].try_into().unwrap());
        Some(((dev >> 8) & 0xfff, (dev & 0xff) | ((dev >> 12) & 0xfff00)))
    }
}

fn pack(workspace: &Path, path: &Path, size: Option<u64>, metadata: &PackMetadata) -> Result<()> {
    let tree = Tree::read(workspace, metadata.load()?)?;
    let block = u32::try_from(tree.volume.block_size).context("ext4 block size is out of range")?;
    let size = size.unwrap_or(tree.volume.image_size);
    ensure!(
        mkfs::is_valid_block_size(block),
        "invalid ext4 block size {block}"
    );
    ensure!(
        size > 0 && size.is_multiple_of(block.into()),
        "ext4 image size must be a non-zero multiple of {block}"
    );
    ensure!(
        tree.volume.name.len() <= 16 && !tree.volume.name.contains('\0'),
        "invalid ext4 volume name"
    );

    crate::progress::stage(format_args!("Formatting ext4 image {path:?}"));
    files::write_named(path, |output| {
        output.as_file().set_len(size)?;
        let device = Arc::new(FileDevice::open_path_rw(output.path())?);
        mkfs::format_filesystem(
            &*device,
            Some(&tree.volume.name),
            Some(tree.volume.uuid),
            size,
            block,
        )?;
        if tree
            .nodes
            .values()
            .any(|node| !node.entry.xattrs.is_empty())
        {
            enable_xattrs(&*device)?;
        }
        let image = Filesystem::mount(device)?;
        populate(&image, &tree)?;
        image.flush()?;
        drop(image);
        tree.verify_labels(&open(output.path())?)?;
        Ok(())
    })
}

fn enable_xattrs(device: &dyn BlockDevice) -> Result<()> {
    // The formatter leaves EXT_ATTR clear. The backend can still read its own
    // inline xattrs, but e2fsprogs ignores them unless EXT_ATTR is advertised.
    let sb = Superblock::read(device)?;
    let flags = (sb.feature_compat | Compat::EXT_ATTR.bits()).to_le_bytes();
    let mut raw = [0; 1024];
    for group in (0..sb.block_group_count()).filter(|&group| sb.group_has_super(group)) {
        let offset = if group == 0 {
            SUPERBLOCK_OFFSET
        } else {
            (u64::from(sb.first_data_block) + group * u64::from(sb.blocks_per_group))
                * u64::from(sb.block_size())
        };
        device.read_at(offset, &mut raw)?;
        raw[0x5c..0x60].copy_from_slice(&flags);
        if sb.feature_ro_compat & RoCompat::METADATA_CSUM.bits() != 0 {
            let crc = linux_crc32c(!0, &raw[..0x3fc]);
            raw[0x3fc..0x400].copy_from_slice(&crc.to_le_bytes());
        }
        device.write_at(offset, &raw)?;
    }
    Ok(())
}

fn populate(image: &Filesystem, tree: &Tree) -> Result<()> {
    use crate::progress::{self, Unit};

    let total = tree
        .nodes
        .values()
        .filter(|node| node.entry.kind() == REG && node.hardlink.is_none())
        .try_fold(0u64, |size, node| size.checked_add(node.size));
    let progress = progress::count("Writing ext4 file contents", Unit::Bytes, total);
    let mut inode_by_path = BTreeMap::from([("", ROOT_INODE)]);
    // The formatter creates this directory before any workspace files are written.
    let keep_lost_found = tree
        .nodes
        .get("lost+found")
        .is_some_and(|node| node.entry.kind() == DIR);
    if keep_lost_found {
        inode_by_path.insert("lost+found", image.lookup_at(ROOT_INODE, b"lost+found")?);
    } else {
        image.apply_rmdir_at(ROOT_INODE, b"lost+found")?;
    }
    let mut buffer = vec![0; 128 * 1024];
    for (path, node) in tree.nodes.iter().filter(|(path, _)| !path.is_empty()) {
        if path == "lost+found" && keep_lost_found {
            continue;
        }
        let (parent, name) = workspace::split_path(path);
        let parent = inode_by_path[parent];
        let name = name.as_bytes();
        let mode = node.entry.mode;
        let inode = if let Some(target) = &node.hardlink {
            let inode = inode_by_path[target.as_str()];
            image.apply_link_at(inode, parent, name)?;
            inode
        } else {
            match node.entry.kind() {
                DIR => image.apply_mkdir_at(parent, name, mode)?,
                REG => {
                    let inode = image.apply_create_at(parent, name, mode)?;
                    let mut source = files::open(&tree.root.join(path))?;
                    ensure!(
                        source.metadata()?.len() == node.size,
                        "file changed while packing: {path:?}"
                    );
                    let mut offset = 0;
                    while offset < node.size {
                        let count = (node.size - offset).min(buffer.len() as u64) as usize;
                        let bytes = &mut buffer[..count];
                        source.read_exact(bytes)?;
                        if bytes.iter().any(|&byte| byte != 0) {
                            let end = image.apply_pwrite_ino(inode, offset, bytes)?;
                            ensure!(
                                end >= offset + count as u64,
                                "short ext4 write for {path:?}"
                            );
                        }
                        offset += count as u64;
                        progress.advance(count as u64);
                    }
                    if image.stat_ino(inode)?.size != node.size {
                        image.apply_truncate_ino(inode, node.size)?;
                    }
                    inode
                }
                LINK => image.apply_symlink_at(parent, name, &tree.link_target(path)?)?,
                _ => {
                    let (major, minor) = if matches!(node.entry.kind(), BLOCK | CHAR) {
                        node.entry.device.context("missing ext4 device numbers")?
                    } else {
                        (0, 0)
                    };
                    image.apply_mknod_at(parent, name, mode, major, minor)?
                }
            }
        };
        inode_by_path.insert(path, inode);
    }
    // Directory timestamps change while creating children. Restore metadata after all entries exist.
    let nodes = tree
        .nodes
        .iter()
        .filter(|(_, node)| node.hardlink.is_none());
    let progress = progress::count(
        "Applying ext4 inode metadata",
        Unit::Items("inodes"),
        Some(nodes.clone().count() as u64),
    );
    for (path, node) in nodes {
        let inode = inode_by_path[path.as_str()];
        let entry = &node.entry;
        image.apply_chown_ino(inode, entry.uid, entry.gid)?;
        image.apply_chmod_ino(inode, entry.mode)?;
        let image_path = format!("/{path}");
        for (name, attr) in &entry.xattrs {
            image
                .apply_setxattr(&image_path, name, attr.bytes())
                .with_context(|| format!("write {name} on {image_path:?}"))?;
        }
        image.apply_utimens_ino(
            inode,
            entry.mtime,
            entry.mtime_nsec,
            entry.mtime,
            entry.mtime_nsec,
        )?;
        progress.advance(1);
    }
    Ok(())
}
