use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, Metadata},
    io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use hadris_cpio_raw::{
    NEWC_HEADER_LEN, NewcFields, NewcHeader, PATH_MAX, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK,
    S_IFMT, S_IFREG, S_IFSOCK,
};
use serde::{Deserialize, Serialize};

use crate::{
    compression::{self, Format},
    files,
};

use super::{
    metadata_policy::{self, ExportOptions, Permissions, Policy, StoredEntry},
    workspace_host::{self, Layout},
};

const TRAILER: &str = "TRAILER!!!";

#[derive(clap::Subcommand)]
pub enum Command {
    /// List the entries in an optionally compressed CPIO archive
    Info { archive: PathBuf },
    /// Extract files and Android metadata into a new directory
    Unpack {
        archive: PathBuf,
        directory: PathBuf,
        /// Use files for symlink targets and record hardlink groups in metadata
        #[arg(long)]
        portable: bool,
        #[command(flatten)]
        metadata: ExportOptions,
    },
    /// Build an archive from an unpacked workspace or a directory tree
    Pack {
        directory: PathBuf,
        archive: PathBuf,
        /// Use the input directory itself as the archive root
        #[arg(long)]
        tree: bool,
        /// Override the workspace compression format
        #[arg(long, value_enum)]
        format: Option<Format>,
        #[command(flatten)]
        metadata: metadata_policy::MetadataOptions,
    },
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Info { archive } => {
            let (input, format) = decoded(&archive)?;
            println!("Compression: {}", format.name());
            let progress = crate::progress::count(
                "Reading CPIO archive",
                crate::progress::Unit::Bytes,
                Some(input.get_ref().metadata()?.len()),
            );
            scan(&mut progress.track(input), None, &mut Layout::default())?;
            Ok(())
        }
        Command::Unpack {
            archive,
            directory,
            portable,
            metadata,
        } => unpack(&archive, &directory, portable, metadata.mount_point()?),
        Command::Pack {
            directory,
            archive,
            tree,
            format,
            metadata,
        } => pack(&directory, &archive, tree, format, Policy::load(&metadata)?),
    }
}

pub fn unpack(archive: &Path, directory: &Path, portable: bool, mount_point: String) -> Result<()> {
    unpack_workspace(archive, directory, portable, mount_point, false)
}

#[cfg(feature = "dump")]
pub(crate) fn dump(archive: &Path, directory: &Path, portable: bool) -> Result<()> {
    unpack_workspace(archive, directory, portable, "/".into(), true)
}

fn unpack_workspace(
    archive: &Path,
    directory: &Path,
    portable: bool,
    mount_point: String,
    flat: bool,
) -> Result<()> {
    let (input, format) = decoded(archive)?;
    files::directory(directory, |directory| {
        let root = workspace_host::create_root(directory, flat)?;
        let mut layout = Layout::for_unpack(portable);
        let progress = crate::progress::count(
            "Extracting CPIO archive",
            crate::progress::Unit::Bytes,
            Some(input.get_ref().metadata()?.len()),
        );
        let entries = scan(&mut progress.track(input), Some(&root), &mut layout)?;
        crate::progress::stage("Writing ramdisk metadata");
        let metadata_dir = workspace_host::create_metadata_dir(directory, flat)?;
        let entries = export_metadata(&metadata_dir, &mount_point, entries)?;
        let mut metadata = File::create_new(metadata_dir.join("metadata.json"))?;
        serde_json::to_writer_pretty(
            &mut metadata,
            &Manifest {
                format,
                entries,
                mount_point: Some(mount_point),
                layout,
            },
        )?;
        metadata.write_all(b"\n")?;
        Ok(())
    })
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    format: Format,
    entries: Vec<StoredEntry<Entry>>,
    #[serde(default)]
    mount_point: Option<String>,
    #[serde(flatten)]
    layout: Layout,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    path: String,
    mode: u32,
    #[serde(default, skip_serializing_if = "metadata_policy::is_zero")]
    uid: u32,
    #[serde(default, skip_serializing_if = "metadata_policy::is_zero")]
    gid: u32,
    mtime: u32,
    rdev_major: u32,
    rdev_minor: u32,
}

impl Entry {
    fn kind(&self) -> u32 {
        self.mode & S_IFMT
    }

    fn config_path(&self) -> &str {
        if self.path == "." { "" } else { &self.path }
    }
}

fn export_metadata(
    directory: &Path,
    mount: &str,
    mut entries: Vec<Entry>,
) -> Result<Vec<StoredEntry<Entry>>> {
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let mut config = BufWriter::new(File::create_new(
        directory.join(metadata_policy::FS_CONFIG),
    )?);
    let mut stored = Vec::with_capacity(entries.len());
    for mut entry in entries {
        let exported = metadata_policy::write_permissions(
            &mut config,
            mount,
            entry.config_path(),
            Permissions {
                mode: entry.mode as u16,
                uid: entry.uid,
                gid: entry.gid,
            },
            None,
        )?;
        if exported {
            entry.mode &= !0o7777;
            entry.uid = 0;
            entry.gid = 0;
        }
        stored.push(StoredEntry::new(entry, exported));
    }
    config.flush()?;
    Ok(stored)
}

fn decoded(path: &Path) -> Result<(BufReader<File>, Format)> {
    let mut input = BufReader::new(files::open(path)?);
    let format = Format::detect_file(path, &mut input)?;
    if format == Format::Raw {
        return Ok((input, format));
    }
    let mut output = tempfile::tempfile()?;
    let progress = crate::progress::count(
        format_args!("Decompressing ramdisk {path:?}"),
        crate::progress::Unit::Bytes,
        Some(input.get_ref().metadata()?.len()),
    );
    compression::decompress(format, &mut progress.track(&mut input), &mut output)?;
    output.rewind()?;
    Ok((BufReader::new(output), format))
}

fn normalized(path: &str) -> Result<String> {
    ensure!(
        !path.is_empty() && !path.starts_with('/') && !path.contains('\0'),
        "invalid ramdisk path {path:?}"
    );
    let mut parts = Vec::new();
    for component in path.split('/') {
        ensure!(component != "..", "unsafe ramdisk path {path:?}");
        if !component.is_empty() && component != "." {
            parts.push(component);
        }
    }
    Ok(if parts.is_empty() {
        ".".into()
    } else {
        parts.join("/")
    })
}

fn available(input: &mut impl BufRead) -> io::Result<bool> {
    loop {
        let buffer = input.fill_buf()?;
        if buffer.is_empty() {
            return Ok(false);
        }
        let skipped = buffer.iter().take_while(|&&byte| byte == 0).count();
        let found = skipped < buffer.len();
        input.consume(skipped);
        if found {
            return Ok(true);
        }
    }
}

fn padding(size: usize) -> usize {
    (4 - size % 4) % 4
}

fn read_entry(input: &mut impl Read) -> Result<(Entry, NewcFields, bool, bool)> {
    let mut header = NewcHeader([0; NEWC_HEADER_LEN]);
    input.read_exact(&mut header.0)?;
    let fields = header
        .fields()
        .context("invalid CPIO header (expected newc or crc)")?;
    let len = fields.namesize as usize;
    ensure!((1..=PATH_MAX).contains(&len), "invalid CPIO path length");
    let mut name = vec![0; len];
    input.read_exact(&mut name)?;
    input.read_exact(&mut [0; 3][..padding(NEWC_HEADER_LEN + len)])?;
    let nul = name
        .iter()
        .position(|&byte| byte == 0)
        .context("unterminated CPIO path")?;
    ensure!(
        name[nul..].iter().all(|&byte| byte == 0),
        "unexpected bytes after CPIO path"
    );
    let name = std::str::from_utf8(&name[..nul]).context("CPIO paths must be UTF-8")?;
    let path = normalized(name)?;
    let entry = Entry {
        path,
        mode: fields.mode,
        uid: fields.uid,
        gid: fields.gid,
        mtime: fields.mtime,
        rdev_major: fields.rdevmajor,
        rdev_minor: fields.rdevminor,
    };
    Ok((entry, fields, header.is_crc(), name == TRAILER))
}

fn transfer(
    input: &mut impl Read,
    output: &mut dyn Write,
    fields: &NewcFields,
    crc: bool,
    buffer: &mut [u8],
) -> Result<()> {
    let mut sum = 0u32;
    let mut left = u64::from(fields.filesize);
    while left > 0 {
        let len = left.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..len])?;
        output.write_all(&buffer[..len])?;
        if crc {
            for &byte in &buffer[..len] {
                sum = sum.wrapping_add(u32::from(byte));
            }
        }
        left -= len as u64;
    }
    input.read_exact(&mut [0; 3][..padding(fields.filesize as usize)])?;
    // GNU cpio uses a zero checksum for symlink targets.
    ensure!(
        !crc || sum == fields.check || (fields.mode & S_IFMT == S_IFLNK && fields.check == 0),
        "CPIO checksum mismatch"
    );
    Ok(())
}

#[derive(Default)]
struct HardLinks {
    paths: Vec<PathBuf>,
    data_at: Option<usize>,
}

type ArchiveLinks = HashMap<(u32, u32, u32), HardLinks>;

fn finish_links(groups: &mut ArchiveLinks, root: Option<&Path>, layout: &mut Layout) -> Result<()> {
    let Some(root) = root else { return Ok(()) };
    for (_, group) in groups.drain() {
        let source = group.data_at.unwrap_or(0);
        if group.data_at.is_none() {
            File::create_new(&group.paths[source])?;
        }
        for (index, path) in group.paths.iter().enumerate() {
            if index != source {
                layout.make_hardlink(root, &group.paths[source], path)?;
            }
        }
    }
    Ok(())
}

fn parents(root: &Path, entry: &str) -> Result<()> {
    let mut path = root.to_owned();
    let parent = Path::new(entry).parent().unwrap_or(Path::new(""));
    for component in parent.components() {
        if component == std::path::Component::CurDir {
            continue;
        }
        path.push(component);
        match fs::symlink_metadata(&path) {
            Ok(meta) => ensure!(
                meta.is_dir(),
                "ramdisk path crosses a non-directory: {}",
                path.display()
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir(&path)?,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn is_special(kind: u32) -> bool {
    matches!(kind, S_IFBLK | S_IFCHR | S_IFIFO | S_IFSOCK)
}

fn scan(input: &mut impl BufRead, root: Option<&Path>, layout: &mut Layout) -> Result<Vec<Entry>> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut paths = HashMap::<String, usize>::new();
    let mut groups = ArchiveLinks::new();
    let mut buffer = vec![0; 65536];
    let mut saw_header = false;
    while available(input)? {
        let (entry, fields, crc, trailer) = read_entry(input)?;
        saw_header = true;
        if trailer {
            ensure!(fields.filesize == 0, "non-empty CPIO trailer");
            transfer(input, &mut io::sink(), &fields, crc, &mut buffer)?;
            finish_links(&mut groups, root, layout)?;
            continue;
        }
        let kind = entry.kind();
        ensure!(
            matches!(kind, S_IFREG | S_IFLNK | S_IFDIR) || is_special(kind),
            "unsupported CPIO entry type for {}",
            entry.path
        );
        ensure!(
            entry.path != "." || kind == S_IFDIR,
            "CPIO root entry is not a directory"
        );
        ensure!(entry.path != TRAILER, "reserved CPIO entry name");
        ensure!(
            matches!(kind, S_IFREG | S_IFLNK) || fields.filesize == 0,
            "unexpected data for {}",
            entry.path
        );
        if kind == S_IFLNK {
            ensure!(
                (1..=PATH_MAX as u32).contains(&fields.filesize),
                "invalid symlink length"
            );
        }

        if let Some(root) = root {
            check_host_path(&entry.path)?;
            if let Some(&index) = paths.get(&entry.path) {
                ensure!(
                    kind == S_IFDIR && entries[index].kind() == S_IFDIR,
                    "duplicate CPIO path {:?}",
                    entry.path
                );
                transfer(input, &mut io::sink(), &fields, crc, &mut buffer)?;
                entries[index] = entry;
                continue;
            }
            paths.insert(entry.path.clone(), entries.len());
            parents(root, &entry.path)?;
            let path = root.join(&entry.path);
            match kind {
                S_IFDIR => match fs::create_dir(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        ensure!(
                            fs::symlink_metadata(&path)?.is_dir(),
                            "ramdisk path is not a directory"
                        );
                    }
                    Err(error) => return Err(error.into()),
                },
                S_IFLNK => {
                    let mut target = Vec::new();
                    transfer(input, &mut target, &fields, crc, &mut buffer)?;
                    workspace_host::make_link(&path, &target, layout.portable)?;
                }
                S_IFREG => {
                    let mut write_data = true;
                    if fields.nlink > 1 {
                        let group = groups
                            .entry((fields.devmajor, fields.devminor, fields.ino))
                            .or_default();
                        group.paths.push(path.clone());
                        write_data = fields.filesize > 0;
                        if write_data {
                            ensure!(
                                group.data_at.is_none(),
                                "multiple data records for hardlink group at {:?}",
                                entry.path
                            );
                            group.data_at = Some(group.paths.len() - 1);
                        }
                    }
                    if write_data {
                        transfer(
                            input,
                            &mut File::create_new(&path)?,
                            &fields,
                            crc,
                            &mut buffer,
                        )?;
                    } else {
                        transfer(input, &mut io::sink(), &fields, crc, &mut buffer)?;
                    }
                }
                _ => {}
            }
            if !matches!(kind, S_IFREG | S_IFLNK) {
                transfer(input, &mut io::sink(), &fields, crc, &mut buffer)?;
            }
            entries.push(entry);
        } else {
            transfer(input, &mut io::sink(), &fields, crc, &mut buffer)?;
            println!(
                "{:06o} {:>5}:{:<5} {:>10} {:?}",
                entry.mode, entry.uid, entry.gid, fields.filesize, entry.path
            );
        }
    }
    ensure!(saw_header, "empty or unsupported ramdisk archive");
    finish_links(&mut groups, root, layout)?;
    if let Some(root) = root {
        for entry in entries.iter().filter(|entry| is_special(entry.kind())) {
            match fs::symlink_metadata(root.join(&entry.path)) {
                Ok(_) => {
                    anyhow::bail!("special entry overlaps an extracted path: {:?}", entry.path)
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(entries)
}

fn check_host_path(path: &str) -> Result<()> {
    for name in path.split('/').filter(|&name| name != ".") {
        workspace_host::check_component(name)?;
    }
    Ok(())
}

fn collect_tree(
    root: &Path,
    relative: &str,
    metadata_dir: Option<&Path>,
    entries: &mut BTreeMap<String, Metadata>,
) -> Result<()> {
    for child in fs::read_dir(root.join(relative))? {
        let child = child?;
        if relative.is_empty() && metadata_dir.is_some_and(|path| child.path() == path) {
            continue;
        }
        let name = child.file_name();
        let name = name.to_str().context("ramdisk paths must be UTF-8")?;
        workspace_host::check_component(name)?;
        let relative = if relative.is_empty() {
            name.to_owned()
        } else {
            format!("{relative}/{name}")
        };
        let meta = fs::symlink_metadata(child.path())?;
        if meta.is_dir() {
            collect_tree(root, &relative, metadata_dir, entries)?;
        }
        entries.insert(relative, meta);
    }
    Ok(())
}

fn pack(
    directory: &Path,
    archive: &Path,
    tree: bool,
    format: Option<Format>,
    mut policy: Policy,
) -> Result<()> {
    crate::progress::stage(format_args!("Scanning ramdisk tree {directory:?}"));
    let (root, metadata_dir, manifest) = if tree {
        (
            directory.to_owned(),
            None,
            Manifest {
                format: Format::Gzip,
                entries: Vec::new(),
                mount_point: None,
                layout: Layout::default(),
            },
        )
    } else {
        let (root, metadata_dir) = workspace_host::read_paths(directory)?;
        let metadata = BufReader::new(files::open(&metadata_dir.join("metadata.json"))?);
        let manifest: Manifest =
            serde_json::from_reader(metadata).context("read ramdisk metadata")?;
        policy.read_workspace(&metadata_dir, manifest.mount_point.as_deref())?;
        (root, Some(metadata_dir), manifest)
    };
    let root_meta = fs::symlink_metadata(&root)?;
    ensure!(root_meta.is_dir(), "ramdisk root is not a directory");

    let mut tree_entries = BTreeMap::new();
    collect_tree(&root, "", metadata_dir.as_deref(), &mut tree_entries)?;

    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for record in manifest.entries {
        let mut entry = record.entry;
        ensure!(
            normalized(&entry.path)? == entry.path && entry.path != TRAILER,
            "invalid workspace path {:?}",
            entry.path
        );
        check_host_path(&entry.path)?;
        ensure!(
            seen.insert(entry.path.clone()),
            "duplicate workspace path {:?}",
            entry.path
        );
        let meta = if entry.path == "." {
            Some(root_meta.clone())
        } else {
            tree_entries.remove(&entry.path)
        };
        if let Some(meta) = meta {
            let kind = u32::from(workspace_host::mode(
                &meta,
                manifest.layout.portable && entry.kind() == S_IFLNK,
            )) & S_IFMT;
            ensure!(
                matches!(kind, S_IFDIR | S_IFLNK | S_IFREG),
                "unsupported filesystem node {:?}",
                entry.path
            );
            entry.mode = (entry.mode & !S_IFMT) | kind;
            apply_policy(&policy, &mut entry, false, record.from_fs_config)?;
            entries.push((entry, Some(meta)));
        } else if is_special(entry.kind()) {
            parents_exist(&root, &entry.path)?;
            apply_policy(&policy, &mut entry, false, record.from_fs_config)?;
            entries.push((entry, None));
        }
    }
    for (path, meta) in tree_entries {
        let mode = u32::from(workspace_host::mode(&meta, false));
        ensure!(
            path != TRAILER && matches!(mode & S_IFMT, S_IFDIR | S_IFLNK | S_IFREG),
            "unsupported ramdisk file {path:?}"
        );
        let permissions = Permissions::new_entry(&path, mode as u16);
        let mut entry = Entry {
            path,
            mode: if tree && cfg!(unix) {
                mode
            } else {
                u32::from(permissions.mode)
            },
            uid: permissions.uid,
            gid: permissions.gid,
            mtime: workspace_host::mtime(&meta)?
                .0
                .clamp(0, i64::from(u32::MAX)) as u32,
            rdev_major: 0,
            rdev_minor: 0,
        };
        apply_policy(&policy, &mut entry, true, false)?;
        entries.push((entry, Some(meta)));
    }
    policy.check_overrides(entries.iter().map(|(entry, _)| entry.config_path()))?;

    // Keep parent directories ahead of children even when the tree gained new paths.
    entries.sort_by(|(left, _), (right, _)| left.path.cmp(&right.path));
    let format = format.unwrap_or(manifest.format);
    files::write(archive, |output| {
        if format == Format::Raw {
            return write_cpio(&root, &entries, &manifest.layout, output);
        }
        let mut plain = tempfile::tempfile()?;
        write_cpio(&root, &entries, &manifest.layout, &mut plain)?;
        plain.rewind()?;
        let progress = crate::progress::count(
            "Compressing ramdisk archive",
            crate::progress::Unit::Bytes,
            Some(plain.metadata()?.len()),
        );
        compression::compress(format, &mut progress.track(BufReader::new(plain)), output)
    })
}

fn apply_policy(policy: &Policy, entry: &mut Entry, new: bool, from_fs_config: bool) -> Result<()> {
    let resolved = policy
        .resolve(
            entry.config_path(),
            Permissions {
                mode: entry.mode as u16,
                uid: entry.uid,
                gid: entry.gid,
            },
            new,
            from_fs_config,
        )
        .with_context(|| format!("metadata for {:?}", entry.path))?;
    ensure!(
        resolved.label.is_none() && resolved.capabilities.unwrap_or(0) == 0,
        "CPIO newc cannot store SELinux labels or file capabilities for {:?}",
        entry.path
    );
    entry.mode = (entry.mode & !u32::from(u16::MAX)) | u32::from(resolved.permissions.mode);
    entry.uid = resolved.permissions.uid;
    entry.gid = resolved.permissions.gid;
    Ok(())
}

fn parents_exist(root: &Path, entry: &str) -> Result<()> {
    let mut path = root.to_owned();
    if let Some(parent) = Path::new(entry).parent() {
        for component in parent.components() {
            path.push(component);
            ensure!(
                fs::symlink_metadata(&path)?.is_dir(),
                "special entry crosses a non-directory"
            );
        }
    }
    Ok(())
}

fn write_cpio(
    root: &Path,
    entries: &[(Entry, Option<Metadata>)],
    layout: &Layout,
    output: &mut File,
) -> Result<()> {
    let mut links = HashMap::new();
    for (index, (entry, meta)) in entries.iter().enumerate() {
        if entry.kind() == S_IFREG
            && let Some(key) = meta
                .as_ref()
                .and_then(|meta| layout.link_key(&entry.path, meta))
        {
            let group = links
                .entry(key)
                .or_insert((u32::try_from(index + 1)?, 0, index));
            if group.1 > 0 && matches!(key, workspace_host::LinkKey::Workspace(_)) {
                let first = &entries[group.2].0;
                ensure!(
                    (first.mode, first.uid, first.gid, first.mtime)
                        == (entry.mode, entry.uid, entry.gid, entry.mtime),
                    "hardlink copies {:?} and {:?} have different metadata",
                    first.path,
                    entry.path
                );
                workspace_host::verify_link_copy(&root.join(&first.path), &root.join(&entry.path))?;
            }
            group.1 += 1;
            group.2 = index;
        }
    }

    let progress = crate::progress::count(
        "Writing CPIO archive",
        crate::progress::Unit::Items("entries"),
        Some(entries.len() as u64),
    );
    let mut output = BufWriter::new(output);
    for (index, (entry, meta)) in entries.iter().enumerate() {
        let regular = meta.as_ref().filter(|_| entry.kind() == S_IFREG);
        let link = regular
            .and_then(|meta| layout.link_key(&entry.path, meta))
            .and_then(|key| links.get(&key));
        let (inode, count, last) = link
            .copied()
            .unwrap_or((u32::try_from(index + 1)?, 1, index));
        let path = root.join(&entry.path);
        let target = if entry.kind() == S_IFLNK {
            Some(workspace_host::link_target(&path, layout.portable)?)
        } else {
            None
        };
        let size = if let Some(target) = &target {
            target.len() as u64
        } else if index == last {
            regular.map_or(0, Metadata::len)
        } else {
            0
        };
        let fields = NewcFields {
            ino: inode,
            mode: entry.mode,
            uid: entry.uid,
            gid: entry.gid,
            nlink: count,
            mtime: entry.mtime,
            filesize: u32::try_from(size).context("CPIO entry exceeds 4 GiB")?,
            rdevmajor: entry.rdev_major,
            rdevminor: entry.rdev_minor,
            ..Default::default()
        };
        write_entry(&mut output, &entry.path, fields)?;
        if let Some(target) = target {
            output.write_all(&target)?;
        } else if size > 0 {
            ensure!(
                io::copy(&mut files::open(&path)?.take(size), &mut output)? == size,
                "file changed during packing: {}",
                path.display()
            );
        }
        output.write_all(&[0; 3][..padding(size as usize)])?;
        progress.advance(1);
    }
    write_entry(
        &mut output,
        TRAILER,
        NewcFields {
            nlink: 1,
            ..Default::default()
        },
    )?;
    output.flush()?;
    Ok(())
}

fn write_entry(output: &mut impl Write, path: &str, mut fields: NewcFields) -> Result<()> {
    let len = path.len() + 1;
    ensure!(len <= PATH_MAX, "CPIO path is too long");
    fields.namesize = len as u32;
    output.write_all(&NewcHeader::new(&fields).0)?;
    output.write_all(path.as_bytes())?;
    output.write_all(&[0; 4][..1 + padding(NEWC_HEADER_LEN + len)])?;
    Ok(())
}
