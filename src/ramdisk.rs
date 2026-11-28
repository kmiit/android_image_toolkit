use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsStr,
    fs::{self, File, Metadata},
    io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, symlink},
    },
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

const TRAILER: &str = "TRAILER!!!";

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// List the entries in an optionally compressed CPIO archive
    Info { archive: PathBuf },
    /// Extract files and Android metadata into a new directory
    Unpack {
        archive: PathBuf,
        directory: PathBuf,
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
    },
}

pub fn run(args: Args) -> Result<()> {
    match args.command {
        Command::Info { archive } => {
            let (mut input, format) = decoded(&archive)?;
            println!("Compression: {}", format.name());
            scan(&mut input, None)?;
            Ok(())
        }
        Command::Unpack { archive, directory } => {
            let (mut input, format) = decoded(&archive)?;
            files::directory(&directory, |directory| {
                let root = directory.join("root");
                fs::create_dir(&root)?;
                let entries = scan(&mut input, Some(&root))?;
                let mut metadata = File::create_new(directory.join("metadata.json"))?;
                serde_json::to_writer_pretty(&mut metadata, &Manifest { format, entries })?;
                metadata.write_all(b"\n")?;
                Ok(())
            })
        }
        Command::Pack {
            directory,
            archive,
            tree,
            format,
        } => pack(&directory, &archive, tree, format),
    }
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    format: Format,
    entries: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    path: String,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u32,
    rdev_major: u32,
    rdev_minor: u32,
}

impl Entry {
    fn kind(&self) -> u32 {
        self.mode & S_IFMT
    }
}

fn decoded(path: &Path) -> Result<(BufReader<File>, Format)> {
    let mut input = BufReader::new(files::open(path)?);
    let format = Format::detect(&mut input)?;
    if format == Format::Raw {
        return Ok((input, format));
    }
    let mut output = tempfile::tempfile()?;
    compression::decompress(format, &mut input, &mut output)?;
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

fn finish_links(groups: &mut ArchiveLinks) -> Result<()> {
    for (_, group) in groups.drain() {
        let source = group.data_at.unwrap_or(0);
        if group.data_at.is_none() {
            File::create_new(&group.paths[source])?;
        }
        for (index, path) in group.paths.iter().enumerate() {
            if index != source {
                fs::hard_link(&group.paths[source], path)?;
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

fn scan(input: &mut impl BufRead, root: Option<&Path>) -> Result<Vec<Entry>> {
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
            finish_links(&mut groups)?;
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
                    symlink(OsStr::from_bytes(&target), &path)?;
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
    finish_links(&mut groups)?;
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

fn collect_tree(
    root: &Path,
    relative: &Path,
    entries: &mut BTreeMap<String, Metadata>,
) -> Result<()> {
    for child in fs::read_dir(root.join(relative))? {
        let relative = relative.join(child?.file_name());
        let meta = fs::symlink_metadata(root.join(&relative))?;
        let name = relative.to_str().context("ramdisk paths must be UTF-8")?;
        if meta.is_dir() {
            collect_tree(root, &relative, entries)?;
        }
        entries.insert(name.to_owned(), meta);
    }
    Ok(())
}

fn pack(directory: &Path, archive: &Path, tree: bool, format: Option<Format>) -> Result<()> {
    let (root, manifest) = if tree {
        (
            directory.to_owned(),
            Manifest {
                format: Format::Gzip,
                entries: Vec::new(),
            },
        )
    } else {
        let metadata = BufReader::new(files::open(&directory.join("metadata.json"))?);
        (
            directory.join("root"),
            serde_json::from_reader(metadata).context("read ramdisk metadata")?,
        )
    };
    let root_meta = fs::symlink_metadata(&root)?;
    ensure!(root_meta.is_dir(), "ramdisk root is not a directory");

    let mut tree_entries = BTreeMap::new();
    collect_tree(&root, Path::new(""), &mut tree_entries)?;

    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for mut entry in manifest.entries {
        ensure!(
            normalized(&entry.path)? == entry.path && entry.path != TRAILER,
            "invalid workspace path {:?}",
            entry.path
        );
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
            let kind = meta.mode() & S_IFMT;
            ensure!(
                matches!(kind, S_IFDIR | S_IFLNK | S_IFREG),
                "unsupported filesystem node {:?}",
                entry.path
            );
            entry.mode = (entry.mode & !S_IFMT) | kind;
            entries.push((entry, Some(meta)));
        } else if is_special(entry.kind()) {
            parents_exist(&root, &entry.path)?;
            entries.push((entry, None));
        }
    }
    for (path, meta) in tree_entries {
        ensure!(
            path != TRAILER && matches!(meta.mode() & S_IFMT, S_IFDIR | S_IFLNK | S_IFREG),
            "unsupported ramdisk file {path:?}"
        );
        let entry = Entry {
            path,
            mode: meta.mode(),
            uid: 0,
            gid: 0,
            mtime: meta.mtime().clamp(0, i64::from(u32::MAX)) as u32,
            rdev_major: 0,
            rdev_minor: 0,
        };
        entries.push((entry, Some(meta)));
    }

    // Keep parent directories ahead of children even when the tree gained new paths.
    entries.sort_by(|(left, _), (right, _)| left.path.cmp(&right.path));
    let format = format.unwrap_or(manifest.format);
    files::write(archive, |output| {
        if format == Format::Raw {
            return write_cpio(&root, &entries, output);
        }
        let mut plain = tempfile::tempfile()?;
        write_cpio(&root, &entries, &mut plain)?;
        plain.rewind()?;
        compression::compress(format, &mut BufReader::new(plain), output)
    })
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

fn write_cpio(root: &Path, entries: &[(Entry, Option<Metadata>)], output: &mut File) -> Result<()> {
    let mut links = HashMap::<(u64, u64), (u32, u32, usize)>::new();
    for (index, (_, meta)) in entries.iter().enumerate() {
        if let Some(meta) = meta
            .as_ref()
            .filter(|meta| meta.is_file() && meta.nlink() > 1)
        {
            let group = links.entry((meta.dev(), meta.ino())).or_insert((
                u32::try_from(index + 1)?,
                0,
                index,
            ));
            group.1 += 1;
            group.2 = index;
        }
    }

    let mut output = BufWriter::new(output);
    for (index, (entry, meta)) in entries.iter().enumerate() {
        let regular = meta.as_ref().filter(|meta| meta.is_file());
        let link = regular.and_then(|meta| links.get(&(meta.dev(), meta.ino())));
        let (inode, count, last) = link
            .copied()
            .unwrap_or((u32::try_from(index + 1)?, 1, index));
        let path = root.join(&entry.path);
        let target = if entry.kind() == S_IFLNK {
            Some(fs::read_link(&path)?)
        } else {
            None
        };
        let size = if let Some(target) = &target {
            target.as_os_str().as_bytes().len() as u64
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
            output.write_all(target.as_os_str().as_bytes())?;
        } else if size > 0 {
            ensure!(
                io::copy(&mut files::open(&path)?.take(size), &mut output)? == size,
                "file changed during packing: {}",
                path.display()
            );
        }
        output.write_all(&[0; 3][..padding(size as usize)])?;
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
