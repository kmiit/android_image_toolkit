use std::{
    borrow::Cow,
    fs::{self, File},
    io::{self, BufWriter, Read, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    thread,
};

use anyhow::{Context, Result};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::{
    files,
    progress::{self, Counter, Reporter, Unit},
};

const FILES: &str = "all_files.txt";
const SHA256: &str = "all_files.sha256";
const BUFFER_SIZE: usize = 128 * 1024;

struct Entry {
    path: String,
    regular: bool,
    digest: Option<[u8; 32]>,
}

pub(super) fn write(
    root: &Path,
    threads: Option<NonZeroUsize>,
    metadata_dir: Option<&Path>,
) -> Result<()> {
    let progress = progress::count(
        "Collecting files for the dump manifests",
        Unit::Items("paths"),
        None,
    );
    let mut entries = Vec::new();
    let mut directories = vec![String::new()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(root.join(&directory))? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let name = entry.file_name();
            let name = name.to_str().context("dump path must be UTF-8")?;
            let relative = if directory.is_empty() {
                name.to_owned()
            } else {
                format!("{directory}/{name}")
            };
            if kind.is_dir() {
                directories.push(relative);
            } else if kind.is_file() || kind.is_symlink() {
                entries.push(Entry {
                    path: relative,
                    regular: kind.is_file(),
                    digest: None,
                });
            }
            progress.advance(1);
        }
    }
    entries.sort_unstable_by(|left, right| left.path.cmp(&right.path));
    let workers = threads
        .or_else(|| thread::available_parallelism().ok())
        .map_or(1, NonZeroUsize::get)
        .min(entries.iter().filter(|entry| entry.regular).count());
    let progress = progress::count("Calculating SHA-256", Unit::Bytes, None);
    let reporter = progress::reporter();
    let hash = |buffer: &mut Vec<u8>, entry: &mut Entry| -> Result<()> {
        if entry.regular {
            entry.digest = Some(
                hash_file(root, &entry.path, buffer, &progress, &reporter)
                    .with_context(|| format!("hash {:?}", entry.path))?,
            );
        }
        Ok(())
    };
    if workers <= 1 {
        let mut buffer = vec![0; BUFFER_SIZE];
        entries
            .iter_mut()
            .try_for_each(|entry| hash(&mut buffer, entry))?;
    } else {
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .context("create dump checksum workers")?
            .install(|| {
                entries
                    .par_iter_mut()
                    .try_for_each_init(|| vec![0; BUFFER_SIZE], hash)
            })?;
    }

    let directory = manifest_directory(metadata_dir.unwrap_or(root))?;
    let mut listing = BufWriter::new(File::create_new(directory.join(FILES))?);
    let mut checksums = BufWriter::new(File::create_new(directory.join(SHA256))?);
    let progress = progress::count(
        "Writing file manifests",
        Unit::Items("entries"),
        Some(entries.len() as u64),
    );
    for Entry { path, digest, .. } in entries {
        let (prefix, name) = escaped(&path);
        writeln!(listing, "{prefix}{name}")?;
        if let Some(digest) = digest {
            write!(checksums, "{prefix}")?;
            for byte in digest {
                write!(checksums, "{byte:02x}")?;
            }
            writeln!(checksums, "  {name}")?;
        }
        progress.advance(1);
    }
    listing.flush()?;
    checksums.flush()?;
    if directory != root {
        progress::message(format_args!(
            "File manifests written to {}",
            directory.display()
        ));
    }
    Ok(())
}

fn hash_file(
    root: &Path,
    path: &str,
    buffer: &mut [u8],
    progress: &Counter,
    reporter: &Reporter,
) -> Result<[u8; 32]> {
    let mut input = files::open(&root.join(path))?;
    let size = if reporter.interactive() {
        input.metadata().ok().map(|metadata| metadata.len())
    } else {
        None
    };
    let file = reporter.file(format_args!("Hashing {path:?}"), size);
    let current = file.counter();
    let mut digest = Sha256::new();
    loop {
        let size = input.read(buffer)?;
        if size == 0 {
            file.finish(true);
            return Ok(digest.finalize().into());
        }
        digest.update(&buffer[..size]);
        progress.advance(size as u64);
        current.advance(size as u64);
    }
}

fn manifest_directory(root: &Path) -> Result<PathBuf> {
    if [FILES, SHA256].iter().all(|name| {
        root.join(name)
            .symlink_metadata()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    }) {
        return Ok(root.to_owned());
    }

    for index in 0.. {
        let name = if index == 0 {
            ".ait-manifests".to_owned()
        } else {
            format!(".ait-manifests.{index}")
        };
        let directory = root.join(name);
        match fs::create_dir(&directory) {
            Ok(()) => return Ok(directory),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(error).with_context(|| format!("create {}", directory.display()));
            }
        }
    }
    unreachable!()
}

fn escaped(name: &str) -> (&'static str, Cow<'_, str>) {
    if !name.contains(['\\', '\n', '\r']) {
        return ("", Cow::Borrowed(name));
    }
    let mut escaped = String::with_capacity(name.len());
    for character in name.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            other => escaped.push(other),
        }
    }
    ("\\", Cow::Owned(escaped))
}
