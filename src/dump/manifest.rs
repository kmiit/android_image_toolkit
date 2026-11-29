use std::{
    borrow::Cow,
    fs::{self, File},
    io::{self, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

use crate::files;

const FILES: &str = "all_files.txt";
const SHA256: &str = "all_files.sha256";

pub(super) fn write(root: &Path) -> Result<()> {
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
                entries.push((relative, kind.is_file()));
            }
        }
    }
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));

    let directory = manifest_directory(root)?;
    let mut listing = BufWriter::new(File::create_new(directory.join(FILES))?);
    let mut checksums = BufWriter::new(File::create_new(directory.join(SHA256))?);
    let mut buffer = vec![0; 128 * 1024];
    for (path, regular) in entries {
        let (prefix, name) = escaped(&path);
        writeln!(listing, "{prefix}{name}")?;
        if regular {
            let mut input = files::open(&root.join(&path))?;
            let mut digest = Sha256::new();
            loop {
                let size = input
                    .read(&mut buffer)
                    .with_context(|| format!("hash {path:?}"))?;
                if size == 0 {
                    break;
                }
                digest.update(&buffer[..size]);
            }
            write!(checksums, "{prefix}")?;
            for byte in digest.finalize() {
                write!(checksums, "{byte:02x}")?;
            }
            writeln!(checksums, "  {name}")?;
        }
    }
    listing.flush()?;
    checksums.flush()?;
    if directory != root {
        eprintln!("File manifests written to {}", directory.display());
    }
    Ok(())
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
