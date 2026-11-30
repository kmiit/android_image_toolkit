use std::{
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use flate2::bufread::MultiGzDecoder;

use crate::files;

pub(super) enum Format {
    Zip,
    Tar,
    Tgz,
}

pub(super) fn detect(path: &Path, bytes: &[u8]) -> Option<Format> {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return Some(Format::Zip);
    }
    if bytes.get(257..262) == Some(b"ustar") {
        return Some(Format::Tar);
    }
    let tgz = path.extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("tgz")
            || (ext.eq_ignore_ascii_case("gz")
                && path
                    .file_stem()
                    .and_then(|stem| Path::new(stem).extension())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("tar")))
    });
    (tgz && bytes.starts_with(&[0x1f, 0x8b])).then_some(Format::Tgz)
}

pub(super) fn unpack(input: &Path, output: &Path, format: Format) -> Result<()> {
    files::directory(output, |output| match format {
        Format::Zip => zip(input, output),
        Format::Tar => tar(BufReader::new(files::open(input)?), output),
        Format::Tgz => {
            let mut gzip = MultiGzDecoder::new(BufReader::new(files::open(input)?));
            tar(&mut gzip, output)?;
            // The TAR end marker can precede the gzip checksum.
            io::copy(&mut gzip, &mut io::sink())?;
            Ok(())
        }
    })
}

fn zip(input: &Path, output: &Path) -> Result<()> {
    let mut archive = zip::ZipArchive::new(BufReader::new(files::open(input)?))?;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.enclosed_name().context("unsafe ZIP entry path")?;
        let path = output.join(relative(&name)?);
        if entry.is_dir() {
            fs::create_dir_all(&path)?;
        } else {
            // ZIP symlink bodies already contain the target path.
            let mut file = create_file(&path)?;
            let size = io::copy(&mut entry, &mut file)?;
            ensure!(
                size == entry.size(),
                "incorrect ZIP entry size for {name:?}"
            );
        }
    }
    Ok(())
}

fn tar(input: impl Read, output: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(input);
    let mut links = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = output.join(relative(&entry.path()?)?);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            fs::create_dir_all(&path)?;
        } else if kind.is_symlink() {
            let target = entry
                .link_name_bytes()
                .context("missing TAR symlink target")?;
            create_file(&path)?.write_all(&target)?;
        } else if kind.is_hard_link() {
            let target = entry.link_name()?.context("missing TAR hardlink target")?;
            links.push((path, output.join(relative(&target)?)));
        } else if kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse() {
            let mut output = create_file(&path)?;
            let size = io::copy(&mut entry, &mut output)?;
            ensure!(
                size == entry.size(),
                "truncated TAR entry {}",
                path.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Keep executable bits while keeping the extracted file accessible to its owner.
                let mode = 0o600 | (entry.header().mode()? & 0o177);
                output.set_permissions(fs::Permissions::from_mode(mode))?;
            }
        } else {
            bail!("unsupported TAR entry type {kind:?} at {}", path.display());
        }
    }
    while !links.is_empty() {
        let count = links.len();
        let mut pending = Vec::new();
        for (path, target) in links {
            match target.symlink_metadata() {
                Ok(metadata) if metadata.is_file() => {
                    fs::create_dir_all(path.parent().context("TAR link has no parent")?)?;
                    fs::hard_link(target, path)?;
                }
                Ok(_) => bail!("TAR hardlink target {} is not a file", target.display()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => pending.push((path, target)),
                Err(err) => return Err(err.into()),
            }
        }
        ensure!(pending.len() < count, "unresolved or cyclic TAR hardlinks");
        links = pending;
    }
    Ok(())
}

fn relative(path: &Path) -> Result<PathBuf> {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                files::check_component(name.to_str().context("archive path must be UTF-8")?)?;
                result.push(name);
            }
            Component::CurDir => {}
            _ => bail!("unsafe archive entry path {path:?}"),
        }
    }
    Ok(result)
}

fn create_file(path: &Path) -> Result<File> {
    fs::create_dir_all(path.parent().context("archive entry has no parent")?)?;
    File::create_new(path).with_context(|| format!("create {}", path.display()))
}
