use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use flate2::bufread::MultiGzDecoder;
use md5::{Digest, Md5};

use crate::{
    compression::ZSTD_MAGIC,
    files,
    progress::{self, Counter, Unit},
};

pub(super) enum Format {
    Zip,
    Tar,
    TarMd5,
    Tgz,
    TarZstd,
    #[cfg(feature = "archive-7z")]
    SevenZip,
}

pub(super) fn detect(path: &Path, bytes: &[u8]) -> Option<Format> {
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md5"))
        && has_stem_extension(path, "tar")
    {
        return Some(Format::TarMd5);
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return Some(Format::Zip);
    }
    #[cfg(feature = "archive-7z")]
    if bytes.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some(Format::SevenZip);
    }
    if bytes.get(257..262) == Some(b"ustar") {
        return Some(Format::Tar);
    }
    let extension = path.extension()?;
    if bytes.starts_with(&[0x1f, 0x8b])
        && (extension.eq_ignore_ascii_case("tgz")
            || (extension.eq_ignore_ascii_case("gz") && has_stem_extension(path, "tar")))
    {
        return Some(Format::Tgz);
    }
    (bytes.starts_with(&ZSTD_MAGIC)
        && (extension.eq_ignore_ascii_case("tzst")
            || ((extension.eq_ignore_ascii_case("zst") || extension.eq_ignore_ascii_case("zstd"))
                && has_stem_extension(path, "tar"))))
    .then_some(Format::TarZstd)
}

fn has_stem_extension(path: &Path, extension: &str) -> bool {
    path.file_stem()
        .and_then(|stem| Path::new(stem).extension())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(extension))
}

pub(super) fn unpack(input: &Path, output: &Path, format: Format) -> Result<()> {
    let file = files::open(input)?;
    let size = file.metadata()?.len();
    unpack_reader(BufReader::new(file), size, input, output, format)
}

pub(super) fn unpack_reader(
    reader: impl BufRead + Seek,
    size: u64,
    input: &Path,
    output: &Path,
    format: Format,
) -> Result<()> {
    progress::stage(format_args!("Opening archive {input:?}"));
    files::directory(output, |output| match format {
        Format::Zip => zip(reader, input, output),
        Format::Tar => tar(reader, output),
        Format::TarMd5 => tar_md5(reader, size, output),
        Format::Tgz => tar_compressed(MultiGzDecoder::new(reader), output),
        Format::TarZstd => {
            tar_compressed(zstd::stream::read::Decoder::with_buffer(reader)?, output)
        }
        #[cfg(feature = "archive-7z")]
        Format::SevenZip => seven_zip(reader, input, output),
    })
}

fn tar_compressed(mut input: impl Read, output: &Path) -> Result<()> {
    tar(&mut input, output)?;
    // The TAR end marker can precede the compressed stream's checksum.
    let progress = progress::count("Checking compressed TAR trailer", Unit::Bytes, None);
    io::copy(&mut progress.track(&mut input), &mut io::sink())?;
    Ok(())
}

fn tar_md5(mut input: impl BufRead + Seek, len: u64, output: &Path) -> Result<()> {
    let mut tail = vec![0; len.min(64 * 1024) as usize];
    let tail_at = len - tail.len() as u64;
    input.seek(SeekFrom::Start(tail_at))?;
    input.read_exact(&mut tail)?;

    // The checksum line immediately follows the NUL-padded TAR archive.
    let trailer = tail
        .iter()
        .rposition(|&byte| byte == 0)
        .map(|index| index + 1)
        .context("missing Odin TAR end padding")?;
    let tar_size = tail_at + trailer as u64;
    ensure!(
        tar_size >= 512 && tar_size.is_multiple_of(512),
        "invalid Odin TAR checksum offset"
    );
    let line = &tail[trailer..];
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let (hex, name) = line
        .split_at_checked(32)
        .context("missing Odin TAR MD5 checksum")?;
    ensure!(
        hex.iter().all(u8::is_ascii_hexdigit),
        "invalid Odin TAR MD5 checksum"
    );
    ensure!(
        name.is_empty()
            || (name.len() > 2
                && (name.starts_with(b"  ") || name.starts_with(b" *"))
                && !name.contains(&b'\n')
                && !name.contains(&b'\r')),
        "invalid Odin TAR MD5 checksum line"
    );
    let mut expected = [0; 16];
    for (byte, pair) in expected.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)
            .context("invalid Odin TAR MD5 checksum")?;
    }

    input.rewind()?;
    let mut input = Md5Reader {
        inner: input.take(tar_size),
        digest: Md5::new(),
    };
    tar(&mut input, output)?;
    let progress = progress::count(
        "Validating Odin TAR checksum",
        Unit::Bytes,
        Some(input.inner.limit()),
    );
    io::copy(&mut progress.track(&mut input), &mut io::sink())?;
    ensure!(input.inner.limit() == 0, "truncated Odin TAR archive");
    ensure!(
        input.digest.finalize().as_slice() == expected,
        "Odin TAR MD5 checksum mismatch"
    );
    Ok(())
}

struct Md5Reader<R> {
    inner: R,
    digest: Md5,
}

impl<R: Read> Read for Md5Reader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let size = self.inner.read(buffer)?;
        self.digest.update(&buffer[..size]);
        Ok(size)
    }
}

fn zip(reader: impl Read + Seek, input: &Path, output: &Path) -> Result<()> {
    let mut archive = zip::ZipArchive::new(reader)?;
    let total = archive
        .decompressed_size()
        .and_then(|size| u64::try_from(size).ok());
    let progress = progress::count(format_args!("Extracting ZIP {input:?}"), Unit::Bytes, total);
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.enclosed_name().context("unsafe ZIP entry path")?;
        let path = output.join(relative(&name)?);
        if entry.is_dir() {
            fs::create_dir_all(&path)?;
        } else {
            // ZIP symlink bodies already contain the target path.
            let mut file = create_file(&path)?;
            let expected = entry.size();
            let size = copy_entry(&mut entry, &mut file, &name, expected, &progress)?;
            ensure!(
                size == entry.size(),
                "incorrect ZIP entry size for {name:?}"
            );
        }
    }
    Ok(())
}

#[cfg(feature = "archive-7z")]
fn seven_zip(reader: impl Read + Seek, input: &Path, output: &Path) -> Result<()> {
    use sevenz_rust2::{ArchiveEntry, ArchiveReader, Error, Password};

    let mut archive = ArchiveReader::new(reader, Password::empty())?;
    let total = archive
        .archive()
        .files
        .iter()
        .try_fold(0u64, |total, entry| total.checked_add(entry.size));
    let progress = progress::count(format_args!("Extracting 7z {input:?}"), Unit::Bytes, total);
    let extract = |entry: &ArchiveEntry, data: &mut dyn Read| -> Result<()> {
        ensure!(
            !entry.is_anti_item,
            "unsupported 7z anti-item {:?}",
            entry.name
        );
        let name = Path::new(&entry.name);
        let path = output.join(relative(name)?);
        if entry.is_directory {
            fs::create_dir_all(&path)?;
        } else {
            let size = copy_entry(data, &mut create_file(&path)?, name, entry.size, &progress)?;
            ensure!(
                size == entry.size,
                "incorrect 7z entry size for {:?}",
                entry.name
            );
        }
        Ok(())
    };
    archive
        .for_each_entries(|entry, data| {
            extract(entry, data)
                .map(|()| true)
                .map_err(|error| Error::Other(format!("{error:#}").into()))
        })
        .context("extract 7z archive")
}

fn tar(input: impl Read, output: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(input);
    let progress = progress::count("Extracting TAR archive", Unit::Bytes, None);
    let mut links = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = relative(&entry.path()?)?;
        let path = output.join(&name);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            fs::create_dir_all(&path)?;
        } else if kind.is_symlink() {
            let target = entry
                .link_name_bytes()
                .context("missing TAR symlink target")?;
            progress.track(create_file(&path)?).write_all(&target)?;
        } else if kind.is_hard_link() {
            let target = entry.link_name()?.context("missing TAR hardlink target")?;
            links.push((path, output.join(relative(&target)?)));
        } else if kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse() {
            let mut output = create_file(&path)?;
            let expected = entry.size();
            let size = copy_entry(&mut entry, &mut output, &name, expected, &progress)?;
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

fn copy_entry(
    input: &mut (impl Read + ?Sized),
    output: &mut File,
    name: &Path,
    expected: u64,
    progress: &Counter,
) -> io::Result<u64> {
    let step = progress::reporter().file(format_args!("Extracting {name:?}"), Some(expected));
    let current = step.counter();
    let output = progress.track(output);
    let result = io::copy(input, &mut current.track(output));
    step.finish(result.as_ref().is_ok_and(|&size| size == expected));
    result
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
