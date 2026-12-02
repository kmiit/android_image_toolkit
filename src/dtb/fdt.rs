use std::{
    fs::{self, File},
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, Result, ensure};
use dtoolkit::{Node, fdt::Fdt};

use crate::{
    avb::FooterHeader,
    files,
    progress::{self, Unit},
};

#[cfg(not(windows))]
const DTC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ait-dtc"));
#[cfg(not(windows))]
const FDTOVERLAY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ait-fdtoverlay"));
#[cfg(windows)]
const DTC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ait-dtc.exe"));
#[cfg(windows)]
const FDTOVERLAY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ait-fdtoverlay.exe"));

struct Blob<'a> {
    data: &'a [u8],
    stored: &'a [u8],
}

fn blobs(mut bytes: &[u8]) -> Result<Vec<Blob<'_>>> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let header = bytes.get(..8).context("truncated FDT header")?;
        ensure!(
            u32::from_be_bytes(header[..4].try_into()?) == super::FDT_MAGIC,
            "expected FDT magic at entry {}",
            result.len()
        );
        let size = u32::from_be_bytes(header[4..8].try_into()?) as usize;
        ensure!(
            (28..=bytes.len()).contains(&size),
            "invalid FDT size at entry {}",
            result.len()
        );
        let padding = bytes[size..].iter().take_while(|&&b| b == 0).count();
        let end = size + padding;
        result.push(Blob {
            data: &bytes[..size],
            stored: &bytes[..end],
        });
        bytes = &bytes[end..];
    }
    ensure!(!result.is_empty(), "empty FDT image");
    Ok(result)
}

fn read_image(mut input: File) -> Result<Vec<u8>> {
    let len = input.metadata()?.len();
    let footer = FooterHeader::read(&mut input, len)?;
    let size = footer.map_or(len, |footer| footer.original_size());
    input.rewind()?;
    let mut bytes = Vec::new();
    let progress = progress::count("Reading flattened device trees", Unit::Bytes, Some(size));
    progress.track(input.take(size)).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == size, "truncated FDT image");
    Ok(bytes)
}

pub(super) fn info(input: File) -> Result<()> {
    let bytes = read_image(input)?;
    let entries = blobs(&bytes)?;
    if entries.len() > 1 {
        println!("Concatenated FDT image, {} entries", entries.len());
    }
    for (index, entry) in entries.iter().enumerate() {
        if entries.len() > 1 {
            print!("{index}: ");
        }
        info_blob(entry.data)?;
    }
    Ok(())
}

fn info_blob(bytes: &[u8]) -> Result<()> {
    let tree = Fdt::new(bytes).context("parse flattened device tree")?;
    let kind = if tree.find_node("/__fixups__").is_some()
        || tree
            .root()
            .children()
            .any(|child| child.name().starts_with("fragment@"))
    {
        "overlay FDT"
    } else {
        "FDT"
    };
    println!(
        "{kind} v{}, {} bytes",
        u32::from_be_bytes(bytes[20..24].try_into()?),
        u32::from_be_bytes(bytes[4..8].try_into()?)
    );
    println!("Boot CPU: {}", tree.boot_cpuid_phys());
    println!(
        "Memory reservations: {}",
        tree.memory_reservations().count()
    );
    Ok(())
}

pub(super) fn extract(
    input: File,
    index: Option<u32>,
    output: &mut impl Write,
    raw: bool,
) -> Result<()> {
    let bytes = read_image(input)?;
    let entries = blobs(&bytes)?;
    let index = match index {
        Some(index) => index as usize,
        None if entries.len() == 1 => 0,
        None => anyhow::bail!("image has {} FDTs, select an entry", entries.len()),
    };
    let entry = entries
        .get(index)
        .with_context(|| format!("FDT index {index} out of range ({} entries)", entries.len()))?;
    output.write_all(if raw { entry.stored } else { entry.data })?;
    Ok(())
}

pub(super) fn unpack(input: File, directory: &Path) -> Result<()> {
    let bytes = read_image(input)?;
    progress::stage("Parsing flattened device trees");
    let entries = blobs(&bytes)?;
    let progress = progress::count(
        format_args!("Unpacking device trees into {directory:?}"),
        Unit::Bytes,
        Some(bytes.len() as u64),
    );
    files::directory(directory, |directory| {
        for (index, entry) in entries.iter().enumerate() {
            let output = File::create_new(directory.join(format!("dtb.{index}")))?;
            progress.track(output).write_all(entry.stored)?;
        }
        Ok(())
    })
}

pub(super) fn repack(directory: &Path, output: &Path) -> Result<()> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(index) = name.to_str().and_then(|name| name.strip_prefix("dtb.")) {
            paths.push((
                index.parse::<usize>().context("invalid DTB entry number")?,
                entry.path(),
            ));
        }
    }
    paths.sort_unstable_by_key(|(index, _)| *index);
    ensure!(!paths.is_empty(), "workspace has no dtb.N entries");
    let progress = progress::count(
        format_args!("Repacking device trees from {directory:?}"),
        Unit::Items("entries"),
        Some(paths.len() as u64),
    );
    files::write(output, |output| {
        let mut bytes = Vec::new();
        for (expected, (index, path)) in paths.into_iter().enumerate() {
            ensure!(
                index == expected,
                "expected one DTB entry with index {expected}"
            );
            bytes.clear();
            files::open(&path)?.read_to_end(&mut bytes)?;
            ensure!(
                blobs(&bytes)
                    .with_context(|| format!("read {}", path.display()))?
                    .len()
                    == 1,
                "{} must contain a single FDT",
                path.display()
            );
            output.write_all(&bytes)?;
            progress.advance(1);
        }
        Ok(())
    })
}

pub(super) fn compile(
    input: &Path,
    output: &Path,
    includes: &[PathBuf],
    symbols: bool,
    boot_cpu: Option<u32>,
    sort: bool,
) -> Result<()> {
    progress::stage(format_args!("Compiling device tree source {input:?}"));
    execute(input, output, ["dts", "dtb"], |command| {
        for directory in includes {
            command.arg("-i").arg(tool_path(directory));
        }
        if symbols {
            command.arg("-@");
        }
        if let Some(cpu) = boot_cpu {
            command.arg("-b").arg(cpu.to_string());
        }
        if sort {
            command.arg("-s");
        }
    })
}

pub(super) fn decompile(bytes: &[u8], output: &Path, sort: bool) -> Result<()> {
    progress::stage(format_args!("Decompiling device tree into {output:?}"));
    let mut input = tempfile::NamedTempFile::new()?;
    input.write_all(bytes)?;
    execute(input.path(), output, ["dtb", "dts"], |command| {
        if sort {
            command.arg("-s");
        }
    })
}

#[cfg(feature = "dump")]
pub(super) fn decompile_quiet(input: &Path, output: &Path) -> Result<()> {
    execute(input, output, ["dtb", "dts"], |command| {
        command.arg("-q");
    })
}

pub(super) fn apply(
    base: &[u8],
    output: &Path,
    overlays: impl Iterator<Item = Result<(PathBuf, Vec<u8>)>>,
) -> Result<()> {
    let base = blobs(base).context("parse base device tree")?;
    ensure!(base.len() == 1, "the selected base must contain one FDT");
    files::write(output, |output| {
        let directory = tempfile::Builder::new()
            .prefix("ait-fdtoverlay-")
            .tempdir()?;
        let base_path = directory.path().join("base.dtb");
        fs::write(&base_path, base[0].data)?;
        let mut command = embedded_command(directory.path(), "fdtoverlay", FDTOVERLAY)?;
        command
            .arg("-i")
            .arg(tool_path(&base_path))
            .args(["-o", "-", "--"]);
        let mut sources = Vec::new();
        for (index, overlay) in overlays.enumerate() {
            let (path, bytes) = overlay?;
            let trees = blobs(&bytes).with_context(|| format!("parse {}", path.display()))?;
            ensure!(
                trees.len() == 1,
                "each selected overlay must contain one FDT"
            );
            let temporary = directory.path().join(format!("overlay-{index}.dtbo"));
            fs::write(&temporary, trees[0].data)?;
            command.arg(tool_path(&temporary));
            sources.push(path);
        }
        progress::stage("Applying device tree overlays");
        command.stdin(Stdio::null()).stdout(output.try_clone()?);
        let status = tool_status(&mut command).context("run embedded fdtoverlay")?;
        ensure!(
            status.success(),
            "device tree overlays {sources:?} failed with {status}"
        );
        Ok(())
    })
}

fn tool_status(command: &mut Command) -> std::io::Result<std::process::ExitStatus> {
    if progress::reporter().interactive() {
        let output = command.stderr(Stdio::piped()).output()?;
        if !output.stderr.is_empty() {
            let message = String::from_utf8_lossy(&output.stderr);
            progress::message(format_args!("{}", message.trim_end_matches(['\r', '\n'])));
        }
        Ok(output.status)
    } else {
        command.status()
    }
}

fn embedded_command(directory: &Path, name: &str, binary: &[u8]) -> Result<Command> {
    let tool = directory.join(name);
    #[cfg(windows)]
    let tool = tool.with_extension("exe");
    fs::write(&tool, binary)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
    }
    Ok(Command::new(tool))
}

fn tool_path(path: &Path) -> std::borrow::Cow<'_, std::ffi::OsStr> {
    #[cfg(windows)]
    if let Some(path) = path.to_str() {
        return std::borrow::Cow::Owned(path.replace('\\', "/").into());
    }
    std::borrow::Cow::Borrowed(path.as_os_str())
}

fn execute(
    input: &Path,
    output: &Path,
    [from, to]: [&str; 2],
    configure: impl FnOnce(&mut Command),
) -> Result<()> {
    let input = std::path::absolute(input)?;
    files::open(&input)?;
    files::write(output, |output| {
        let directory = tempfile::Builder::new().prefix("ait-dtc-").tempdir()?;
        let mut command = embedded_command(directory.path(), "dtc", DTC)?;
        command.args(["-I", from, "-O", to, "-o", "-"]);
        configure(&mut command);
        command
            .arg("--")
            .arg(tool_path(&input))
            .stdin(Stdio::null())
            .stdout(output.try_clone()?);
        let status = tool_status(&mut command).context("run embedded DTC")?;
        ensure!(
            status.success(),
            "device tree conversion failed with {status}"
        );
        Ok(())
    })
}
