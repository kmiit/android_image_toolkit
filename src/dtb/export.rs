use std::{fs, io::Write, path::Path};

#[cfg(feature = "boot")]
use std::io::{Read, Seek, SeekFrom};

use anyhow::Result;

#[cfg(feature = "boot")]
use crate::progress::Unit;
use crate::{files, progress};

pub(super) fn named_entries(image: &Path, directory: &Path) -> Result<()> {
    let table = directory.join("header.bin").try_exists()?;
    let prefix = if table { "dtbo" } else { "dtb" };
    let mut bytes = Vec::new();

    for index in 0.. {
        let raw = directory.join(format!("{prefix}.{index}"));
        if !raw.try_exists()? {
            break;
        }

        bytes.clear();
        let input = if table { image } else { &raw };
        if let Err(error) = super::extract(input, table.then_some(index), &mut bytes, false) {
            progress::message(format_args!(
                "ait: decode {} entry {index}: {error:#}",
                image.display()
            ));
            continue;
        }
        let Some(tree) = fdt_bytes(&bytes) else {
            progress::message(format_args!(
                "ait: {} entry {index} has an invalid DTB header",
                image.display()
            ));
            continue;
        };

        progress::stage(format_args!(
            "Exporting device tree entry {index} from {image:?}"
        ));
        write_tree(directory, u64::from(index) + 1, tree)?;
    }
    Ok(())
}

#[cfg(feature = "boot")]
pub(crate) fn kernel_entries(path: &Path, directory: &Path) -> Result<()> {
    if !path.try_exists()? {
        return Ok(());
    }
    let mut input = files::open(path)?;
    let len = input.metadata()?.len();
    let progress = progress::count(
        "Scanning kernel for embedded device trees",
        Unit::Bytes,
        Some(len),
    );
    let magic = super::FDT_MAGIC.to_be_bytes();
    let mut scan = vec![0; 64 * 1024 + magic.len() - 1];
    let mut blob = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while len - start >= magic.len() as u64 {
        let count = (len - start).min(scan.len() as u64) as usize;
        input.seek(SeekFrom::Start(start))?;
        input.read_exact(&mut scan[..count])?;
        let mut next = start;
        for (at, bytes) in scan[..count].windows(magic.len()).enumerate() {
            let position = start + at as u64;
            if bytes != magic || position < next || len - position < 28 {
                continue;
            }
            input.seek(SeekFrom::Start(position + 4))?;
            let mut size = [0; 4];
            input.read_exact(&mut size)?;
            let size = u32::from_be_bytes(size) as u64;
            if !(28..=len - position).contains(&size) {
                continue;
            }
            blob.clear();
            blob.try_reserve(size as usize)?;
            blob.resize(size as usize, 0);
            input.seek(SeekFrom::Start(position))?;
            input.read_exact(&mut blob)?;
            if dtoolkit::fdt::Fdt::new(&blob).is_ok() {
                index += 1;
                write_tree(directory, index, &blob)?;
                next = position + size;
            }
        }
        // Keep a three-byte overlap for magic values crossing the read boundary.
        let end = next.max(start + (count - magic.len() + 1) as u64);
        progress.advance(end - start);
        start = end;
    }
    progress.advance(len - start);
    Ok(())
}

fn write_tree(directory: &Path, index: u64, tree: &[u8]) -> Result<()> {
    let name = format!("{index:02}_dtbdump");
    let name = match tree_name(tree) {
        Some(label) => format!("{name}_{label}"),
        None => name,
    };
    let binaries = directory.join("dtb");
    fs::create_dir_all(&binaries)?;
    let binary = binaries.join(format!("{name}.dtb"));
    files::write(&binary, |output| Ok(output.write_all(tree)?))?;

    let sources = directory.join("dts");
    fs::create_dir_all(&sources)?;
    let source = sources.join(format!("{name}.dts"));
    if let Err(error) = super::fdt::decompile_quiet(&binary, &source) {
        progress::message(format_args!(
            "ait: decompile {}: {error:#}",
            binary.display()
        ));
    }
    Ok(())
}

fn fdt_bytes(bytes: &[u8]) -> Option<&[u8]> {
    let magic = u32::from_be_bytes(*bytes.first_chunk::<4>()?);
    let size = u32::from_be_bytes(*bytes.get(4..)?.first_chunk::<4>()?) as usize;
    if magic != super::FDT_MAGIC || size < 28 {
        return None;
    }
    bytes.get(..size)
}

fn tree_name(bytes: &[u8]) -> Option<String> {
    use dtoolkit::{Node, Property, fdt::Fdt};

    let root = Fdt::new(bytes).ok()?.root();
    ["model", "compatible"].into_iter().find_map(|property| {
        let value = root.property(property)?.value();
        let value = std::str::from_utf8(value.split(|&byte| byte == 0).next()?).ok()?;
        let label: String = value
            .trim()
            .chars()
            .take(120)
            .map(|character| {
                if character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.' | ',') {
                    character
                } else {
                    '_'
                }
            })
            .collect();
        let label = label.trim_matches(['_', '.']);
        (!label.is_empty()).then(|| label.to_owned())
    })
}
