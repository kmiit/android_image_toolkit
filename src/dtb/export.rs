use std::{fs, io::Write, path::Path};

use anyhow::Result;

use crate::files;

pub(super) fn named_entries(image: &Path, directory: &Path) -> Result<()> {
    let table = directory.join("header.bin").try_exists()?;
    let prefix = if table { "dtbo" } else { "dtb" };
    let binaries = directory.join("dtb");
    #[cfg(feature = "dtb")]
    let sources = directory.join("dts");
    let mut bytes = Vec::new();

    for index in 0.. {
        let raw = directory.join(format!("{prefix}.{index}"));
        if !raw.try_exists()? {
            break;
        }

        bytes.clear();
        let input = if table { image } else { &raw };
        if let Err(error) = super::extract(input, table.then_some(index), &mut bytes, false) {
            eprintln!("ait: decode {} entry {index}: {error:#}", image.display());
            continue;
        }
        let Some(tree) = fdt_bytes(&bytes) else {
            eprintln!(
                "ait: {} entry {index} has an invalid DTB header",
                image.display()
            );
            continue;
        };

        let name = format!("{:02}_dtbdump", u64::from(index) + 1);
        #[cfg(feature = "dtb")]
        let name = match tree_name(tree) {
            Some(label) => format!("{name}_{label}"),
            None => name,
        };
        let binary = binaries.join(format!("{name}.dtb"));
        fs::create_dir_all(&binaries)?;
        files::write(&binary, |output| Ok(output.write_all(tree)?))?;

        #[cfg(feature = "dtb")]
        {
            fs::create_dir_all(&sources)?;
            let source = sources.join(format!("{name}.dts"));
            if let Err(error) = super::fdt::decompile_quiet(&binary, &source) {
                eprintln!("ait: decompile {}: {error:#}", binary.display());
            }
        }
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

#[cfg(feature = "dtb")]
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
