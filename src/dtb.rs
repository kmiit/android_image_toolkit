use std::{
    fs::File,
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
};

#[cfg(feature = "dtb")]
use anyhow::Context;
use anyhow::Result;

use crate::files;

#[cfg(feature = "dump")]
mod export;
#[cfg(feature = "dtb")]
mod fdt;
#[cfg(feature = "dtbo")]
mod table;

#[cfg(any(feature = "dtb", feature = "dump"))]
const FDT_MAGIC: u32 = 0xd00dfeed;

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Inspect a raw FDT, concatenated FDTs, or an Android DT table
    Info { image: PathBuf },
    #[cfg(feature = "dtb")]
    /// Compile DTS source into a DTB or overlay
    Compile {
        source: PathBuf,
        output: PathBuf,
        /// Search path for DTC /include/ and /incbin/ directives
        #[arg(short = 'i', long = "include", value_name = "DIRECTORY")]
        includes: Vec<PathBuf>,
        /// Generate __symbols__ for applying overlays
        #[arg(long, short = '@')]
        symbols: bool,
        /// Set the boot CPU ID stored in the DTB header
        #[arg(long)]
        boot_cpu: Option<u32>,
        /// Sort nodes and properties
        #[arg(long)]
        sort: bool,
    },
    #[cfg(feature = "dtb")]
    /// Decompile a single FDT or a selected entry from an image
    Decompile {
        image: PathBuf,
        output: PathBuf,
        /// Sort nodes and properties
        #[arg(long)]
        sort: bool,
        /// Select the zero-based entry index in a multi-entry image
        #[arg(long)]
        entry: Option<u32>,
    },
    #[cfg(feature = "dtb")]
    #[command(visible_alias = "merge")]
    /// Apply one or more overlays to a base DTB in the supplied order
    Apply {
        base: PathBuf,
        output: PathBuf,
        /// Overlay file, optionally followed by #INDEX to select an entry
        #[arg(required = true, value_name = "OVERLAY[#INDEX]")]
        overlays: Vec<PathBuf>,
        /// Select the zero-based base DTB index in a multi-entry image
        #[arg(long)]
        base_entry: Option<u32>,
    },
    /// Extract a single entry from a device tree image
    Extract {
        image: PathBuf,
        index: u32,
        output: PathBuf,
        /// Copy the stored entry bytes, including compression or FDT padding
        #[arg(long)]
        raw: bool,
    },
    /// Unpack a device tree image into a new directory
    Unpack { image: PathBuf, directory: PathBuf },
    /// Rebuild a device tree image from an unpacked directory
    Repack { directory: PathBuf, image: PathBuf },
}

pub fn run(args: Args) -> Result<()> {
    match args.command {
        Command::Info { image } => info(&image),
        #[cfg(feature = "dtb")]
        Command::Compile {
            source,
            output,
            includes,
            symbols,
            boot_cpu,
            sort,
        } => fdt::compile(&source, &output, &includes, symbols, boot_cpu, sort),
        #[cfg(feature = "dtb")]
        Command::Decompile {
            image,
            output,
            sort,
            entry,
        } => fdt::decompile(&read_tree(&image, entry)?, &output, sort),
        #[cfg(feature = "dtb")]
        Command::Apply {
            base,
            output,
            overlays,
            base_entry,
        } => {
            let base = read_tree(&base, base_entry)?;
            fdt::apply(&base, &output, overlays.into_iter().map(read_overlay))
        }
        Command::Extract {
            image,
            index,
            output,
            raw,
        } => files::write(&output, |output| extract(&image, Some(index), output, raw)),
        Command::Unpack { image, directory } => unpack(&image, &directory),
        Command::Repack { directory, image } => repack(&directory, &image),
    }
}

fn read_magic(input: &mut File) -> Result<u32> {
    let mut magic = [0; 4];
    input.read_exact(&mut magic)?;
    input.rewind()?;
    Ok(u32::from_be_bytes(magic))
}

fn info(path: &Path) -> Result<()> {
    let mut input = files::open(path)?;
    match read_magic(&mut input)? {
        #[cfg(feature = "dtb")]
        FDT_MAGIC => fdt::info(input),
        #[cfg(feature = "dtbo")]
        table::MAGIC => table::info(input),
        _ => anyhow::bail!("unrecognized or disabled device tree format"),
    }
}

fn extract(path: &Path, index: Option<u32>, output: &mut impl Write, raw: bool) -> Result<()> {
    let mut input = files::open(path)?;
    match read_magic(&mut input)? {
        #[cfg(feature = "dtb")]
        FDT_MAGIC => fdt::extract(input, index, output, raw),
        #[cfg(feature = "dtbo")]
        table::MAGIC => table::extract(input, index, output, raw),
        _ => anyhow::bail!("unrecognized or disabled device tree format"),
    }
}

pub fn unpack(path: &Path, directory: &Path) -> Result<()> {
    let mut input = files::open(path)?;
    match read_magic(&mut input)? {
        #[cfg(feature = "dtb")]
        FDT_MAGIC => fdt::unpack(input, directory),
        #[cfg(feature = "dtbo")]
        table::MAGIC => table::unpack(input, directory),
        _ => anyhow::bail!("unrecognized or disabled device tree format"),
    }
}

#[cfg(feature = "dump")]
pub fn dump(path: &Path, directory: &Path) -> Result<()> {
    unpack(path, directory)?;
    files::cleanup_directory_on_error(directory, export::named_entries(path, directory))
}

fn repack(directory: &Path, output: &Path) -> Result<()> {
    #[cfg(all(feature = "dtbo", feature = "dtb"))]
    if directory.join("header.bin").try_exists()? {
        return table::repack(directory, output);
    }
    #[cfg(feature = "dtb")]
    return fdt::repack(directory, output);
    #[cfg(not(feature = "dtb"))]
    table::repack(directory, output)
}

#[cfg(feature = "dtb")]
fn read_tree(path: &Path, index: Option<u32>) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    extract(path, index, &mut bytes, false).with_context(|| format!("read {}", path.display()))?;
    Ok(bytes)
}

#[cfg(feature = "dtb")]
fn read_overlay(argument: PathBuf) -> Result<(PathBuf, Vec<u8>)> {
    if let Some((path, index)) = argument
        .to_str()
        .and_then(|value| value.rsplit_once('#'))
        .and_then(|(path, index)| Some((path, index.parse::<u32>().ok()?)))
        && !argument.try_exists()?
    {
        let bytes = read_tree(Path::new(path), Some(index))?;
        return Ok((argument, bytes));
    }
    let bytes = read_tree(&argument, None)?;
    Ok((argument, bytes))
}
