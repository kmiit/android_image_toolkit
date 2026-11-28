use std::{
    io::{Read, Seek},
    path::{Path, PathBuf},
};

use anyhow::Result;

use crate::files;

#[cfg(all(feature = "dtb", unix))]
mod fdt;
#[cfg(feature = "dtbo")]
mod table;

#[cfg(all(feature = "dtb", unix))]
const FDT_MAGIC: u32 = 0xd00dfeed;

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Inspect a raw DTB/overlay or an Android DTB/DTBO table
    Info { image: PathBuf },
    #[cfg(all(feature = "dtb", unix))]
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
    #[cfg(all(feature = "dtb", unix))]
    /// Decompile a raw DTB, an overlay, or an entry in an Android DT table
    Decompile {
        image: PathBuf,
        output: PathBuf,
        /// Sort nodes and properties
        #[arg(long)]
        sort: bool,
        #[cfg(feature = "dtbo")]
        /// Select the zero-based entry index from an Android DT table
        #[arg(long)]
        entry: Option<u32>,
    },
    #[cfg(all(feature = "dtb", unix))]
    /// Apply one or more overlays to a base DTB in the supplied order
    Apply {
        base: PathBuf,
        output: PathBuf,
        #[arg(required = true)]
        overlays: Vec<PathBuf>,
    },
    #[cfg(feature = "dtbo")]
    /// Extract a single entry from an Android DT table
    Extract {
        image: PathBuf,
        index: u32,
        output: PathBuf,
        /// Copy the stored entry bytes, including any compression
        #[arg(long)]
        raw: bool,
    },
    #[cfg(feature = "dtbo")]
    /// Extract an Android DT table and stored entries into a new directory
    Unpack { image: PathBuf, directory: PathBuf },
    #[cfg(feature = "dtbo")]
    /// Rebuild an Android DT table from an unpacked directory
    Repack { directory: PathBuf, image: PathBuf },
}

pub fn run(args: Args) -> Result<()> {
    match args.command {
        Command::Info { image } => info(&image),
        #[cfg(all(feature = "dtb", unix))]
        Command::Compile {
            source,
            output,
            includes,
            symbols,
            boot_cpu,
            sort,
        } => fdt::compile(&source, &output, &includes, symbols, boot_cpu, sort),
        #[cfg(all(feature = "dtb", unix))]
        Command::Decompile {
            image,
            output,
            sort,
            #[cfg(feature = "dtbo")]
            entry,
        } => {
            #[cfg(feature = "dtbo")]
            if let Some(index) = entry {
                let mut temp = tempfile::NamedTempFile::new()?;
                table::extract(&image, index, temp.as_file_mut(), false)?;
                return fdt::decompile(temp.path(), &output, sort);
            }
            fdt::decompile(&image, &output, sort)
        }
        #[cfg(all(feature = "dtb", unix))]
        Command::Apply {
            base,
            output,
            overlays,
        } => fdt::apply(&base, &output, &overlays),
        #[cfg(feature = "dtbo")]
        Command::Extract {
            image,
            index,
            output,
            raw,
        } => files::write(&output, |output| table::extract(&image, index, output, raw)),
        #[cfg(feature = "dtbo")]
        Command::Unpack { image, directory } => table::unpack(&image, &directory),
        #[cfg(feature = "dtbo")]
        Command::Repack { directory, image } => table::repack(&directory, &image),
    }
}

fn info(path: &Path) -> Result<()> {
    let mut input = files::open(path)?;
    let mut magic = [0; 4];
    input.read_exact(&mut magic)?;
    input.rewind()?;
    match u32::from_be_bytes(magic) {
        #[cfg(all(feature = "dtb", unix))]
        FDT_MAGIC => fdt::info(input),
        #[cfg(feature = "dtbo")]
        table::MAGIC => table::info(input),
        _ => anyhow::bail!("unrecognized or disabled device tree format"),
    }
}
