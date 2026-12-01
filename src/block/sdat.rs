use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use lzma_rust2::{XzOptions, XzReader, XzWriter};

use crate::{
    compression::brotli,
    files,
    progress::{self, Unit},
};

const BLOCK_SIZE: u64 = 4096;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Reconstruct a raw partition image from a full OTA transfer list
    Unpack {
        transfer_list: PathBuf,
        new_data: PathBuf,
        output: PathBuf,
        /// Input compression. Defaults to the file extension (.br, .xz, or raw)
        #[arg(long, value_enum)]
        format: Option<Format>,
    },
    /// Pack a raw image as full OTA transfer list and data files
    Pack {
        image: PathBuf,
        directory: PathBuf,
        /// Output partition name. Defaults to the input filename without its extension.
        #[arg(short, long)]
        partition: Option<String>,
        #[arg(long, value_enum, default_value = "brotli")]
        format: Format,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Format {
    Raw,
    #[value(alias = "br")]
    Brotli,
    Xz,
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Unpack {
            transfer_list,
            new_data,
            output,
            format,
        } => reconstruct(&transfer_list, &new_data, &output, format),
        Command::Pack {
            image,
            directory,
            partition,
            format,
        } => {
            let partition = partition
                .as_deref()
                .or_else(|| image.file_stem()?.to_str())
                .context("specify the partition name with --partition")?;
            pack(&image, &directory, partition, format)
        }
    }
}

/// Write the full OTA transfer list, data, and empty patch files to a new directory.
pub fn pack(image: &Path, directory: &Path, partition: &str, format: Format) -> Result<()> {
    ensure!(
        !partition.is_empty()
            && partition
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "invalid partition name {partition:?}"
    );
    let mut input = BufReader::new(files::open(image)?);
    let size = input.get_ref().metadata()?.len();
    ensure!(
        !input.fill_buf()?.starts_with(&0xed26_ff3au32.to_le_bytes()),
        "sdat pack requires a raw image. Convert sparse images with sparse to-raw"
    );
    ensure!(
        size != 0 && size.is_multiple_of(BLOCK_SIZE),
        "raw image size must be a nonzero multiple of {BLOCK_SIZE} bytes"
    );

    let suffix = match format {
        Format::Raw => ".new.dat",
        Format::Brotli => ".new.dat.br",
        Format::Xz => ".new.dat.xz",
    };
    let progress = progress::count(
        format_args!("Packing block OTA image {image:?}"),
        Unit::Bytes,
        Some(size),
    );
    files::directory(directory, |directory| {
        let mut data = File::create_new(directory.join(format!("{partition}{suffix}")))?;
        let mut image = input.by_ref().take(size);
        match format {
            Format::Raw => {
                progress.copy(&mut image, &mut data, size)?;
            }
            Format::Brotli => brotli::encode(&mut progress.track(&mut image), &mut data)?,
            Format::Xz => {
                let mut encoder = XzWriter::new(&mut data, XzOptions::with_preset(3))?;
                io::copy(&mut progress.track(&mut image), &mut encoder)?;
                encoder.finish()?;
            }
        }
        ensure!(
            image.limit() == 0 && input.read(&mut [0])? == 0,
            "partition image size changed during packing"
        );
        let blocks = size / BLOCK_SIZE;
        let mut list = File::create_new(directory.join(format!("{partition}.transfer.list")))?;
        writeln!(list, "4\n{blocks}\n0\n0\nnew 2,0,{blocks}")?;
        File::create_new(directory.join(format!("{partition}.patch.dat")))?;
        Ok(())
    })
}

pub fn reconstruct(
    transfer_list: &Path,
    new_data: &Path,
    output: &Path,
    format: Option<Format>,
) -> Result<()> {
    let format = format.unwrap_or_else(|| match new_data.extension().and_then(|s| s.to_str()) {
        Some("br") => Format::Brotli,
        Some("xz") => Format::Xz,
        _ => Format::Raw,
    });
    let transfer_list = BufReader::new(files::open(transfer_list)?);
    let mut data = files::open(new_data)?;
    let total = match format {
        Format::Raw => Some(data.metadata()?.len()),
        _ => None,
    };
    let progress = progress::count(
        format_args!("Reconstructing block OTA image from {new_data:?}"),
        Unit::Bytes,
        total,
    );
    files::write(output, |output| match format {
        Format::Raw => unpack(transfer_list, &mut data, output, &progress),
        Format::Brotli => brotli::decode(&mut data, |decoder| {
            unpack(transfer_list, decoder, output, &progress)
        }),
        Format::Xz => unpack(
            transfer_list,
            &mut XzReader::new(BufReader::new(data), true),
            output,
            &progress,
        ),
    })
}

fn header_number(lines: &mut impl Iterator<Item = io::Result<String>>, label: &str) -> Result<u64> {
    let line = lines.next().with_context(|| format!("missing {label}"))??;
    line.trim()
        .parse()
        .with_context(|| format!("invalid {label}"))
}

enum Action {
    New,
    Clear,
}

fn unpack(
    list: impl BufRead,
    data: &mut impl Read,
    output: &mut File,
    progress: &progress::Counter,
) -> Result<()> {
    let mut lines = list.lines();
    let version = header_number(&mut lines, "transfer list version")?;
    ensure!(
        (1..=4).contains(&version),
        "unsupported transfer list version {version}"
    );
    // The transfer count excludes erased ranges, so it cannot size the image.
    header_number(&mut lines, "transfer block count")?;
    if version >= 2 {
        header_number(&mut lines, "stash entry count")?;
        header_number(&mut lines, "stash block count")?;
    }

    let mut image_size = 0;
    let mut written_end = 0;
    let first_command = if version == 1 { 3 } else { 5 };
    for (index, line) in lines.enumerate() {
        let number = first_command + index;
        let line = line?;
        let mut fields = line.split_ascii_whitespace();
        let Some(command) = fields.next() else {
            continue;
        };
        let action = match command {
            "new" => Action::New,
            "zero" | "erase" => Action::Clear,
            "move" | "stash" | "free" | "bsdiff" | "imgdiff" | "abort" => {
                anyhow::bail!("line {number}: {command} is unsupported for full OTA extraction");
            }
            _ => anyhow::bail!("line {number}: unknown transfer command {command:?}"),
        };
        let ranges = fields
            .next()
            .filter(|_| fields.next().is_none())
            .with_context(|| format!("line {number}: expected one range set"))?;
        let mut values = ranges.split(',');
        let count: usize = values
            .next()
            .unwrap()
            .parse()
            .with_context(|| format!("line {number}: invalid range count"))?;
        ensure!(
            count > 0 && count.is_multiple_of(2) && count == values.clone().count(),
            "line {number}: invalid range set length"
        );
        while let Some(start) = values.next() {
            let end = values.next().unwrap();
            let start = block_offset(start).with_context(|| format!("line {number}"))?;
            let end = block_offset(end).with_context(|| format!("line {number}"))?;
            ensure!(start < end, "line {number}: empty or reversed block range");
            image_size = image_size.max(end);
            match action {
                Action::New => {
                    output.seek(SeekFrom::Start(start))?;
                    let size = end - start;
                    ensure!(
                        progress.copy(data, output, size)? == size,
                        "line {number}: truncated new data"
                    );
                    written_end = written_end.max(end);
                }
                Action::Clear => {
                    let size = written_end.min(end).saturating_sub(start);
                    if size > 0 {
                        output.seek(SeekFrom::Start(start))?;
                        io::copy(&mut io::repeat(0).take(size), output)?;
                    }
                }
            }
        }
    }
    ensure!(
        data.read(&mut [0])? == 0,
        "trailing new data after the transfer list"
    );
    output.set_len(image_size)?;
    Ok(())
}

fn block_offset(value: &str) -> Result<u64> {
    let block: u64 = value.parse().context("invalid block number")?;
    block
        .checked_mul(BLOCK_SIZE)
        .context("block offset overflow")
}
