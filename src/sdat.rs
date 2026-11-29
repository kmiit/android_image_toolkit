use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use brotli_decompressor::Decompressor;
use lzma_rust2::XzReader;

use crate::files;

const BLOCK_SIZE: u64 = 4096;

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Reconstruct a raw partition image from a full OTA transfer list
    Unpack {
        transfer_list: PathBuf,
        new_data: PathBuf,
        output: PathBuf,
        /// Input compression. Defaults to the file extension (.br, .xz, or raw)
        #[arg(long, value_enum)]
        format: Option<Format>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Format {
    Raw,
    Brotli,
    Xz,
}

pub fn run(args: Args) -> Result<()> {
    let Command::Unpack {
        transfer_list,
        new_data,
        output,
        format,
    } = args.command;
    reconstruct(&transfer_list, &new_data, &output, format)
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
    files::write(output, |output| match format {
        Format::Raw => unpack(transfer_list, &mut data, output),
        Format::Brotli => {
            let mut decoder = Decompressor::new(&mut data, 64 * 1024);
            unpack(transfer_list, &mut decoder, output)?;
            // The decoder signals its end before checking the remaining encoded bytes.
            ensure!(
                decoder.read(&mut [0])? == 0 && data.read(&mut [0])? == 0,
                "trailing bytes after the Brotli stream"
            );
            Ok(())
        }
        Format::Xz => unpack(
            transfer_list,
            &mut XzReader::new(BufReader::new(data), true),
            output,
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

fn unpack(list: impl BufRead, data: &mut impl Read, output: &mut File) -> Result<()> {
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
                        io::copy(&mut data.by_ref().take(size), output)? == size,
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
