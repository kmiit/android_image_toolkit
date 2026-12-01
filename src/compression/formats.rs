use std::{
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use flate2::{bufread::MultiGzDecoder, write::GzEncoder};
use lz4_flex::{
    block,
    frame::{FrameDecoder, FrameEncoder},
};
use lzma_rust2::{XzOptions, XzReader, XzWriter};

use crate::{
    files,
    progress::{self, Unit},
};

use super::brotli;

const LZ4_MAGIC: [u8; 4] = [0x04, 0x22, 0x4d, 0x18];
const LEGACY_MAGIC: [u8; 4] = [0x02, 0x21, 0x4c, 0x18];
const LEGACY_BLOCK: usize = 8 * 1024 * 1024;
pub(crate) const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
#[cfg_attr(feature = "ramdisk", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ramdisk", serde(rename_all = "kebab-case"))]
pub enum Format {
    Raw,
    Gzip,
    Lz4,
    Lz4Legacy,
    Xz,
    #[value(alias = "zst")]
    Zstd,
    #[value(alias = "br")]
    Brotli,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Gzip => "gzip",
            Self::Lz4 => "lz4",
            Self::Lz4Legacy => "lz4-legacy",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
            Self::Brotli => "brotli",
        }
    }

    pub fn detect(input: &mut impl BufRead) -> Result<Self> {
        let prefix = input.fill_buf()?;
        Ok(if prefix.starts_with(&[0x1f, 0x8b]) {
            Self::Gzip
        } else if prefix.starts_with(&LZ4_MAGIC) {
            Self::Lz4
        } else if prefix.starts_with(&LEGACY_MAGIC) {
            Self::Lz4Legacy
        } else if prefix.starts_with(b"\xfd7zXZ\0") {
            Self::Xz
        } else if prefix.starts_with(&ZSTD_MAGIC) {
            Self::Zstd
        } else {
            Self::Raw
        })
    }

    pub(crate) fn detect_file(path: &Path, input: &mut impl BufRead) -> Result<Self> {
        let format = Self::detect(input)?;
        if format == Self::Raw
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("br"))
        {
            return Ok(Self::Brotli);
        }
        Ok(format)
    }
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Identify compression by magic bytes or the .br extension
    Info { input: PathBuf },
    /// Compress a raw payload
    Compress {
        input: PathBuf,
        output: PathBuf,
        #[arg(long, value_enum)]
        format: Format,
    },
    /// Decompress a payload, detecting the format by default
    Decompress {
        input: PathBuf,
        output: PathBuf,
        #[arg(long, value_enum)]
        format: Option<Format>,
    },
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Info { input } => {
            println!(
                "{}",
                Format::detect_file(&input, &mut BufReader::new(files::open(&input)?))?.name()
            );
            Ok(())
        }
        Command::Compress {
            input,
            output,
            format,
        } => {
            let mut file = files::open(&input)?;
            let progress = progress::count(
                format_args!("Compressing {input:?}"),
                Unit::Bytes,
                Some(file.metadata()?.len()),
            );
            files::write(&output, |output| {
                if format == Format::Raw {
                    progress.copy(&mut file, output, u64::MAX)?;
                    Ok(())
                } else {
                    compress(format, &mut progress.track(BufReader::new(file)), output)
                }
            })
        }
        Command::Decompress {
            input: path,
            output,
            format,
        } => {
            let mut input = BufReader::new(files::open(&path)?);
            let format = match format {
                Some(format) => format,
                None => {
                    let detected = Format::detect_file(&path, &mut input)?;
                    ensure!(detected != Format::Raw, "unrecognized compression format");
                    detected
                }
            };
            let progress = progress::count(
                format_args!("Decompressing {path:?}"),
                Unit::Bytes,
                Some(input.get_ref().metadata()?.len()),
            );
            files::write(&output, |output| {
                if format == Format::Raw {
                    progress.copy(&mut input, output, u64::MAX)?;
                    Ok(())
                } else {
                    decompress(format, &mut progress.track(&mut input), output)
                }
            })
        }
    }
}

pub fn compress(format: Format, input: &mut impl Read, output: &mut impl Write) -> Result<()> {
    match format {
        Format::Raw => {
            io::copy(input, output)?;
        }
        Format::Gzip => {
            let mut encoder = GzEncoder::new(output, flate2::Compression::default());
            io::copy(input, &mut encoder)?;
            encoder.finish()?;
        }
        Format::Lz4 => {
            let mut encoder = FrameEncoder::new(output);
            io::copy(input, &mut encoder)?;
            encoder.finish()?;
        }
        Format::Xz => {
            let mut encoder = XzWriter::new(output, XzOptions::with_preset(3))?;
            io::copy(input, &mut encoder)?;
            encoder.finish()?;
        }
        Format::Zstd => {
            let mut encoder = zstd::stream::write::Encoder::new(output, 3)?;
            encoder.include_checksum(true)?;
            io::copy(input, &mut encoder)?;
            encoder.finish()?;
        }
        Format::Brotli => brotli::encode(input, output)?,
        Format::Lz4Legacy => {
            output.write_all(&LEGACY_MAGIC)?;
            let mut buffer = vec![0; LEGACY_BLOCK];
            let mut compressed = vec![0; block::get_maximum_output_size(LEGACY_BLOCK)];
            loop {
                let mut count = 0;
                while count < buffer.len() {
                    let read = input.read(&mut buffer[count..])?;
                    if read == 0 {
                        break;
                    }
                    count += read;
                }
                if count == 0 {
                    break;
                }
                let size = block::compress_into(&buffer[..count], &mut compressed)?;
                output.write_all(&(size as u32).to_le_bytes())?;
                output.write_all(&compressed[..size])?;
            }
        }
    }
    Ok(())
}

pub fn decompress(format: Format, input: &mut impl BufRead, output: &mut impl Write) -> Result<()> {
    match format {
        Format::Raw => {
            io::copy(input, output)?;
        }
        Format::Gzip => {
            io::copy(&mut MultiGzDecoder::new(input), output).context("decode gzip stream")?;
        }
        Format::Lz4 => {
            ensure!(!input.fill_buf()?.is_empty(), "expected an LZ4 frame");
            while !input.fill_buf()?.is_empty() {
                let mut magic = [0; 4];
                input.read_exact(&mut magic)?;
                ensure!(magic == LZ4_MAGIC, "expected LZ4 frame magic");
                let frame = magic.as_slice().chain(RequiredInput(&mut *input));
                io::copy(&mut FrameDecoder::new(frame), output).context("decode LZ4 frame")?;
            }
        }
        Format::Lz4Legacy => legacy_decode(input, output)?,
        Format::Xz => {
            io::copy(
                &mut XzReader::new_mem_limit(input, true, 256 * 1024),
                output,
            )
            .context("decode XZ stream")?;
        }
        Format::Zstd => {
            let mut decoder = zstd::stream::read::Decoder::with_buffer(input)?;
            io::copy(&mut decoder, output).context("decode Zstd stream")?;
        }
        Format::Brotli => brotli::decode(input, |decoder| {
            io::copy(decoder, output).context("decode Brotli stream")?;
            Ok(())
        })?,
    }
    Ok(())
}

// The frame decoder treats EOF while reading a block header as a completed frame.
struct RequiredInput<R>(R);

impl<R: Read> Read for RequiredInput<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer)? {
            0 if !buffer.is_empty() => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated LZ4 frame",
            )),
            count => Ok(count),
        }
    }
}

fn legacy_decode(input: &mut impl BufRead, output: &mut impl Write) -> Result<()> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    ensure!(header == LEGACY_MAGIC, "expected legacy LZ4 magic");
    let mut compressed = vec![0; block::get_maximum_output_size(LEGACY_BLOCK)];
    let mut raw = vec![0; LEGACY_BLOCK];
    while !input.fill_buf()?.is_empty() {
        input.read_exact(&mut header)?;
        if header == LEGACY_MAGIC {
            continue;
        }
        let size = u32::from_le_bytes(header) as usize;
        ensure!(
            (1..=compressed.len()).contains(&size),
            "invalid legacy LZ4 block size {size}"
        );
        input.read_exact(&mut compressed[..size])?;
        let decoded = block::decompress_into(&compressed[..size], &mut raw)?;
        output.write_all(&raw[..decoded])?;
    }
    Ok(())
}
