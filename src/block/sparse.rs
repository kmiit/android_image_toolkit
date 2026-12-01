use std::{
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use crc32fast::Hasher;
use lp_sparse::format::{
    CHUNK_HEADER_SIZE, CHUNK_TYPE_CRC32 as CRC, CHUNK_TYPE_DONT_CARE as HOLE,
    CHUNK_TYPE_FILL as FILL, CHUNK_TYPE_RAW as RAW, ChunkHeaderRaw, SPARSE_HEADER_MAGIC,
    SPARSE_HEADER_MAJOR_VERSION, SPARSE_HEADER_SIZE, SparseHeaderRaw,
};
use zerocopy::FromBytes;

use crate::{
    files,
    progress::{self, Counter, Unit},
};

#[cfg(feature = "sparse")]
#[derive(clap::Subcommand)]
pub enum Command {
    /// Inspect chunks and validate any embedded checksums
    Info { image: PathBuf },
    /// Expand a sparse image into a raw file
    ToRaw { image: PathBuf, output: PathBuf },
    /// Merge split sparse images into one raw file, in the supplied order
    Merge {
        output: PathBuf,
        #[arg(required = true, num_args = 2..)]
        images: Vec<PathBuf>,
    },
    /// Encode a block-aligned raw image using raw and fill chunks
    FromRaw {
        image: PathBuf,
        output: PathBuf,
        #[arg(long, default_value_t = 4096)]
        block_size: u32,
        /// Include a CRC32 chunk
        #[arg(long)]
        crc: bool,
    },
}

#[cfg(feature = "sparse")]
pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Info { image } => {
            let image = scan(&image, None)?;
            println!("Block size: {}", image.block_size);
            println!("Blocks: {}", image.total_blocks);
            println!(
                "Expanded size: {} bytes",
                u64::from(image.block_size) * u64::from(image.total_blocks)
            );
            println!(
                "Chunks: {} raw, {} fill, {} skip, {} CRC32",
                image.counts[0], image.counts[1], image.counts[2], image.counts[3]
            );
            if image.checksum != 0 {
                println!("Header CRC32: {:08x}", image.checksum);
            }
            Ok(())
        }
        Command::ToRaw { image, output } => to_raw(&image, &output),
        Command::Merge { output, images } => merge(&images, &output),
        Command::FromRaw {
            image,
            output,
            block_size,
            crc,
        } => files::write(&output, |output| encode(&image, output, block_size, crc)),
    }
}

#[cfg(feature = "sparse")]
pub fn to_raw(image: &Path, output: &Path) -> Result<()> {
    super::require_complete_sparse(image)?;
    files::write(output, |output| scan(image, Some(output)).map(|_| ()))
}

/// Expand split sparse images into one raw file. Later chunks replace earlier
/// data at the same offset, while DONT_CARE chunks leave earlier data intact.
pub fn merge(images: &[PathBuf], output: &Path) -> Result<()> {
    ensure!(
        images.len() >= 2,
        "at least two sparse fragments are required"
    );
    if images
        .iter()
        .any(|path| super::sparse_fragment(path).is_some())
    {
        let first = super::sparse_fragment(&images[0]).map(|(name, _)| name);
        for (position, path) in images.iter().enumerate() {
            ensure!(
                super::sparse_fragment(path).is_some_and(|(name, index)| {
                    Some(name) == first && index.parse::<usize>() == Ok(position)
                }),
                "expected a fragment of the same image with index {position}, got {}",
                path.display()
            );
        }
    }
    files::write(output, |output| {
        let mut dimensions = None;
        for image in images {
            output.rewind()?;
            let summary = scan(image, Some(output))?;
            let current = (summary.block_size, summary.total_blocks);
            ensure!(
                *dimensions.get_or_insert(current) == current,
                "sparse fragment dimensions differ in {}",
                image.display()
            );
        }
        Ok(())
    })
}

struct Summary {
    block_size: u32,
    total_blocks: u32,
    #[cfg_attr(not(feature = "sparse"), allow(dead_code))]
    checksum: u32,
    #[cfg_attr(not(feature = "sparse"), allow(dead_code))]
    counts: [u32; 4],
}

fn scan(path: &Path, mut output: Option<&mut File>) -> Result<Summary> {
    let mut input = BufReader::new(files::open(path)?);
    let file_size = input.get_ref().metadata()?.len();
    let mut header = [0; SPARSE_HEADER_SIZE];
    input.read_exact(&mut header)?;
    let header = SparseHeaderRaw::read_from_bytes(&header).expect("fixed-size sparse header");
    ensure!(
        header.magic.get() == SPARSE_HEADER_MAGIC
            && header.major_version.get() == SPARSE_HEADER_MAJOR_VERSION,
        "expected an Android sparse v1 image"
    );
    let header_size = header.file_hdr_sz.get();
    let chunk_size = header.chunk_hdr_sz.get();
    let block_size = header.blk_sz.get();
    let total_blocks = header.total_blks.get();
    let chunks = header.total_chunks.get();
    let checksum = header.image_checksum.get();
    let progress = progress::count(
        format_args!("Processing sparse image {path:?}"),
        Unit::Bytes,
        Some(u64::from(total_blocks) * u64::from(block_size)),
    );
    ensure!(
        usize::from(header_size) >= SPARSE_HEADER_SIZE
            && usize::from(chunk_size) >= CHUNK_HEADER_SIZE,
        "invalid sparse header dimensions"
    );
    ensure!(
        block_size > 0 && block_size.is_multiple_of(4),
        "invalid sparse block size"
    );
    let mut position = u64::from(header_size);
    ensure!(position <= file_size, "truncated sparse header");
    input.seek(SeekFrom::Start(position))?;

    let mut counts = [0; 4];
    let mut expanded_blocks = 0;
    let mut hash = Hasher::new();
    let mut chunk = [0; CHUNK_HEADER_SIZE];
    let mut packet = [0; 65536];
    for _ in 0..chunks {
        input.read_exact(&mut chunk)?;
        let chunk_header =
            ChunkHeaderRaw::read_from_bytes(&chunk).expect("fixed-size sparse chunk");
        let kind = chunk_header.chunk_type.get();
        let blocks = u64::from(chunk_header.chunk_sz.get());
        let size = blocks * u64::from(block_size);
        let encoded = u64::from(chunk_header.total_sz.get());
        let extra = u64::from(chunk_size) - CHUNK_HEADER_SIZE as u64;
        ensure!(
            encoded >= u64::from(chunk_size) && encoded <= file_size - position,
            "invalid sparse chunk size at {position:#x}"
        );
        let payload = encoded - u64::from(chunk_size);
        input.seek_relative(extra as i64)?;
        expanded_blocks += blocks;
        ensure!(
            expanded_blocks <= u64::from(total_blocks),
            "chunks exceed declared block count"
        );

        match kind {
            RAW if blocks > 0 && payload == size => {
                counts[0] += 1;
                let mut remaining = size;
                while remaining > 0 {
                    let len = remaining.min(packet.len() as u64) as usize;
                    input.read_exact(&mut packet[..len])?;
                    hash.update(&packet[..len]);
                    if let Some(output) = output.as_deref_mut() {
                        output.write_all(&packet[..len])?;
                    }
                    remaining -= len as u64;
                    progress.advance(len as u64);
                }
            }
            FILL if blocks > 0 && payload == 4 => {
                counts[1] += 1;
                let mut word = [0; 4];
                input.read_exact(&mut word)?;
                repeated_crc(&mut hash, &word, size);
                if let Some(output) = output.as_deref_mut() {
                    write_fill(output, &mut packet, &word, size, &progress)?;
                } else {
                    progress.advance(size);
                }
            }
            HOLE if blocks > 0 && payload == 0 => {
                counts[2] += 1;
                repeated_crc(&mut hash, &[0; 4], size);
                if let Some(output) = output.as_deref_mut() {
                    output.seek(SeekFrom::Start(expanded_blocks * u64::from(block_size)))?;
                }
                progress.advance(size);
            }
            CRC if blocks == 0 && payload == 4 => {
                counts[3] += 1;
                let mut word = [0; 4];
                input.read_exact(&mut word)?;
                verify_crc(&hash, u32::from_le_bytes(word))?;
            }
            _ => anyhow::bail!("invalid or unsupported sparse chunk {kind:#06x} at {position:#x}"),
        }
        position += encoded;
    }
    ensure!(
        position == file_size,
        "unexpected data after the last sparse chunk"
    );
    ensure!(
        expanded_blocks == u64::from(total_blocks),
        "sparse block count mismatch"
    );
    if checksum != 0 {
        verify_crc(&hash, checksum)?;
    }
    if let Some(output) = output {
        output.set_len(expanded_blocks * u64::from(block_size))?;
    }
    Ok(Summary {
        block_size,
        total_blocks,
        checksum,
        counts,
    })
}

fn verify_crc(hash: &Hasher, expected: u32) -> Result<()> {
    let calculated = hash.clone().finalize();
    ensure!(
        calculated == expected,
        "sparse CRC32 mismatch: expected {expected:08x}, got {calculated:08x}"
    );
    Ok(())
}

fn repeated_crc(hash: &mut Hasher, word: &[u8; 4], size: u64) {
    // CRC concatenation lets multi-gigabyte zero/fill chunks be checked without expanding them.
    let mut count = size / 4;
    let mut part = Hasher::new();
    part.update(word);
    while count > 0 {
        if count & 1 != 0 {
            hash.combine(&part);
        }
        count >>= 1;
        if count > 0 {
            part.combine(&part.clone());
        }
    }
}

fn write_fill(
    file: &mut File,
    packet: &mut [u8],
    word: &[u8; 4],
    mut size: u64,
    progress: &Counter,
) -> io::Result<()> {
    packet.as_chunks_mut::<4>().0.fill(*word);
    while size > 0 {
        let count = size.min(packet.len() as u64) as usize;
        file.write_all(&packet[..count])?;
        size -= count as u64;
        progress.advance(count as u64);
    }
    Ok(())
}

#[cfg(feature = "sparse")]
fn encode(path: &Path, output: &mut File, block_size: u32, crc: bool) -> Result<()> {
    ensure!(
        (4..=1024 * 1024).contains(&block_size) && block_size.is_multiple_of(4),
        "block size must be a multiple of 4 through 1048576"
    );
    let mut input = BufReader::new(files::open(path)?);
    let size = input.get_ref().metadata()?.len();
    ensure!(
        size.is_multiple_of(u64::from(block_size)),
        "raw input length must be a multiple of the block size"
    );
    ensure!(
        usize::try_from(size).is_ok(),
        "raw input exceeds the host's address width"
    );
    let progress = progress::count(
        format_args!("Reading raw image {path:?}"),
        Unit::Bytes,
        None,
    );
    lp_sparse::writer::encode_raw_to_sparse(
        &mut progress.track(&mut input),
        output,
        block_size,
        crc,
    )?;
    Ok(())
}
