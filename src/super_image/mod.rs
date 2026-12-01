use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    thread,
};

use anyhow::{Context, Result, ensure};
use clap::builder::{OsStringValueParser, TypedValueParser};
use liblp::{
    LP_METADATA_GEOMETRY_MAGIC, LP_SECTOR_SIZE, LP_TARGET_TYPE_LINEAR, LP_TARGET_TYPE_ZERO,
    LpMetadata, LpMetadataExtent, LpMetadataGeometry, LpMetadataPartition, get_total_metadata_size,
    read_logical_partition_geometry, read_metadata, read_metadata_from_reader,
};
use lp_sparse::{
    CHUNK_HEADER_SIZE, SparseChunk, SparseReader, is_sparse_image, read_sparse_header,
};
use rayon::prelude::*;

use crate::{
    files,
    progress::{self, Counter, Unit},
};

mod pack;

pub use liblp::PartitionGroup;
pub use pack::{PackOptions, Partition, pack, repack};

#[derive(clap::Subcommand)]
pub enum Command {
    /// List devices, groups and logical partitions in a super image
    Info {
        image: PathBuf,
        #[arg(long, default_value_t = 0)]
        slot: u32,
    },
    /// Extract logical partitions from a single raw or sparse super image
    Extract {
        image: PathBuf,
        directory: PathBuf,
        #[arg(long, default_value_t = 0)]
        slot: u32,
        /// Extract only these partitions (repeatable or comma-separated)
        #[arg(short, long, value_delimiter = ',')]
        partition: Vec<String>,
        /// Limit workers extracting separate partitions (defaults to available CPUs)
        #[arg(long)]
        threads: Option<NonZeroUsize>,
    },
    /// Pack partition images into a raw or sparse super image
    Pack {
        output: PathBuf,
        #[command(flatten)]
        options: PackOptions,
    },
    /// Rebuild an image using the partition layout from a stock super image
    Repack {
        template: PathBuf,
        output: PathBuf,
        /// Directory with replacement NAME.img files
        #[arg(long)]
        images_dir: Option<PathBuf>,
        /// Override a partition image, or omit FILE to empty that partition
        #[arg(short, long, value_name = "NAME[=FILE]", value_parser = OsStringValueParser::new().try_map(pack::parse_partition))]
        partition: Vec<Partition>,
        /// Metadata slot to use as the template
        #[arg(long, default_value_t = 0)]
        slot: u32,
        /// Write Android sparse output
        #[arg(long)]
        sparse: bool,
    },
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Info { image, slot } => {
            crate::block::require_complete_sparse(&image)?;
            let mut input = BufReader::new(files::open(&image)?);
            if metadata_only(&mut input)? {
                return info(&read_metadata(&image, slot)?);
            }
            with_image(input, slot, |metadata, _, _| info(&metadata))
        }
        Command::Extract {
            image,
            directory,
            slot,
            partition,
            threads,
        } => unpack(&image, &directory, slot, &partition, threads),
        Command::Pack { output, options } => pack(&output, &options),
        Command::Repack {
            template,
            output,
            images_dir,
            partition,
            slot,
            sparse,
        } => repack(
            &template,
            &output,
            images_dir.as_deref(),
            &partition,
            slot,
            sparse,
        ),
    }
}

pub fn unpack(
    image: &Path,
    directory: &Path,
    slot: u32,
    partitions: &[String],
    threads: Option<NonZeroUsize>,
) -> Result<()> {
    progress::stage(format_args!("Reading super image metadata from {image:?}"));
    crate::block::require_complete_sparse(image)?;
    let mut input = BufReader::new(files::open(image)?);
    ensure!(
        !metadata_only(&mut input)?,
        "metadata-only super image has no partition data"
    );
    with_image(input, slot, |metadata, size, chunks| {
        extract(
            &metadata, image, size, chunks, directory, partitions, threads,
        )
    })
}

fn metadata_only(input: &mut (impl Read + Seek)) -> Result<bool> {
    let mut magic = [0; 4];
    input.read_exact(&mut magic)?;
    input.rewind()?;
    Ok(u32::from_le_bytes(magic) == LP_METADATA_GEOMETRY_MAGIC)
}

#[cfg(feature = "dump")]
pub(crate) fn is_sparse_super(path: &Path) -> Result<bool> {
    let input = files::open(path)?;
    let size = input.metadata()?.len();
    let mut sparse = open_sparse(BufReader::new(input), size)?;
    Ok(read_logical_partition_geometry(&mut sparse).is_ok())
}

fn with_image(
    mut input: BufReader<File>,
    slot: u32,
    operation: impl FnOnce(LpMetadata, u64, Option<&[SparseChunk]>) -> Result<()>,
) -> Result<()> {
    let file_size = input.get_ref().metadata()?.len();
    if is_sparse_image(&mut input)? {
        let mut sparse = open_sparse(input, file_size)?;
        let size = sparse.total_size();
        let metadata = full_metadata(&mut sparse, slot, size)?;
        operation(metadata, size, Some(sparse.chunks()))
    } else {
        let metadata = full_metadata(&mut input, slot, file_size)?;
        operation(metadata, file_size, None)
    }
}

fn open_sparse(
    mut input: BufReader<File>,
    file_size: u64,
) -> Result<SparseReader<BufReader<File>>> {
    let header = read_sparse_header(&mut input)?;
    ensure!(
        u64::from(header.total_chunks.get()) <= file_size / CHUNK_HEADER_SIZE as u64,
        "sparse chunk table exceeds input size"
    );
    let mut sparse = SparseReader::open(input)?;
    ensure!(
        sparse.chunks().iter().all(|chunk| match chunk {
            SparseChunk::Raw {
                data_offset,
                byte_len,
                ..
            } => data_offset
                .checked_add(*byte_len)
                .is_some_and(|end| end <= file_size),
            _ => true,
        }),
        "truncated sparse raw chunk"
    );
    let expected = sparse.header_checksum();
    if expected != 0 {
        let actual = sparse.compute_crc32()?;
        ensure!(
            actual == expected,
            "sparse header CRC32 mismatch: expected {expected:08x}, got {actual:08x}"
        );
    }
    Ok(sparse)
}

fn full_metadata(input: &mut (impl Read + Seek), slot: u32, size: u64) -> Result<LpMetadata> {
    let geometry = checked_geometry(input, size)?;
    if slot < 2 {
        return Ok(read_metadata_from_reader(input, slot)?);
    }
    // Virtual A/B can reserve a third metadata slot. It has no A/B name suffix.
    let metadata = read_metadata_copy(input, &geometry, slot)?;
    ensure!(
        metadata
            .partitions
            .iter()
            .all(|part| part.attributes & liblp::LP_PARTITION_ATTR_SLOT_SUFFIXED == 0)
            && metadata
                .groups
                .iter()
                .all(|group| group.flags & liblp::LP_GROUP_SLOT_SUFFIXED == 0)
            && metadata
                .block_devices
                .iter()
                .all(|device| device.flags & liblp::LP_BLOCK_DEVICE_SLOT_SUFFIXED == 0),
        "slot-suffixed metadata requires slot 0 or 1"
    );
    Ok(metadata)
}

fn checked_geometry(input: &mut (impl Read + Seek), size: u64) -> Result<LpMetadataGeometry> {
    let geometry = read_logical_partition_geometry(input)?;
    let metadata_bytes =
        u64::from(geometry.metadata_max_size) * u64::from(geometry.metadata_slot_count);
    ensure!(
        metadata_bytes <= size.saturating_sub(get_total_metadata_size(0, 0)) / 2,
        "super metadata region exceeds image size"
    );
    Ok(geometry)
}

fn read_metadata_copy(
    input: &mut (impl Read + Seek),
    geometry: &LpMetadataGeometry,
    slot: u32,
) -> Result<LpMetadata> {
    ensure!(
        slot < geometry.metadata_slot_count,
        "metadata slot {slot} is out of range"
    );
    liblp::read_primary_metadata(input, geometry, slot).or_else(|primary| {
        liblp::read_backup_metadata(input, geometry, slot)
            .with_context(|| format!("read backup metadata after primary failed: {primary}"))
    })
}

fn read_template(path: &Path, slot: u32) -> Result<(LpMetadata, bool)> {
    crate::block::require_complete_sparse(path)?;
    let mut input = BufReader::new(files::open(path)?);
    if metadata_only(&mut input)? {
        let metadata = liblp::read_from_image_file(path)?;
        ensure!(
            slot < metadata.geometry.metadata_slot_count,
            "metadata slot {slot} is out of range"
        );
        return Ok((metadata, true));
    }
    let size = input.get_ref().metadata()?.len();
    let metadata = if is_sparse_image(&mut input)? {
        let mut sparse = open_sparse(input, size)?;
        let size = sparse.total_size();
        let geometry = checked_geometry(&mut sparse, size)?;
        read_metadata_copy(&mut sparse, &geometry, slot)?
    } else {
        let geometry = checked_geometry(&mut input, size)?;
        read_metadata_copy(&mut input, &geometry, slot)?
    };
    Ok((metadata, false))
}

fn info(metadata: &LpMetadata) -> Result<()> {
    println!(
        "Metadata version: {}.{}",
        metadata.header.major_version, metadata.header.minor_version
    );
    println!("Metadata slots: {}", metadata.geometry.metadata_slot_count);
    println!(
        "Logical block size: {}",
        metadata.geometry.logical_block_size
    );
    for device in &metadata.block_devices {
        println!("Device {}: {} bytes", device.partition_name, device.size);
    }
    for group in &metadata.groups {
        println!("Group {}: maximum {} bytes", group.name, group.maximum_size);
    }
    for part in &metadata.partitions {
        let size = extents(metadata, part)
            .iter()
            .try_fold(0u64, |size, extent| {
                size.checked_add(sector_bytes(extent.num_sectors)?)
                    .context("logical partition size overflow")
            })?;
        let group = &metadata.groups[part.group_index as usize];
        println!(
            "Partition {}: {size} bytes, group {}",
            part.name, group.name
        );
    }
    Ok(())
}

fn extents<'a>(metadata: &'a LpMetadata, part: &LpMetadataPartition) -> &'a [LpMetadataExtent] {
    let start = part.first_extent_index as usize;
    &metadata.extents[start..start + part.num_extents as usize]
}

fn sector_bytes(sectors: u64) -> Result<u64> {
    sectors
        .checked_mul(LP_SECTOR_SIZE)
        .context("sector offset or size overflow")
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn extract(
    metadata: &LpMetadata,
    image: &Path,
    image_size: u64,
    chunks: Option<&[SparseChunk]>,
    directory: &Path,
    selection: &[String],
    threads: Option<NonZeroUsize>,
) -> Result<()> {
    ensure!(
        metadata.block_devices.len() == 1,
        "extraction requires a super image backed by one block device"
    );
    let mut partitions = BTreeMap::new();
    for part in &metadata.partitions {
        ensure!(
            valid_name(&part.name),
            "invalid logical partition name {:?}",
            part.name
        );
        ensure!(
            partitions.insert(part.name.as_str(), part).is_none(),
            "duplicate logical partition name {:?}",
            part.name
        );
    }
    let selected: BTreeSet<&str> = if selection.is_empty() {
        partitions.keys().copied().collect()
    } else {
        selection.iter().map(String::as_str).collect()
    };
    let jobs = selected
        .into_iter()
        .map(|name| {
            partitions
                .get(name)
                .copied()
                .with_context(|| format!("unknown logical partition {name:?}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let workers = threads
        .or_else(|| thread::available_parallelism().ok())
        .map_or(1, NonZeroUsize::get)
        .min(jobs.len());
    let progress = progress::count(
        format_args!("Extracting super partitions from {image:?}"),
        Unit::Items("partitions"),
        Some(jobs.len() as u64),
    );
    let reporter = progress::reporter();
    files::directory(directory, |directory| {
        let extract = |&part: &&LpMetadataPartition| -> Result<()> {
            let bytes = extents(metadata, part)
                .iter()
                .try_fold(0u64, |size, extent| {
                    size.checked_add(extent.num_sectors.checked_mul(LP_SECTOR_SIZE)?)
                });
            let step = reporter.count(
                format_args!("Extracting super partition {}", part.name),
                Unit::Bytes,
                bytes,
            );
            let result = (|| {
                let mut input = files::open(image)?;
                let mut output = File::create_new(directory.join(format!("{}.img", part.name)))?;
                write_partition(
                    metadata,
                    part,
                    &mut input,
                    image_size,
                    chunks,
                    &mut output,
                    &step.counter(),
                )
            })();
            step.finish(result.is_ok());
            result.with_context(|| format!("extract logical partition {:?}", part.name))?;
            progress.advance(1);
            Ok(())
        };
        if workers <= 1 {
            jobs.iter().try_for_each(extract)
        } else {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .context("create super extraction workers")?;
            pool.install(|| jobs.par_iter().try_for_each(extract))
        }
    })
}

fn write_partition(
    metadata: &LpMetadata,
    part: &LpMetadataPartition,
    input: &mut File,
    image_size: u64,
    chunks: Option<&[SparseChunk]>,
    output: &mut File,
    progress: &Counter,
) -> Result<()> {
    let device = &metadata.block_devices[0];
    let mut position = 0u64;
    let mut fill_buffer = vec![0; chunks.map_or(0, |_| 64 * 1024)];
    for extent in extents(metadata, part) {
        let size = sector_bytes(extent.num_sectors)?;
        position = position
            .checked_add(size)
            .context("logical partition size overflow")?;
        match extent.target_type {
            LP_TARGET_TYPE_LINEAR => {
                let start = sector_bytes(extent.target_data)?;
                let end = start.checked_add(size).context("linear extent overflow")?;
                ensure!(
                    extent.target_data >= device.first_logical_sector
                        && end <= image_size.min(device.size),
                    "linear extent exceeds the available block device data"
                );
                if let Some(chunks) = chunks {
                    copy_sparse(
                        input,
                        output,
                        chunks,
                        start,
                        end,
                        &mut fill_buffer,
                        progress,
                    )?;
                } else {
                    copy_raw(input, output, start, size, progress)?;
                }
            }
            LP_TARGET_TYPE_ZERO => {
                output.seek(SeekFrom::Start(position))?;
                progress.advance(size);
            }
            other => anyhow::bail!("unsupported logical extent type {other}"),
        }
    }
    output.set_len(position)?;
    Ok(())
}

fn copy_raw(
    input: &mut File,
    output: &mut File,
    start: u64,
    size: u64,
    progress: &Counter,
) -> Result<()> {
    input.seek(SeekFrom::Start(start))?;
    ensure!(
        progress.copy(input, output, size)? == size,
        "truncated extent"
    );
    Ok(())
}

fn copy_sparse(
    input: &mut File,
    output: &mut File,
    chunks: &[SparseChunk],
    mut start: u64,
    end: u64,
    buffer: &mut [u8],
    progress: &Counter,
) -> Result<()> {
    let first = chunks.partition_point(|chunk| chunk.output_offset() + chunk.byte_len() <= start);
    for chunk in &chunks[first..] {
        if start == end {
            break;
        }
        let offset = chunk.output_offset();
        ensure!(offset <= start, "unmapped sparse extent");
        let next = end.min(offset + chunk.byte_len());
        let size = next - start;
        match *chunk {
            SparseChunk::Raw { data_offset, .. } => {
                copy_raw(
                    input,
                    output,
                    data_offset + (start - offset),
                    size,
                    progress,
                )?;
            }
            SparseChunk::DontCare { .. } => {
                output.seek_relative(i64::try_from(size)?)?;
                progress.advance(size);
            }
            SparseChunk::Fill { mut fill_bytes, .. } => {
                fill_bytes.rotate_left(((start - offset) % 4) as usize);
                buffer.as_chunks_mut::<4>().0.fill(fill_bytes);
                let mut left = size;
                while left > 0 {
                    let len = left.min(buffer.len() as u64) as usize;
                    output.write_all(&buffer[..len])?;
                    left -= len as u64;
                    progress.advance(len as u64);
                }
            }
        }
        start = next;
    }
    ensure!(start == end, "truncated sparse extent");
    Ok(())
}
