use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use liblp::{
    LP_METADATA_GEOMETRY_MAGIC, LP_SECTOR_SIZE, LP_TARGET_TYPE_LINEAR, LP_TARGET_TYPE_ZERO,
    LpMetadata, LpMetadataExtent, LpMetadataPartition, get_total_metadata_size,
    read_logical_partition_geometry, read_metadata, read_metadata_from_reader,
};
use lp_sparse::{
    CHUNK_HEADER_SIZE, SparseChunk, SparseReader, is_sparse_image, read_sparse_header,
};

use crate::files;

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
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
    },
}

pub fn run(args: Args) -> Result<()> {
    match args.command {
        Command::Info { image, slot } => {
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
        } => {
            let mut input = BufReader::new(files::open(&image)?);
            ensure!(
                !metadata_only(&mut input)?,
                "metadata-only super image has no partition data"
            );
            with_image(input, slot, |metadata, input, size| {
                extract(&metadata, input, size, &directory, &partition)
            })
        }
    }
}

fn metadata_only(input: &mut (impl Read + Seek)) -> Result<bool> {
    let mut magic = [0; 4];
    input.read_exact(&mut magic)?;
    input.rewind()?;
    Ok(u32::from_le_bytes(magic) == LP_METADATA_GEOMETRY_MAGIC)
}

trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

fn with_image(
    mut input: BufReader<File>,
    slot: u32,
    operation: impl FnOnce(LpMetadata, &mut dyn ReadSeek, u64) -> Result<()>,
) -> Result<()> {
    let file_size = input.get_ref().metadata()?.len();
    let (mut input, size): (Box<dyn ReadSeek>, _) = if is_sparse_image(&mut input)? {
        let header = read_sparse_header(&mut input)?;
        ensure!(
            u64::from(header.total_chunks.get()) <= file_size / CHUNK_HEADER_SIZE as u64,
            "sparse chunk table exceeds input size"
        );
        let sparse = SparseReader::open(input)?;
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
        let size = sparse.total_size();
        (Box::new(sparse), size)
    } else {
        (Box::new(input), file_size)
    };

    let geometry = read_logical_partition_geometry(&mut input)?;
    let metadata_bytes =
        u64::from(geometry.metadata_max_size) * u64::from(geometry.metadata_slot_count);
    let reserved = get_total_metadata_size(0, 0);
    ensure!(
        metadata_bytes <= size.saturating_sub(reserved) / 2,
        "super metadata region exceeds image size"
    );
    let metadata = read_metadata_from_reader(&mut input, slot)?;
    operation(metadata, input.as_mut(), size)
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

fn extract(
    metadata: &LpMetadata,
    input: &mut dyn ReadSeek,
    image_size: u64,
    directory: &Path,
    selection: &[String],
) -> Result<()> {
    ensure!(
        metadata.block_devices.len() == 1,
        "extraction requires a super image backed by one block device"
    );
    let mut partitions = BTreeMap::new();
    for part in &metadata.partitions {
        ensure!(
            !part.name.is_empty()
                && part
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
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
    for name in &selected {
        ensure!(
            partitions.contains_key(name),
            "unknown logical partition {name:?}"
        );
    }
    files::directory(directory, |directory| {
        for name in selected {
            let mut output = File::create_new(directory.join(format!("{name}.img")))?;
            write_partition(metadata, partitions[name], input, image_size, &mut output)
                .with_context(|| format!("extract logical partition {name:?}"))?;
        }
        Ok(())
    })
}

fn write_partition(
    metadata: &LpMetadata,
    part: &LpMetadataPartition,
    input: &mut dyn ReadSeek,
    image_size: u64,
    output: &mut File,
) -> Result<()> {
    let device = &metadata.block_devices[0];
    let mut position = 0u64;
    for extent in extents(metadata, part) {
        let size = sector_bytes(extent.num_sectors)?;
        position = position
            .checked_add(size)
            .context("logical partition size overflow")?;
        match extent.target_type {
            LP_TARGET_TYPE_LINEAR => {
                let start = sector_bytes(extent.target_data)?;
                ensure!(
                    extent.target_data >= device.first_logical_sector
                        && start
                            .checked_add(size)
                            .is_some_and(|end| end <= image_size.min(device.size)),
                    "linear extent exceeds the available block device data"
                );
                input.seek(SeekFrom::Start(start))?;
                ensure!(
                    io::copy(&mut (&mut *input).take(size), output)? == size,
                    "truncated extent"
                );
            }
            LP_TARGET_TYPE_ZERO => {
                output.seek(SeekFrom::Start(position))?;
            }
            other => anyhow::bail!("unsupported logical extent type {other}"),
        }
    }
    output.set_len(position)?;
    Ok(())
}
