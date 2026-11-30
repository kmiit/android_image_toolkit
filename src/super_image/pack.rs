use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    io::BufReader,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use clap::builder::{OsStringValueParser, TypedValueParser};
use liblp::{
    BlockDeviceInfo, LP_DEFAULT_GROUP, LP_PARTITION_ATTR_READONLY, MetadataBuilder, PartitionGroup,
    write_to_image_file,
};
use lp_sparse::is_sparse_image;

use crate::files;

use super::{open_sparse, valid_name};

const BLOCK_SIZE: u32 = 4096;

#[derive(Clone, Debug)]
pub struct Partition {
    pub name: String,
    pub group: Option<String>,
    /// An absent image creates an empty partition entry, for example system_b.
    pub image: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct PackOptions {
    /// Size of the physical super partition in bytes.
    #[arg(long)]
    pub device_size: u64,
    /// Name of the physical block device.
    #[arg(long, default_value = "super")]
    pub super_name: String,
    /// Maximum bytes reserved for each metadata copy.
    #[arg(long, default_value_t = 65536)]
    pub metadata_size: u32,
    /// Number of metadata slots to write.
    #[arg(long, default_value_t = 2)]
    pub metadata_slots: u32,
    /// Partition alignment in bytes.
    #[arg(long, default_value_t = 1048576)]
    pub alignment: u32,
    /// Set the Virtual A/B metadata flag.
    #[arg(long)]
    pub virtual_ab: bool,
    /// Write Android sparse output.
    #[arg(long)]
    pub sparse: bool,
    /// Define a group with a maximum size in bytes. Repeat for each group.
    #[arg(short, long = "group", value_name = "NAME:SIZE", value_parser = parse_group)]
    pub groups: Vec<PartitionGroup>,
    /// Add a read-only partition. Omit the file for an empty slot entry.
    #[arg(short, long = "partition", value_name = "NAME[:GROUP][=FILE]", required = true,
        value_parser = OsStringValueParser::new().try_map(parse_partition))]
    pub partitions: Vec<Partition>,
}

/// Build a single-device super image from raw or 4096-byte-block sparse partition images.
pub fn pack(output: &Path, options: &PackOptions) -> Result<()> {
    ensure!(
        !options.partitions.is_empty(),
        "specify at least one partition"
    );
    ensure!(
        valid_name(&options.super_name),
        "invalid super device name {:?}",
        options.super_name
    );
    ensure!(
        (1..=3).contains(&options.metadata_slots),
        "metadata slots must be between 1 and 3"
    );
    ensure!(
        options.metadata_size >= BLOCK_SIZE && options.metadata_size.is_multiple_of(BLOCK_SIZE),
        "metadata size must be a nonzero multiple of {BLOCK_SIZE} bytes"
    );
    ensure!(
        options.alignment.is_multiple_of(BLOCK_SIZE),
        "alignment must be a multiple of {BLOCK_SIZE} bytes"
    );
    let device = BlockDeviceInfo::new(
        &options.super_name,
        options.device_size,
        options.alignment,
        0,
        BLOCK_SIZE,
    );
    let mut builder = MetadataBuilder::new(
        &[device],
        &options.super_name,
        options.metadata_size,
        options.metadata_slots,
    )?;
    builder.set_virtual_ab_device_flag(options.virtual_ab);

    for group in &options.groups {
        ensure!(
            valid_name(&group.name),
            "invalid group name {:?}",
            group.name
        );
        builder.add_group(&group.name, group.maximum_size)?;
    }
    let mut images = HashMap::new();
    for part in &options.partitions {
        ensure!(
            valid_name(&part.name),
            "invalid partition name {:?}",
            part.name
        );
        builder.add_partition(
            &part.name,
            part.group.as_deref().unwrap_or(LP_DEFAULT_GROUP),
            LP_PARTITION_ATTR_READONLY,
        )?;
        if let Some(image) = &part.image {
            let size = image_size(image)
                .with_context(|| format!("read partition image {}", image.display()))?;
            if size != 0 {
                builder.resize_partition(&part.name, size)?;
                images.insert(part.name.clone(), image.clone());
            }
        }
    }
    let metadata = builder.export()?;
    files::write_named(output, |output| {
        write_to_image_file(
            output.path(),
            &metadata,
            BLOCK_SIZE,
            &images,
            options.sparse,
        )?;
        Ok(())
    })
}

fn image_size(path: &Path) -> Result<u64> {
    let mut input = BufReader::new(files::open(path)?);
    let size = input.get_ref().metadata()?.len();
    if is_sparse_image(&mut input)? {
        let sparse = open_sparse(input, size)?;
        ensure!(
            sparse.block_size() == BLOCK_SIZE,
            "convert sparse images with a block size other than {BLOCK_SIZE} to raw first"
        );
        return Ok(sparse.total_size());
    }
    ensure!(
        size.is_multiple_of(u64::from(BLOCK_SIZE)),
        "raw image size must be a multiple of {BLOCK_SIZE} bytes"
    );
    Ok(size)
}

fn parse_group(spec: &str) -> Result<PartitionGroup> {
    let (name, size) = spec.split_once(':').context("expected NAME:SIZE")?;
    Ok(PartitionGroup {
        name: name.to_owned(),
        maximum_size: size.parse().context("invalid group size in bytes")?,
    })
}

fn parse_partition(spec: OsString) -> Result<Partition> {
    let bytes = spec.as_encoded_bytes();
    let separator = bytes.iter().position(|&b| b == b'=').unwrap_or(bytes.len());
    let name = std::str::from_utf8(&bytes[..separator])?;
    let (name, group) = name
        .split_once(':')
        .map_or((name, None), |(name, group)| (name, Some(group)));
    let image = if let Some(path) = bytes.get(separator + 1..) {
        ensure!(!path.is_empty(), "missing image path for {name:?}");
        // The ASCII separator is a boundary in the platform string encoding.
        Some(PathBuf::from(unsafe {
            OsStr::from_encoded_bytes_unchecked(path)
        }))
    } else {
        None
    };
    Ok(Partition {
        name: name.to_owned(),
        group: group.map(str::to_owned),
        image,
    })
}
