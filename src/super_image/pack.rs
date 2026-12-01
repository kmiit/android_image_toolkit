use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    io::BufReader,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use clap::builder::{OsStringValueParser, TypedValueParser};
use liblp::{
    BlockDeviceInfo, ImageBuilder, LP_DEFAULT_GROUP, LP_PARTITION_ATTR_READONLY,
    LP_PARTITION_ATTR_SLOT_SUFFIXED, LpMetadata, MetadataBuilder, PartitionGroup,
};
use lp_sparse::is_sparse_image;

use crate::{files, progress};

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
        progress::stage(format_args!("Preparing super partition {}", part.name));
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
            let size = image_size(image, BLOCK_SIZE)
                .with_context(|| format!("read partition image {}", image.display()))?;
            if size != 0 {
                builder.resize_partition(&part.name, size)?;
                images.insert(part.name.clone(), image.clone());
            }
        }
    }
    write_image(output, &builder.export()?, &images, options.sparse)
}

/// Rebuild a single-device super image using one metadata slot as the layout template.
pub fn repack(
    template: &Path,
    output: &Path,
    images_dir: Option<&Path>,
    replacements: &[Partition],
    slot: u32,
    sparse: bool,
) -> Result<()> {
    progress::stage(format_args!("Reading super template {template:?}"));
    let (mut metadata, empty) = super::read_template(template, slot)?;
    ensure!(
        metadata.block_devices.len() == 1,
        "super repack requires a single block device"
    );
    if let Some(directory) = images_dir {
        ensure!(
            directory.is_dir(),
            "{} is not a directory",
            directory.display()
        );
    }

    let block_size = metadata.geometry.logical_block_size;
    let mut replacements_by_name = HashMap::new();
    for part in replacements {
        ensure!(
            part.group.is_none(),
            "repack uses the group stored in the template"
        );
        ensure!(
            replacements_by_name
                .insert(part.name.as_str(), &part.image)
                .is_none(),
            "duplicate replacement {:?}",
            part.name
        );
    }
    let mut images = HashMap::new();
    let mut missing = Vec::new();
    for part in &mut metadata.partitions {
        ensure!(
            valid_name(&part.name),
            "invalid partition name {:?}",
            part.name
        );
        let name = if part.attributes & LP_PARTITION_ATTR_SLOT_SUFFIXED == 0 {
            part.name.clone()
        } else {
            format!("{}{}", part.name, liblp::slot_suffix_for_slot_number(slot)?)
        };
        let original_has_data = part.num_extents != 0;
        part.first_extent_index = 0;
        part.num_extents = 0;

        if let Some(image) = replacements_by_name.remove(name.as_str()) {
            if let Some(image) = image {
                images.insert(part.name.clone(), image.clone());
            }
            continue;
        }
        if let Some(directory) = images_dir {
            let image = directory.join(format!("{name}.img"));
            if image.try_exists()? {
                images.insert(part.name.clone(), image);
                continue;
            }
        }
        if original_has_data {
            ensure!(
                !empty,
                "template has no image data for {name:?}; supply a replacement"
            );
            missing.push((part.name.clone(), name));
        }
    }
    ensure!(
        replacements_by_name.is_empty(),
        "unknown replacement partitions: {:?}",
        replacements_by_name.keys()
    );
    metadata.extents.clear();

    let temporary = if missing.is_empty() {
        None
    } else {
        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let temporary = tempfile::tempdir_in(parent)?;
        let directory = temporary.path().join("partitions");
        let names: Vec<_> = missing.iter().map(|(_, name)| name.clone()).collect();
        super::unpack(template, &directory, slot, &names, None)?;
        for (stored_name, name) in missing {
            images.insert(stored_name, directory.join(format!("{name}.img")));
        }
        Some(temporary)
    };

    let mut builder = MetadataBuilder::from_metadata(&metadata)?;
    // Allocate in partition table order so extents stay ordered on the device.
    for part in &metadata.partitions {
        if let Some(image) = images.get(&part.name) {
            progress::stage(format_args!("Preparing super partition {}", part.name));
            let size = image_size(image, block_size)
                .with_context(|| format!("read partition image {}", image.display()))?;
            if size == 0 {
                images.remove(&part.name);
            } else {
                builder.resize_partition(&part.name, size)?;
            }
        }
    }
    let mut rebuilt = builder.export()?;
    for (new, original) in rebuilt.groups.iter_mut().zip(metadata.groups) {
        new.flags = original.flags;
    }
    let result = write_image(output, &rebuilt, &images, sparse);
    drop(temporary);
    result
}

fn write_image(
    output: &Path,
    metadata: &LpMetadata,
    images: &HashMap<String, PathBuf>,
    sparse: bool,
) -> Result<()> {
    files::write_named(output, |temporary| {
        progress::stage(format_args!("Building super image layout for {output:?}"));
        let mut builder = ImageBuilder::new(
            metadata,
            metadata.geometry.logical_block_size,
            images,
            sparse,
        )?;
        builder.build()?;
        progress::stage(format_args!("Writing super image {output:?}"));
        builder.export(temporary.path())?;
        Ok(())
    })
}

fn image_size(path: &Path, block_size: u32) -> Result<u64> {
    crate::block::require_complete_sparse(path)?;
    let mut input = BufReader::new(files::open(path)?);
    let size = input.get_ref().metadata()?.len();
    if is_sparse_image(&mut input)? {
        let sparse = open_sparse(input, size)?;
        ensure!(
            sparse.block_size() == block_size,
            "convert sparse images with a block size other than {block_size} to raw first"
        );
        return Ok(sparse.total_size());
    }
    ensure!(
        size.is_multiple_of(u64::from(block_size)),
        "raw image size must be a multiple of {block_size} bytes"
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

pub(super) fn parse_partition(spec: OsString) -> Result<Partition> {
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
