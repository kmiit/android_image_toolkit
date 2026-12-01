use std::{
    collections::{BTreeMap, HashSet},
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use lzma_rust2::{CheckType, XzOptions, XzWriter};
use prost::Message;
use sha2::{Digest, Sha256};
use unpayload::metadata::{
    DeltaArchiveManifest, DynamicPartitionGroup, DynamicPartitionMetadata, Extent,
    InstallOperation, OperationType, PartitionInfo, PartitionUpdate,
};

use crate::{
    files,
    progress::{self, Unit},
};

use super::ota;

const BLOCK: usize = 4096;
const CHUNK: usize = 2 * 1024 * 1024;
const SPARSE_MAGIC: [u8; 4] = 0xed26ff3a_u32.to_le_bytes();

pub fn run(
    output: &Path,
    partitions: &[OsString],
    source_dir: Option<&Path>,
    minor_version: Option<u32>,
    ota_metadata: Option<&Path>,
    dynamic_partitions: Option<&Path>,
    #[cfg(feature = "payload-sign")] signing: Option<&super::ota_signature::Signing>,
) -> Result<()> {
    let mut names = HashSet::new();
    let mut images = Vec::new();
    let minor_version = match (source_dir, minor_version) {
        (Some(_), None) => 3,
        (Some(_), Some(version @ (3 | 4))) => version,
        (None, None) => 0,
        _ => anyhow::bail!("minor version 3 or 4 requires a source directory"),
    };
    let mut manifest = DeltaArchiveManifest {
        block_size: Some(BLOCK as u32),
        minor_version: Some(minor_version),
        ..Default::default()
    };
    let ota = ota_metadata
        .map(|path| ota::Metadata::read(path, source_dir.is_some()))
        .transpose()?;
    if let Some(ota) = &ota {
        manifest.max_timestamp = Some(ota.timestamp());
        manifest.security_patch_level = ota.security_patch_level().map(str::to_owned);
    }
    let mut blob_offset = 0;
    let mut buffer = vec![0; CHUNK];
    let mut old_buffer = source_dir.map(|_| vec![0; CHUNK]);
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut compressed = tempfile::tempfile_in(parent).context("stage compressed OTA blocks")?;

    for spec in partitions {
        let (name, path) = parse_spec(spec)?;
        ensure!(names.insert(name.clone()), "duplicate partition {name:?}");
        let mut image = files::open(Path::new(&path))?;
        let mut source = source_dir
            .map(|dir| files::open(&dir.join(format!("{name}.img"))))
            .transpose()?;
        let source = source.as_mut().zip(old_buffer.as_deref_mut());
        let update = describe(
            &mut image,
            source,
            name,
            &mut blob_offset,
            &mut buffer,
            &mut compressed,
            minor_version >= 4,
        )
        .with_context(|| format!("index {}", Path::new(&path).display()))?;
        images.push(image);
        manifest.partitions.push(update);
    }
    if let Some(path) = dynamic_partitions {
        progress::stage(format_args!("Reading dynamic partition layout {path:?}"));
        manifest.dynamic_partition_metadata = Some(
            read_dynamic_layout(path, &manifest.partitions)
                .with_context(|| format!("read dynamic partition layout {}", path.display()))?,
        );
    }

    let manifest_bytes = manifest.encode_to_vec();
    compressed.rewind()?;

    let mut write_data = |output: &mut dyn Write| -> Result<()> {
        for (image, partition) in images.iter_mut().zip(&manifest.partitions) {
            let progress = progress::count(
                format_args!("Writing payload data for {}", partition.partition_name),
                Unit::Bytes,
                unpayload::partition::new_size(partition),
            );
            image.rewind()?;
            for operation in &partition.operations {
                let size = operation.dst_extents[0].num_blocks.unwrap() as usize * BLOCK;
                let kind = operation.r#type();
                if kind == OperationType::ReplaceXz {
                    image.seek_relative(size as i64)?;
                    let length = operation.data_length.unwrap();
                    ensure!(
                        io::copy(&mut Read::by_ref(&mut compressed).take(length), output)?
                            == length,
                        "truncated staged compressed data"
                    );
                    progress.advance(size as u64);
                    continue;
                }
                let chunk = &mut buffer[..size];
                image.read_exact(chunk)?;
                if kind == OperationType::Zero {
                    ensure!(
                        chunk.iter().all(|&byte| byte == 0),
                        "partition {} changed during packing",
                        partition.partition_name
                    );
                    progress.advance(size as u64);
                    continue;
                }
                let copied = kind == OperationType::SourceCopy;
                let expected = if copied {
                    operation.src_sha256_hash()
                } else {
                    operation.data_sha256_hash()
                };
                ensure!(
                    Sha256::digest(&*chunk).as_slice() == expected,
                    "partition {} changed during packing",
                    partition.partition_name
                );
                if !copied {
                    output.write_all(chunk)?;
                }
                progress.advance(size as u64);
            }
            ensure!(
                image.read(&mut buffer[..1])? == 0,
                "partition {} grew during packing",
                partition.partition_name
            );
        }
        Ok(())
    };
    #[cfg(feature = "payload-sign")]
    if let Some(signing) = signing {
        let signed = super::sign::SignedPayload::new(&manifest_bytes, blob_offset, &signing.key)?;
        return files::write(output, |output| {
            if let Some(ota) = ota {
                ota.write(
                    output,
                    &signed.header,
                    signed.metadata_signature_size(),
                    signed.body_size(blob_offset)?,
                    |output| signed.write_body(output, write_data),
                )?;
                if let Some(certificate) = &signing.certificate {
                    super::ota_signature::sign_file(output, &signing.key, certificate)?;
                }
                Ok(())
            } else {
                output.write_all(&signed.header)?;
                signed.write_body(output, write_data)
            }
        });
    }
    let header = payload_header(&manifest_bytes, 0);
    files::write(output, |output| {
        if let Some(ota) = ota {
            ota.write(output, &header, 0, blob_offset, write_data)
        } else {
            output.write_all(&header)?;
            write_data(output)
        }
    })
}

pub(super) fn payload_header(manifest: &[u8], metadata_signature_size: u32) -> Vec<u8> {
    let mut header = Vec::with_capacity(24 + manifest.len());
    header.extend_from_slice(b"CrAU");
    header.extend_from_slice(&2u64.to_be_bytes());
    header.extend_from_slice(&(manifest.len() as u64).to_be_bytes());
    header.extend_from_slice(&metadata_signature_size.to_be_bytes());
    header.extend_from_slice(manifest);
    header
}

fn read_dynamic_layout(
    path: &Path,
    images: &[PartitionUpdate],
) -> Result<DynamicPartitionMetadata> {
    let mut fields = BTreeMap::new();
    for line in BufReader::new(files::open(path)?).lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').context("expected KEY=VALUE")?;
        ensure!(
            fields
                .insert(key.trim().to_owned(), value.trim().to_owned())
                .is_none(),
            "duplicate dynamic layout key {key:?}"
        );
    }
    let enabled = |name| match fields.get(name).map(String::as_str) {
        None | Some("false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        Some(value) => anyhow::bail!("invalid boolean {name}={value}"),
    };
    let snapshot_enabled = enabled("virtual_ab")?;
    ensure!(
        !enabled("virtual_ab_compression")?,
        "this packer supports dynamic partition layouts and uncompressed Virtual A/B snapshots"
    );

    let group_names = fields
        .get("super_partition_groups")
        .context("missing super_partition_groups")?;
    let sizes: BTreeMap<_, _> = images
        .iter()
        .map(|p| {
            (
                p.partition_name.as_str(),
                p.new_partition_info.as_ref().unwrap().size.unwrap(),
            )
        })
        .collect();
    let mut groups = Vec::new();
    let mut seen_groups = HashSet::new();
    let mut seen_partitions = HashSet::new();
    for group in group_names.split_ascii_whitespace() {
        ensure!(
            seen_groups.insert(group),
            "duplicate dynamic partition group {group:?}"
        );
        let size: u64 = fields
            .get(&format!("super_{group}_group_size"))
            .or_else(|| fields.get(&format!("{group}_size")))
            .with_context(|| format!("missing size for dynamic partition group {group:?}"))?
            .parse()
            .with_context(|| format!("invalid size for group {group:?}"))?;
        let partitions = fields
            .get(&format!("super_{group}_partition_list"))
            .or_else(|| fields.get(&format!("{group}_partition_list")))
            .map(String::as_str)
            .unwrap_or("");
        let mut sum = 0u64;
        let mut partition_names = Vec::new();
        for name in partitions.split_ascii_whitespace() {
            ensure!(
                seen_partitions.insert(name),
                "partition {name:?} appears more than once"
            );
            let length = sizes
                .get(name)
                .with_context(|| format!("missing target image for dynamic partition {name:?}"))?;
            sum = sum
                .checked_add(*length)
                .context("dynamic partition group size overflow")?;
            partition_names.push(name.to_owned());
        }
        ensure!(
            sum <= size,
            "partition images exceed the size of group {group:?}"
        );
        groups.push(DynamicPartitionGroup {
            name: group.to_owned(),
            size: Some(size),
            partition_names,
        });
    }
    ensure!(!groups.is_empty(), "dynamic partition layout has no groups");
    if let Some(partitions) = fields.get("dynamic_partition_list") {
        let listed: HashSet<_> = partitions.split_ascii_whitespace().collect();
        ensure!(
            listed == seen_partitions,
            "dynamic_partition_list differs from the group partition lists"
        );
    }
    Ok(DynamicPartitionMetadata {
        groups,
        snapshot_enabled: Some(snapshot_enabled),
        vabc_enabled: Some(false),
        ..Default::default()
    })
}

fn parse_spec(spec: &OsStr) -> Result<(String, OsString)> {
    let bytes = spec.as_encoded_bytes();
    let separator = bytes
        .iter()
        .position(|&byte| byte == b'=')
        .context("expected NAME=FILE")?;
    let name = std::str::from_utf8(&bytes[..separator])?;
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "invalid partition name {name:?}"
    );
    ensure!(
        separator + 1 < bytes.len(),
        "missing image path for {name:?}"
    );
    // Splitting on an ASCII delimiter leaves both sides at valid encoding boundaries.
    let path = unsafe { OsString::from_encoded_bytes_unchecked(bytes[separator + 1..].to_vec()) };
    Ok((name.to_owned(), path))
}

fn describe(
    image: &mut File,
    source: Option<(&mut File, &mut [u8])>,
    name: String,
    blob_offset: &mut u64,
    buffer: &mut [u8],
    compressed: &mut File,
    zero_allowed: bool,
) -> Result<PartitionUpdate> {
    let size = raw_size(image)?;
    let progress = progress::count(
        format_args!("Preparing OTA partition {name:?}"),
        Unit::Bytes,
        Some(size),
    );
    let mut source = source
        .map(|(image, bytes)| -> Result<_> {
            Ok((
                raw_size(image).context("invalid source image")?,
                Sha256::new(),
                image,
                bytes,
            ))
        })
        .transpose()?;
    let mut digest = Sha256::new();
    let mut offset = 0;
    let mut operations = Vec::new();
    while offset < size {
        let length = (size - offset).min(buffer.len() as u64);
        let bytes = &mut buffer[..length as usize];
        image.read_exact(bytes)?;
        digest.update(&*bytes);
        let old = if let Some((source_size, hash, source, old_buffer)) = &mut source {
            let old_length = source_size.saturating_sub(offset).min(length) as usize;
            let old = &mut old_buffer[..old_length];
            source.read_exact(old)?;
            hash.update(&*old);
            &*old
        } else {
            &[]
        };
        let action = |block: usize| {
            let at = block * BLOCK;
            let new = &bytes[at..at + BLOCK];
            if zero_allowed && new.iter().all(|&byte| byte == 0) {
                OperationType::Zero
            } else if old.get(at..at + BLOCK).is_some_and(|data| data == new) {
                OperationType::SourceCopy
            } else {
                OperationType::Replace
            }
        };
        let blocks = bytes.len() / BLOCK;
        let mut start = 0;
        while start < blocks {
            let kind = action(start);
            let mut end = start + 1;
            while end < blocks && action(end) == kind {
                end += 1;
            }
            let data = &bytes[start * BLOCK..end * BLOCK];
            let extent = Extent {
                start_block: Some(offset / BLOCK as u64 + start as u64),
                num_blocks: Some((end - start) as u64),
            };
            let mut operation = InstallOperation {
                r#type: kind as i32,
                dst_extents: vec![extent],
                ..Default::default()
            };
            match kind {
                OperationType::Zero => {}
                OperationType::SourceCopy => {
                    operation.src_extents.push(extent);
                    operation.src_sha256_hash = Some(Sha256::digest(data).to_vec());
                }
                _ => {
                    let encoded = compress_replace(data)?;
                    let data = if encoded.len() < data.len() {
                        operation.r#type = OperationType::ReplaceXz as i32;
                        compressed.write_all(&encoded)?;
                        encoded.as_slice()
                    } else {
                        data
                    };
                    operation.data_offset = Some(*blob_offset);
                    operation.data_length = Some(data.len() as u64);
                    operation.data_sha256_hash = Some(Sha256::digest(data).to_vec());
                    *blob_offset = blob_offset
                        .checked_add(data.len() as u64)
                        .context("payload exceeds the format's size limit")?;
                }
            }
            operations.push(operation);
            start = end;
        }
        offset += length;
        progress.advance(length);
    }
    let old_partition_info = source
        .map(|(source_size, mut hash, source, buffer)| -> Result<_> {
            let mut remaining = source_size.saturating_sub(size);
            let progress = progress::count(
                format_args!("Hashing remaining source data for {name:?}"),
                Unit::Bytes,
                Some(remaining),
            );
            while remaining > 0 {
                let length = remaining.min(buffer.len() as u64) as usize;
                let bytes = &mut buffer[..length];
                source.read_exact(bytes)?;
                hash.update(&*bytes);
                remaining -= length as u64;
                progress.advance(length as u64);
            }
            ensure!(
                source.read(&mut buffer[..1])? == 0,
                "source image grew during packing"
            );
            Ok(PartitionInfo {
                size: Some(source_size),
                hash: Some(hash.finalize().to_vec()),
            })
        })
        .transpose()?;
    Ok(PartitionUpdate {
        partition_name: name,
        old_partition_info,
        new_partition_info: Some(PartitionInfo {
            size: Some(size),
            hash: Some(digest.finalize().to_vec()),
        }),
        operations,
        ..Default::default()
    })
}

fn compress_replace(data: &[u8]) -> Result<Vec<u8>> {
    let mut options = XzOptions::with_preset(1);
    options.set_check_sum_type(CheckType::Crc32);
    let mut writer = XzWriter::new(Vec::new(), options)?;
    writer.write_all(data)?;
    Ok(writer.finish()?)
}

fn raw_size(image: &mut File) -> Result<u64> {
    let size = image.metadata()?.len();
    ensure!(
        size > 0 && size.is_multiple_of(BLOCK as u64),
        "raw image size must be a non-zero multiple of {BLOCK}"
    );
    let mut magic = [0; 4];
    image.read_exact(&mut magic)?;
    ensure!(
        magic != SPARSE_MAGIC,
        "convert this sparse image to raw before packing"
    );
    image.rewind()?;
    Ok(size)
}
