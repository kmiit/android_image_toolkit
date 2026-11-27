use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fs::File,
    io::{Read, Seek, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use prost::Message;
use sha2::{Digest, Sha256};
use unpayload::metadata::{
    DeltaArchiveManifest, Extent, InstallOperation, OperationType, PartitionInfo, PartitionUpdate,
};

use crate::files;

const BLOCK: usize = 4096;
const CHUNK: usize = 2 * 1024 * 1024;
const SPARSE_MAGIC: [u8; 4] = 0xed26ff3a_u32.to_le_bytes();

pub fn run(output: &Path, partitions: &[OsString]) -> Result<()> {
    let mut names = HashSet::new();
    let mut images = Vec::new();
    let mut manifest = DeltaArchiveManifest {
        block_size: Some(BLOCK as u32),
        minor_version: Some(0),
        ..Default::default()
    };
    let mut blob_offset = 0;
    let mut buffer = vec![0; CHUNK];

    for spec in partitions {
        let (name, path) = parse_spec(spec)?;
        ensure!(names.insert(name.clone()), "duplicate partition {name:?}");
        let mut image = files::open(Path::new(&path))?;
        let update = describe(&mut image, name, &mut blob_offset, &mut buffer)
            .with_context(|| format!("index {}", Path::new(&path).display()))?;
        images.push(image);
        manifest.partitions.push(update);
    }

    let encoded = manifest.encode_to_vec();
    files::write(output, |output| {
        output.write_all(b"CrAU")?;
        output.write_all(&2u64.to_be_bytes())?;
        output.write_all(&(encoded.len() as u64).to_be_bytes())?;
        output.write_all(&0u32.to_be_bytes())?;
        output.write_all(&encoded)?;

        for (image, partition) in images.iter_mut().zip(&manifest.partitions) {
            image.rewind()?;
            for operation in &partition.operations {
                let chunk = &mut buffer[..operation.data_length() as usize];
                image.read_exact(chunk)?;
                ensure!(
                    Sha256::digest(&*chunk).as_slice() == operation.data_sha256_hash(),
                    "partition {} changed during packing",
                    partition.partition_name
                );
                output.write_all(chunk)?;
            }
            ensure!(
                image.read(&mut buffer[..1])? == 0,
                "partition {} grew during packing",
                partition.partition_name
            );
        }
        Ok(())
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
    name: String,
    blob_offset: &mut u64,
    buffer: &mut [u8],
) -> Result<PartitionUpdate> {
    let size = image.metadata()?.len();
    ensure!(
        size > 0 && size.is_multiple_of(BLOCK as u64),
        "raw image size must be a non-zero multiple of {BLOCK}"
    );
    let mut digest = Sha256::new();
    let mut offset = 0;
    let mut operations = Vec::new();
    while offset < size {
        let length = (size - offset).min(buffer.len() as u64);
        let bytes = &mut buffer[..length as usize];
        image.read_exact(bytes)?;
        if offset == 0 {
            ensure!(
                !bytes.starts_with(&SPARSE_MAGIC),
                "convert this sparse image to raw before packing"
            );
        }
        digest.update(&*bytes);
        operations.push(InstallOperation {
            r#type: OperationType::Replace as i32,
            data_offset: Some(*blob_offset),
            data_length: Some(length),
            dst_extents: vec![Extent {
                start_block: Some(offset / BLOCK as u64),
                num_blocks: Some(length / BLOCK as u64),
            }],
            data_sha256_hash: Some(Sha256::digest(&*bytes).to_vec()),
            ..Default::default()
        });
        offset += length;
        *blob_offset = blob_offset
            .checked_add(length)
            .context("payload exceeds the format's size limit")?;
    }
    Ok(PartitionUpdate {
        partition_name: name,
        new_partition_info: Some(PartitionInfo {
            size: Some(size),
            hash: Some(digest.finalize().to_vec()),
        }),
        operations,
        ..Default::default()
    })
}
