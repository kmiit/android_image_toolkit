use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use rsa::PrivateKey;

use crate::{files, image::copy_at};

use super::{
    auth::Image,
    command::{Algorithm, open_image},
    descriptor::{Descriptor, read_next},
    footer::{FOOTER_MAGIC, FOOTER_SIZE, VBMETA_HEADER_SIZE, VBMETA_MAGIC},
    vbmeta::{
        DESCRIPTOR_HEADER_SIZE, HASH_FIELDS_SIZE, HASH_TAG, HASHTREE_FIELDS_SIZE, HASHTREE_TAG,
        MAX_VBMETA, put32, put64,
    },
    verity::{DigestState, Layout},
};

const IMAGE_BLOCK: u64 = 4096;

pub(super) struct FooterOptions<'a> {
    pub partition: &'a str,
    pub partition_size: Option<u64>,
    pub algorithm: Algorithm,
    pub salt: Option<&'a str>,
    pub key: Option<&'a PrivateKey>,
}

/// Compose unsigned standalone VBMeta using descriptors from partition images or existing VBMeta.
pub fn make_vbmeta_image(
    output: &Path,
    images: &[PathBuf],
    rollback_index: u64,
    rollback_location: u32,
) -> Result<()> {
    ensure!(
        !images.is_empty(),
        "at least one AVB descriptor source is required"
    );
    let mut required_minor = if rollback_location == 0 { 0 } else { 2 };
    let mut descriptors = Vec::new();
    let mut partitions = BTreeMap::new();
    let mut partition_bytes = 0;
    for path in images {
        let image = Image::open(path)
            .with_context(|| format!("read AVB metadata from {}", path.display()))?;
        let (major, minor) = image.required_version();
        ensure!(
            major == 1,
            "unsupported libavb major version {major} in {}",
            path.display()
        );
        required_minor = required_minor.max(minor);
        let mut remaining = image.descriptors();
        while !remaining.is_empty() {
            let start = remaining;
            let descriptor = read_next(&mut remaining)
                .with_context(|| format!("read descriptors from {}", path.display()))?;
            let bytes = &start[..start.len() - remaining.len()];
            let partition = match descriptor {
                Descriptor::Hash(hash) => Some(("hash", hash.partition)),
                Descriptor::Hashtree(tree) => Some(("hashtree", tree.hash.partition)),
                Descriptor::Chain { partition, .. } => Some(("chain", partition)),
                _ => None,
            };
            if let Some((kind, name)) = partition {
                // AOSP keeps the last descriptor for each combination of type and partition.
                partition_bytes += bytes.len();
                if let Some(previous) = partitions.insert((kind, name.to_owned()), bytes.to_vec()) {
                    partition_bytes -= previous.len();
                }
            } else {
                descriptors.extend_from_slice(bytes);
            }
            ensure!(
                VBMETA_HEADER_SIZE + descriptors.len() + partition_bytes <= MAX_VBMETA as usize,
                "descriptors exceed the VBMeta size limit"
            );
        }
    }
    for bytes in partitions.into_values() {
        descriptors.extend_from_slice(&bytes);
    }
    let mut vbmeta = unsigned_vbmeta(&descriptors)?;
    put32(&mut vbmeta, 8, required_minor);
    put64(&mut vbmeta, 112, rollback_index);
    put32(&mut vbmeta, 124, rollback_location);
    files::write(output, |output| Ok(output.write_all(&vbmeta)?))
}

/// Append an AVB hash footer with unsigned metadata to a raw partition image.
pub fn add_hash_footer(
    image: &Path,
    output: &Path,
    partition: &str,
    partition_size: Option<u64>,
    algorithm: Algorithm,
    salt: Option<&str>,
) -> Result<()> {
    write_hash_footer(
        image,
        output,
        FooterOptions {
            partition,
            partition_size,
            algorithm,
            salt,
            key: None,
        },
    )
}

pub(super) fn write_hash_footer(
    image: &Path,
    output: &Path,
    options: FooterOptions<'_>,
) -> Result<()> {
    let mut input = FooterInput::open(image, options.partition, options.algorithm, options.salt)?;
    let vbmeta_at = input
        .original_size
        .checked_next_multiple_of(IMAGE_BLOCK)
        .context("AVB partition size overflow")?;
    let partition_size = footer_capacity(vbmeta_at, options.partition_size)?;
    let digest = input.digest()?;
    files::write(output, |output| {
        input.file.rewind()?;
        let digest = hash_copy(&mut input.file, output, input.original_size, digest)?;
        let mut fields = [0; HASH_FIELDS_SIZE];
        put64(&mut fields, 0, input.original_size);
        let descriptor = input.descriptor(HASH_TAG, &mut fields, 8, &digest);
        append_footer(
            output,
            &descriptor,
            input.original_size,
            vbmeta_at,
            partition_size,
            options.key,
        )
    })
}

fn hash_copy(
    input: &mut impl Read,
    output: &mut impl Write,
    mut remaining: u64,
    mut digest: DigestState,
) -> Result<Vec<u8>> {
    let progress = crate::progress::count(
        "Hashing AVB image data",
        crate::progress::Unit::Bytes,
        Some(remaining),
    );
    let mut buffer = [0; 65536];
    while remaining != 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..count])?;
        digest.update(&buffer[..count]);
        output.write_all(&buffer[..count])?;
        remaining -= count as u64;
        progress.advance(count as u64);
    }
    Ok(digest.finalize())
}

#[cfg(feature = "boot")]
pub(crate) fn gki_certificate(input: &mut File, size: u64, key: &PrivateKey) -> Result<Vec<u8>> {
    // The mkbootimg v4 GKI signature hashes the boot image prefix with this salt.
    let salt = [0xd0, 0x0d, 0xf0, 0x0d];
    let algorithm = Algorithm::Sha256;
    let digest = DigestState::new(algorithm.name(), &salt)?;
    input.rewind()?;
    let digest = hash_copy(input, &mut std::io::sink(), size, digest)?;
    let mut fields = [0; HASH_FIELDS_SIZE];
    put64(&mut fields, 0, size);
    let descriptor =
        encode_digest_descriptor(HASH_TAG, &mut fields, 8, "boot", algorithm, &salt, &digest);
    super::auth::sign_unsigned(&unsigned_vbmeta(&descriptor)?, key, algorithm)
}

/// Append a dm-verity hashtree and unsigned AVB metadata to a raw partition image.
pub fn add_hashtree_footer(
    image: &Path,
    output: &Path,
    partition: &str,
    partition_size: Option<u64>,
    algorithm: Algorithm,
    salt: Option<&str>,
    block_size: u32,
) -> Result<()> {
    write_hashtree_footer(
        image,
        output,
        FooterOptions {
            partition,
            partition_size,
            algorithm,
            salt,
            key: None,
        },
        block_size,
    )
}

pub(super) fn write_hashtree_footer(
    image: &Path,
    output: &Path,
    options: FooterOptions<'_>,
    block_size: u32,
) -> Result<()> {
    let mut input = FooterInput::open(image, options.partition, options.algorithm, options.salt)?;
    let block = u64::from(block_size);
    ensure!(
        (IMAGE_BLOCK..=65536).contains(&block) && block.is_power_of_two(),
        "dm-verity block size must be a power of two from 4096 to 65536"
    );
    ensure!(
        input.original_size != 0,
        "dm-verity requires a nonempty partition"
    );
    let data_size = input
        .original_size
        .checked_next_multiple_of(block)
        .context("dm-verity data size overflow")?;
    let digest = input.digest()?;
    let layout = Layout::new(data_size, block, block, digest.stride())?;
    let vbmeta_at = data_size
        .checked_add(layout.size)
        .context("dm-verity tree end overflow")?;
    let partition_size = footer_capacity(vbmeta_at, options.partition_size)?;

    files::write_named(output, |output| {
        copy_at(&mut input.file, output, 0, input.original_size)?;
        output.as_file_mut().set_len(data_size)?;
        let progress = crate::progress::count(
            "Building AVB hash tree",
            crate::progress::Unit::Bytes,
            Some(vbmeta_at),
        );
        let mut source = progress.track(BufReader::with_capacity(128 * 1024, output.reopen()?));
        let mut writer = BufWriter::with_capacity(128 * 1024, output.as_file_mut());
        let mut source_at = 0;
        let mut source_size = data_size;
        let mut source_block = vec![0; block as usize];
        let mut hash_block = vec![0; block as usize];
        for (offset, length) in layout.levels {
            let target_at = data_size + offset;
            source.seek(SeekFrom::Start(source_at))?;
            writer.seek(SeekFrom::Start(target_at))?;
            let mut remaining = source_size;
            for _ in 0..length / block {
                digest.build_block(
                    &mut source,
                    &mut remaining,
                    &mut source_block,
                    &mut hash_block,
                )?;
                writer.write_all(&hash_block)?;
            }
            writer.flush()?;
            source_at = target_at;
            source_size = length;
        }
        source.seek(SeekFrom::Start(source_at))?;
        source.read_exact(&mut source_block)?;
        let root = &mut hash_block[..digest.size()];
        digest.hash_block(&source_block, root);

        let mut fields = [0; HASHTREE_FIELDS_SIZE];
        put32(&mut fields, 0, 1);
        put64(&mut fields, 4, data_size);
        put64(&mut fields, 12, data_size);
        put64(&mut fields, 20, layout.size);
        put32(&mut fields, 28, block_size);
        put32(&mut fields, 32, block_size);
        let descriptor = input.descriptor(HASHTREE_TAG, &mut fields, 56, root);
        append_footer(
            &mut writer,
            &descriptor,
            input.original_size,
            vbmeta_at,
            partition_size,
            options.key,
        )?;
        writer.flush()?;
        Ok(())
    })
}

struct FooterInput<'a> {
    file: File,
    original_size: u64,
    partition: &'a str,
    algorithm: Algorithm,
    salt: Vec<u8>,
}

impl<'a> FooterInput<'a> {
    fn open(
        image: &Path,
        partition: &'a str,
        algorithm: Algorithm,
        salt: Option<&str>,
    ) -> Result<Self> {
        let (file, len, magic, existing) = open_image(image)?;
        ensure!(
            existing.is_some() || &magic != VBMETA_MAGIC,
            "expected a partition payload"
        );
        ensure!(
            !partition.is_empty()
                && !partition.contains('\0')
                && partition.len() as u64 <= MAX_VBMETA,
            "invalid AVB partition name"
        );
        Ok(Self {
            file,
            original_size: existing.map_or(len, |footer| footer.original_size),
            partition,
            algorithm,
            salt: read_salt(salt, algorithm.digest_size())?,
        })
    }

    fn digest(&self) -> Result<DigestState> {
        DigestState::new(self.algorithm.name(), &self.salt)
    }

    fn descriptor(
        &self,
        tag: u64,
        fields: &mut [u8],
        algorithm_at: usize,
        digest: &[u8],
    ) -> Vec<u8> {
        encode_digest_descriptor(
            tag,
            fields,
            algorithm_at,
            self.partition,
            self.algorithm,
            &self.salt,
            digest,
        )
    }
}

fn encode_digest_descriptor(
    tag: u64,
    fields: &mut [u8],
    algorithm_at: usize,
    partition: &str,
    algorithm: Algorithm,
    salt: &[u8],
    digest: &[u8],
) -> Vec<u8> {
    let name = algorithm.name().as_bytes();
    fields[algorithm_at..algorithm_at + name.len()].copy_from_slice(name);
    put32(fields, algorithm_at + 32, partition.len() as u32);
    put32(fields, algorithm_at + 36, salt.len() as u32);
    put32(fields, algorithm_at + 40, digest.len() as u32);
    let header_size = DESCRIPTOR_HEADER_SIZE as usize;
    let data = [fields, partition.as_bytes(), salt, digest];
    let size =
        (header_size + data.iter().map(|bytes| bytes.len()).sum::<usize>()).next_multiple_of(8);
    let mut descriptor = Vec::with_capacity(size);
    descriptor.extend_from_slice(&tag.to_be_bytes());
    descriptor.extend_from_slice(&(size as u64 - DESCRIPTOR_HEADER_SIZE).to_be_bytes());
    for bytes in data {
        descriptor.extend_from_slice(bytes);
    }
    descriptor.resize(size, 0);
    descriptor
}

fn read_salt(value: Option<&str>, digest_size: usize) -> Result<Vec<u8>> {
    if let Some(value) = value {
        ensure!(
            value.len() as u64 <= 2 * MAX_VBMETA
                && value.len().is_multiple_of(2)
                && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "salt must contain hexadecimal byte pairs within the AVB metadata limit"
        );
        return value
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
            .collect();
    }
    let mut salt = vec![0; digest_size];
    getrandom::fill(&mut salt).map_err(|error| anyhow::anyhow!("generate AVB salt: {error}"))?;
    Ok(salt)
}

fn footer_capacity(vbmeta_at: u64, partition_size: Option<u64>) -> Result<u64> {
    let minimum = vbmeta_at
        .checked_add(MAX_VBMETA + IMAGE_BLOCK)
        .context("AVB partition size overflow")?;
    let partition_size = partition_size.unwrap_or(minimum);
    ensure!(
        partition_size.is_multiple_of(IMAGE_BLOCK),
        "partition size must be a multiple of {IMAGE_BLOCK}"
    );
    ensure!(
        partition_size >= minimum,
        "image requires at least {minimum} partition bytes"
    );
    Ok(partition_size)
}

fn append_footer(
    output: &mut (impl Seek + Write),
    descriptor: &[u8],
    original_size: u64,
    vbmeta_at: u64,
    partition_size: u64,
    key: Option<&PrivateKey>,
) -> Result<()> {
    let mut vbmeta = unsigned_vbmeta(descriptor)?;
    if let Some(key) = key {
        vbmeta = super::auth::sign_unsigned(&vbmeta, key, Algorithm::Sha256)?;
    }
    output.seek(SeekFrom::Start(vbmeta_at))?;
    output.write_all(&vbmeta)?;
    let mut footer = [0; FOOTER_SIZE];
    footer[..4].copy_from_slice(FOOTER_MAGIC);
    put32(&mut footer, 4, 1);
    put64(&mut footer, 12, original_size);
    put64(&mut footer, 20, vbmeta_at);
    put64(&mut footer, 28, vbmeta.len() as u64);
    output.seek(SeekFrom::Start(partition_size - FOOTER_SIZE as u64))?;
    output.write_all(&footer)?;
    Ok(())
}

fn unsigned_vbmeta(descriptors: &[u8]) -> Result<Vec<u8>> {
    let aux_size = descriptors.len().next_multiple_of(64);
    ensure!(
        VBMETA_HEADER_SIZE + aux_size <= MAX_VBMETA as usize,
        "descriptors exceed the VBMeta size limit"
    );
    let mut vbmeta = vec![0; VBMETA_HEADER_SIZE + aux_size];
    vbmeta[..4].copy_from_slice(VBMETA_MAGIC);
    put32(&mut vbmeta, 4, 1);
    put64(&mut vbmeta, 20, aux_size as u64);
    put64(&mut vbmeta, 104, descriptors.len() as u64);
    let release = concat!("ait ", env!("CARGO_PKG_VERSION")).as_bytes();
    vbmeta[128..128 + release.len()].copy_from_slice(release);
    vbmeta[VBMETA_HEADER_SIZE..VBMETA_HEADER_SIZE + descriptors.len()].copy_from_slice(descriptors);
    Ok(vbmeta)
}
