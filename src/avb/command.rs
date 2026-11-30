use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256, Sha512};

use crate::{
    files,
    image::{as_u32, copy_at},
};

use super::{
    Footer,
    footer::{FOOTER_MAGIC, FOOTER_SIZE, VBMETA_HEADER_SIZE, VBMETA_MAGIC},
    vbmeta::{DESCRIPTOR_HEADER_SIZE, HASH_FIELDS_SIZE, HASH_TAG, MAX_VBMETA, Vbmeta},
};

const BLOCK: u64 = 4096;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Display an AVB footer and VBMeta, or inspect standalone VBMeta
    Info { image: PathBuf },
    /// Extract the footer and embedded VBMeta to a new directory
    Extract { image: PathBuf, directory: PathBuf },
    /// Copy the original image up to the size recorded in its footer
    Strip { image: PathBuf, output: PathBuf },
    /// Verify VBMeta signatures, partition digests and chained images
    Verify {
        image: PathBuf,
        /// Expected RSA PEM or AVB public key
        #[arg(long)]
        key: Option<PathBuf>,
        /// Directory containing the referenced partition images
        #[arg(long)]
        partition_dir: Option<PathBuf>,
    },
    /// Sign existing VBMeta or an AVB footer with an RSA private key
    Sign {
        image: PathBuf,
        output: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, value_enum, default_value = "sha256")]
        hash_algorithm: Algorithm,
    },
    /// Append a hash footer with unsigned VBMeta to a new image
    AddHashFooter {
        image: PathBuf,
        output: PathBuf,
        /// Partition name without an A/B slot suffix
        #[arg(long)]
        partition_name: String,
        /// Output partition size in bytes. Defaults to the AOSP dynamic size.
        #[arg(long)]
        partition_size: Option<u64>,
        #[arg(long, value_enum, default_value = "sha256")]
        hash_algorithm: Algorithm,
        /// Salt as hexadecimal bytes. Defaults to a random salt.
        #[arg(long)]
        salt: Option<String>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Algorithm {
    Sha256,
    Sha512,
}

impl Algorithm {
    fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    fn digest_size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    fn hash_copy(
        self,
        input: &mut File,
        output: &mut File,
        len: u64,
        salt: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Self::Sha256 => hash_copy::<Sha256>(input, output, len, salt),
            Self::Sha512 => hash_copy::<Sha512>(input, output, len, salt),
        }
    }
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Info { image } => {
            let (mut input, len, magic, footer) = open_image(&image)?;
            if let Some(footer) = footer {
                footer.print(&mut input)
            } else {
                ensure!(
                    &magic == VBMETA_MAGIC,
                    "image has no AVB footer or standalone VBMeta"
                );
                Vbmeta::read(&mut input, 0, len)?.print(&mut input)
            }
        }
        Command::Extract { image, directory } => {
            let (mut input, _, _, footer) = open_image(&image)?;
            let footer = footer.context("image has no AVB footer")?;
            files::directory(&directory, |dir| footer.extract(&mut input, dir))
        }
        Command::Strip { image, output } => {
            let (mut input, _, _, footer) = open_image(&image)?;
            let footer = footer.context("image has no AVB footer")?;
            files::write(&output, |output| {
                copy_at(&mut input, output, 0, footer.original_size)
            })
        }
        Command::Verify {
            image,
            key,
            partition_dir,
        } => super::verify::verify(&image, key.as_deref(), partition_dir.as_deref()),
        Command::Sign {
            image,
            output,
            key,
            hash_algorithm,
        } => super::auth::sign(&image, &output, &key, hash_algorithm),
        Command::AddHashFooter {
            image,
            output,
            partition_name,
            partition_size,
            hash_algorithm,
            salt,
        } => add_hash_footer(
            &image,
            &output,
            &partition_name,
            partition_size,
            hash_algorithm,
            salt.as_deref(),
        ),
    }
}

fn open_image(path: &Path) -> Result<(File, u64, [u8; 4], Option<Footer>)> {
    let mut input = files::open(path)?;
    let len = input.metadata()?.len();
    let mut magic = [0; 4];
    if len >= 4 {
        input.read_exact(&mut magic)?;
    }
    ensure!(
        magic != 0xed26ff3a_u32.to_le_bytes(),
        "convert Android sparse input to raw before using AVB tools"
    );
    let footer = Footer::read(&mut input, len)?;
    Ok((input, len, magic, footer))
}

fn read_salt(value: Option<&str>, digest_size: usize) -> Result<Vec<u8>> {
    if let Some(value) = value {
        ensure!(
            value.len().is_multiple_of(2) && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "salt must contain pairs of hexadecimal digits"
        );
        return value
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let pair = std::str::from_utf8(pair)?;
                Ok(u8::from_str_radix(pair, 16)?)
            })
            .collect();
    }
    let mut salt = vec![0; digest_size];
    getrandom::fill(&mut salt).map_err(|error| anyhow::anyhow!("generate AVB salt: {error}"))?;
    Ok(salt)
}

fn hash_copy<D: Digest>(
    input: &mut File,
    output: &mut File,
    len: u64,
    salt: &[u8],
) -> Result<Vec<u8>> {
    let mut digest = D::new();
    digest.update(salt);
    input.rewind()?;
    let mut buffer = [0; 65536];
    let mut left = len;
    while left > 0 {
        let count = left.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..count])?;
        digest.update(&buffer[..count]);
        output.write_all(&buffer[..count])?;
        left -= count as u64;
    }
    Ok(digest.finalize().to_vec())
}

fn add_hash_footer(
    image: &Path,
    path: &Path,
    partition: &str,
    partition_size: Option<u64>,
    algorithm: Algorithm,
    salt: Option<&str>,
) -> Result<()> {
    let (mut input, len, magic, existing) = open_image(image)?;
    ensure!(
        existing.is_some() || &magic != VBMETA_MAGIC,
        "expected a partition payload"
    );
    let original_size = existing.map_or(len, |footer| footer.original_size);

    let dynamic_size = original_size
        .checked_add(MAX_VBMETA + BLOCK - 1 + BLOCK)
        .context("AVB partition size overflow")?
        / BLOCK
        * BLOCK;
    let partition_size = partition_size.unwrap_or(dynamic_size);
    ensure!(
        partition_size.is_multiple_of(BLOCK),
        "partition size must be a multiple of {BLOCK}"
    );
    ensure!(
        partition_size >= dynamic_size,
        "image requires at least {dynamic_size} partition bytes"
    );
    ensure!(
        !partition.is_empty() && !partition.contains('\0'),
        "invalid AVB partition name"
    );
    ensure!(
        partition.len() as u64 <= MAX_VBMETA,
        "AVB partition name is too long"
    );
    ensure!(
        salt.is_none_or(|text| text.len() as u64 <= 2 * MAX_VBMETA),
        "AVB salt is too long"
    );
    let salt = read_salt(salt, algorithm.digest_size())?;
    let vbmeta_at = original_size.div_ceil(BLOCK) * BLOCK;

    files::write(path, |output| {
        let digest = algorithm.hash_copy(&mut input, output, original_size, &salt)?;
        let vbmeta = make_vbmeta(original_size, partition, algorithm, &salt, &digest)?;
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
    })
}

fn make_vbmeta(
    original_size: u64,
    partition: &str,
    algorithm: Algorithm,
    salt: &[u8],
    digest: &[u8],
) -> Result<Vec<u8>> {
    let fields_end = DESCRIPTOR_HEADER_SIZE as usize + HASH_FIELDS_SIZE;
    let descriptor_size =
        (fields_end + partition.len() + salt.len() + digest.len()).next_multiple_of(8);
    let aux_size = descriptor_size.next_multiple_of(64);
    ensure!(
        VBMETA_HEADER_SIZE + aux_size <= MAX_VBMETA as usize,
        "hash descriptor exceeds the VBMeta size limit"
    );

    let mut vbmeta = vec![0; VBMETA_HEADER_SIZE + aux_size];
    vbmeta[..4].copy_from_slice(VBMETA_MAGIC);
    put32(&mut vbmeta, 4, 1);
    put64(&mut vbmeta, 20, aux_size as u64);
    put64(&mut vbmeta, 104, descriptor_size as u64);
    let release = concat!("ait ", env!("CARGO_PKG_VERSION")).as_bytes();
    vbmeta[128..128 + release.len()].copy_from_slice(release);

    let descriptor = &mut vbmeta[VBMETA_HEADER_SIZE..];
    put64(descriptor, 0, HASH_TAG);
    put64(
        descriptor,
        8,
        descriptor_size as u64 - DESCRIPTOR_HEADER_SIZE,
    );
    put64(descriptor, 16, original_size);
    let name = algorithm.name().as_bytes();
    descriptor[24..24 + name.len()].copy_from_slice(name);
    put32(
        descriptor,
        56,
        as_u32(partition.len() as u64, "partition name size")?,
    );
    put32(descriptor, 60, as_u32(salt.len() as u64, "salt size")?);
    put32(descriptor, 64, as_u32(digest.len() as u64, "digest size")?);
    let mut data = &mut descriptor[fields_end..];
    data.write_all(partition.as_bytes())?;
    data.write_all(salt)?;
    data.write_all(digest)?;
    Ok(vbmeta)
}

pub(super) fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

pub(super) fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
}
