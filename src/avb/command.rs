use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use crate::{
    files,
    image::copy_at,
    signing::{AVB_TEST_KEY, KeyArgs},
};

use super::{
    Footer,
    footer::VBMETA_MAGIC,
    generate::{FooterOptions, make_vbmeta_image, write_hash_footer, write_hashtree_footer},
    vbmeta::Vbmeta,
};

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
        /// Verify with the built-in AOSP AVB test public key
        #[arg(long, conflicts_with = "key")]
        test_key: bool,
        /// Directory containing the referenced partition images
        #[arg(long)]
        partition_dir: Option<PathBuf>,
    },
    /// Sign existing VBMeta or an AVB footer with an RSA private key
    Sign {
        image: PathBuf,
        output: PathBuf,
        #[command(flatten)]
        signing: KeyArgs,
        #[arg(long, value_enum, default_value = "sha256")]
        hash_algorithm: Algorithm,
    },
    /// Append a hash footer to a new image, optionally signing the VBMeta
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
        #[command(flatten)]
        signing: KeyArgs,
    },
    /// Append a dm-verity tree and optionally signed AVB metadata
    AddHashtreeFooter {
        image: PathBuf,
        output: PathBuf,
        #[arg(long)]
        partition_name: String,
        /// Output partition size in bytes
        #[arg(long)]
        partition_size: Option<u64>,
        #[arg(long, value_enum, default_value = "sha256")]
        hash_algorithm: Algorithm,
        /// Salt as hexadecimal bytes. Defaults to a random salt.
        #[arg(long)]
        salt: Option<String>,
        /// Size of the dm-verity data and hash blocks
        #[arg(long, default_value_t = 4096)]
        block_size: u32,
        #[command(flatten)]
        signing: KeyArgs,
    },
    /// Compose unsigned standalone VBMeta from descriptors in existing images
    MakeVbmetaImage {
        output: PathBuf,
        /// Raw partition image with an AVB footer, or standalone VBMeta (repeatable)
        #[arg(short = 'i', long = "include-descriptors-from-image", required = true)]
        images: Vec<PathBuf>,
        #[arg(long, default_value_t = 0)]
        rollback_index: u64,
        #[arg(long, default_value_t = 0)]
        rollback_index_location: u32,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Algorithm {
    Sha256,
    Sha512,
}

impl Algorithm {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    pub(super) fn digest_size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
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
            test_key,
            partition_dir,
        } => super::verify::verify(&image, key.as_deref(), test_key, partition_dir.as_deref()),
        Command::Sign {
            image,
            output,
            signing,
            hash_algorithm,
        } => {
            let key = signing
                .load(AVB_TEST_KEY)?
                .context("provide --key or --test-key")?;
            super::auth::sign(&image, &output, &key, hash_algorithm)
        }
        Command::AddHashFooter {
            image,
            output,
            partition_name,
            partition_size,
            hash_algorithm,
            salt,
            signing,
        } => write_hash_footer(
            &image,
            &output,
            FooterOptions {
                partition: &partition_name,
                partition_size,
                algorithm: hash_algorithm,
                salt: salt.as_deref(),
                key: signing.load(AVB_TEST_KEY)?.as_ref(),
            },
        ),
        Command::AddHashtreeFooter {
            image,
            output,
            partition_name,
            partition_size,
            hash_algorithm,
            salt,
            block_size,
            signing,
        } => write_hashtree_footer(
            &image,
            &output,
            FooterOptions {
                partition: &partition_name,
                partition_size,
                algorithm: hash_algorithm,
                salt: salt.as_deref(),
                key: signing.load(AVB_TEST_KEY)?.as_ref(),
            },
            block_size,
        ),
        Command::MakeVbmetaImage {
            output,
            images,
            rollback_index,
            rollback_index_location,
        } => make_vbmeta_image(&output, &images, rollback_index, rollback_index_location),
    }
}

pub(super) fn open_image(path: &Path) -> Result<(File, u64, [u8; 4], Option<Footer>)> {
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
