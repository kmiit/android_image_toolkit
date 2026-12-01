use std::{
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result};
pub use unpayload::ExtractOptions;
use unpayload::{Event, LocalFile, Payload};

use crate::{
    files,
    progress::{self, Unit},
};

#[cfg(feature = "payload-pack")]
mod ota;
#[cfg(feature = "payload-sign")]
mod ota_signature;
#[cfg(feature = "payload-pack")]
mod pack;
#[cfg(feature = "payload-sign")]
mod sign;
#[cfg(feature = "payload-sign")]
use crate::signing::{KeyArgs, OTA_TEST_KEY};
#[cfg(feature = "payload-sign")]
pub use ota_signature::sign_ota_zip;
#[cfg(feature = "payload-sign")]
pub use sign::sign_payload;

#[derive(clap::Subcommand)]
pub enum Command {
    /// List partitions from a payload.bin, OTA ZIP, or HTTP(S) URL
    List { input: PathBuf },
    /// Extract selected partition images to a new directory
    Extract {
        input: PathBuf,
        directory: PathBuf,
        /// Partition names. Repeat the option or separate names with commas.
        #[arg(short, long, value_delimiter = ',')]
        partition: Vec<String>,
        /// Directory containing the original images named `<partition>.img`.
        #[arg(
            long,
            help = "Directory of original <partition>.img files for an incremental OTA"
        )]
        source_dir: Option<PathBuf>,
        /// Limit the shared worker pool for partitions and operations (defaults to available CPUs)
        #[arg(long)]
        threads: Option<NonZeroUsize>,
    },
    #[cfg(feature = "payload-pack")]
    /// Build a full or incremental payload from raw partition images
    Pack {
        output: PathBuf,
        /// Partition name and image path as NAME=FILE. Repeat for each image.
        #[arg(short, long, required = true)]
        partition: Vec<std::ffi::OsString>,
        /// Directory of original NAME.img files for an incremental payload
        #[arg(long)]
        source_dir: Option<PathBuf>,
        /// Incremental payload minor version. Version 4 enables ZERO operations.
        #[arg(long, requires = "source_dir", value_parser = clap::value_parser!(u32).range(3..=4))]
        minor_version: Option<u32>,
        /// Write an OTA ZIP using these Android build metadata properties
        #[arg(long)]
        ota_metadata: Option<PathBuf>,
        /// Include the target build's AOSP dynamic_partitions_info.txt
        #[arg(long)]
        dynamic_partitions: Option<PathBuf>,
        #[cfg(feature = "payload-sign")]
        #[command(flatten)]
        signing: KeyArgs,
        /// RSA X.509 certificate for signing the whole OTA ZIP
        #[cfg(feature = "payload-sign")]
        #[arg(long)]
        certificate: Option<PathBuf>,
    },
    #[cfg(feature = "payload-sign")]
    /// Sign a raw A/B OTA payload and its metadata
    Sign {
        input: PathBuf,
        output: PathBuf,
        #[command(flatten)]
        signing: KeyArgs,
    },
    #[cfg(feature = "payload-sign")]
    /// Add or replace the recovery signature of an OTA ZIP
    SignOta {
        input: PathBuf,
        output: PathBuf,
        #[command(flatten)]
        signing: KeyArgs,
        /// RSA X.509 certificate matching --key
        #[arg(long)]
        certificate: Option<PathBuf>,
    },
}

pub fn run(command: Command) -> Result<()> {
    match command {
        #[cfg(feature = "payload-pack")]
        Command::Pack {
            output,
            partition,
            source_dir,
            minor_version,
            ota_metadata,
            dynamic_partitions,
            #[cfg(feature = "payload-sign")]
            signing,
            #[cfg(feature = "payload-sign")]
            certificate,
        } => {
            #[cfg(feature = "payload-sign")]
            let signing = ota_signature::Signing::load(
                &signing,
                certificate.as_deref(),
                ota_metadata.is_some(),
            )?;
            pack::run(
                &output,
                &partition,
                source_dir.as_deref(),
                minor_version,
                ota_metadata.as_deref(),
                dynamic_partitions.as_deref(),
                #[cfg(feature = "payload-sign")]
                signing.as_ref(),
            )
        }
        #[cfg(feature = "payload-sign")]
        Command::Sign {
            input,
            output,
            signing,
        } => {
            let key = signing
                .load(OTA_TEST_KEY)?
                .context("provide --key or --test-key")?;
            sign_payload(&input, &output, &key)
        }
        #[cfg(feature = "payload-sign")]
        Command::SignOta {
            input,
            output,
            signing,
            certificate,
        } => {
            let signing = ota_signature::Signing::load(&signing, certificate.as_deref(), true)?
                .context("provide --key and --certificate, or --test-key")?;
            let certificate = signing
                .certificate
                .context("--key requires --certificate for an OTA ZIP signature")?;
            sign_ota_zip(&input, &output, &signing.key, &certificate)
        }
        Command::List { input } => {
            let payload = open(&input)?;
            for partition in payload.partitions() {
                match partition
                    .new_partition_info
                    .as_ref()
                    .and_then(|info| info.size)
                {
                    Some(size) => println!("{}\t{size}", partition.partition_name),
                    None => println!("{}\tunknown", partition.partition_name),
                }
            }
            Ok(())
        }
        Command::Extract {
            input,
            directory,
            partition,
            source_dir,
            threads,
        } => extract(
            &input,
            &ExtractOptions {
                output_dir: directory,
                partitions: partition,
                source_dir,
                threads,
                ..Default::default()
            },
        ),
    }
}

pub fn extract(input: &Path, options: &ExtractOptions) -> Result<()> {
    let payload = open(input)?;
    let stage = if options.verify {
        "Extracting and verifying OTA partitions"
    } else {
        "Extracting OTA partitions"
    };
    let progress = progress::count(stage, Unit::Bytes, None);
    files::directory(&options.output_dir, |_| {
        payload
            .extract(options, &|event| match event {
                Event::Started { partitions } => {
                    let total = partitions.iter().try_fold(0u64, |total, (name, size)| {
                        let total = total.checked_add(*size)?;
                        if !options.verify {
                            return Some(total);
                        }
                        let partition = payload
                            .partitions()
                            .iter()
                            .find(|partition| partition.partition_name == *name)?;
                        total.checked_add(partition.new_partition_info.as_ref()?.size?)
                    });
                    progress.set_total(total);
                }
                Event::Progress { bytes, .. } => progress.advance(bytes),
                // The backend reports the final hash only when a partition is complete.
                Event::Extracted(image) if options.verify => progress.advance(image.size),
                Event::Extracted(_) => {}
            })
            .context("extract Android OTA partitions")?;
        Ok(())
    })
}

fn open(input: &Path) -> Result<Payload> {
    progress::stage("Opening Android OTA payload");
    if let Some(url) = input
        .to_str()
        .filter(|part| part.starts_with("http://") || part.starts_with("https://"))
    {
        return Payload::open_url(url).context("open remote Android OTA");
    }
    let reader = LocalFile::from_file(files::open(input)?)?;
    Payload::from_reader(Arc::new(reader)).context("open local Android OTA")
}
