use std::{
    collections::HashMap,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

use anyhow::{Context, Result};
pub use unpayload::ExtractOptions;
use unpayload::{Error, Event, LocalFile, Payload};

use crate::{
    files,
    progress::{self, Counter, Reporter, RunningStep, Unit},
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
    extract_opened(&payload, options)
}

pub(crate) fn extract_opened(payload: &Payload, options: &ExtractOptions) -> Result<()> {
    let reporter = progress::reporter();
    let progress = progress::count("Extracting OTA partitions", Unit::Items("partitions"), None);
    files::directory(&options.output_dir, |_| {
        if !reporter.enabled() {
            payload
                .extract(options, &|_| ())
                .context("extract Android OTA partitions")?;
            return Ok(());
        }
        let jobs = OnceLock::<HashMap<String, PartitionProgress>>::new();
        let result = payload.extract(options, &|event| match event {
            Event::Started { partitions } => {
                progress.set_total(Some(partitions.len() as u64));
                jobs.get_or_init(|| {
                    partitions
                        .iter()
                        .map(|&(name, bytes)| {
                            (
                                name.to_owned(),
                                PartitionProgress::start(&reporter, name, bytes, options.verify),
                            )
                        })
                        .collect()
                });
            }
            Event::Progress { partition, bytes } => {
                if let Some(job) = jobs.get().and_then(|jobs| jobs.get(partition)) {
                    job.advance(&reporter, partition, bytes);
                }
            }
            Event::Extracted(image) => {
                if let Some(job) = jobs.get().and_then(|jobs| jobs.get(&image.partition)) {
                    job.finish(Some(image.size));
                }
                progress.advance(1);
            }
        });
        if let Err(Error::Operation { partition, .. } | Error::Partition { partition, .. }) =
            &result
            && let Some(job) = jobs.get().and_then(|jobs| jobs.get(partition))
        {
            job.finish(None);
        }
        result.context("extract Android OTA partitions")?;
        Ok(())
    })
}

struct PartitionProgress {
    writing: Counter,
    write_bytes: u64,
    verify: bool,
    steps: Mutex<PartitionSteps>,
}

struct PartitionSteps {
    phase: Option<RunningStep>,
    overall: Option<RunningStep>,
}

impl PartitionProgress {
    fn start(reporter: &Reporter, name: &str, write_bytes: u64, verify: bool) -> Self {
        let overall = reporter.summary(format_args!("Extracting OTA partition {name}"));
        let step = reporter.queued(format_args!("Writing OTA partition {name}"), write_bytes);
        let writing = step.counter();
        let job = Self {
            writing,
            write_bytes,
            verify,
            steps: Mutex::new(PartitionSteps {
                phase: Some(step),
                overall: Some(overall),
            }),
        };
        if write_bytes == 0 {
            job.begin_verification(reporter, name);
        }
        job
    }

    fn advance(&self, reporter: &Reporter, name: &str, bytes: u64) {
        if bytes != 0 && self.writing.advance_and_get(bytes) == self.write_bytes {
            self.begin_verification(reporter, name);
        }
    }

    fn begin_verification(&self, reporter: &Reporter, name: &str) {
        if self.verify {
            let mut steps = self.steps.lock().unwrap();
            if let Some(writing) = steps.phase.take() {
                writing.finish(true);
                steps.phase = Some(reporter.count(
                    format_args!("Verifying OTA partition {name}"),
                    Unit::Bytes,
                    None,
                ));
            }
        }
    }

    fn finish(&self, image_size: Option<u64>) {
        let mut steps = self.steps.lock().unwrap();
        let succeeded = image_size.is_some();
        if let Some(step) = steps.phase.take() {
            // The backend reports the final hash when the partition has been published.
            if self.verify
                && let Some(size) = image_size
            {
                let progress = step.counter();
                progress.advance(size);
                progress.set_total(Some(size));
            }
            step.finish(succeeded);
        }
        if let Some(step) = steps.overall.take() {
            step.finish(succeeded);
        }
    }
}

pub(crate) fn open(input: &Path) -> Result<Payload> {
    #[cfg(feature = "http")]
    if let Some(url) = crate::http::url(input) {
        return Payload::from_reader(Arc::new(crate::http::Remote::open(url)?))
            .context("open remote Android OTA");
    }
    #[cfg(not(feature = "http"))]
    if let Some(url) = input
        .to_str()
        .filter(|part| part.starts_with("http://") || part.starts_with("https://"))
    {
        return Payload::open_url(url).context("open remote Android OTA");
    }
    progress::stage(format_args!("Opening Android OTA payload {input:?}"));
    let reader = LocalFile::from_file(files::open(input)?)?;
    Payload::from_reader(Arc::new(reader)).context("open local Android OTA")
}
