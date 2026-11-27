use std::{
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result};
use unpayload::{ExtractOptions, LocalFile, Payload};

use crate::files;

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// List partitions from a payload.bin, OTA ZIP, or HTTP(S) URL
    List { input: PathBuf },
    /// Extract selected partition images to a new directory
    Extract {
        input: PathBuf,
        directory: PathBuf,
        /// Partition names. Repeat the option or separate names with commas.
        #[arg(short, long, value_delimiter = ',')]
        partition: Vec<String>,
        /// Directory of original <partition>.img files for an incremental OTA
        #[arg(long)]
        source_dir: Option<PathBuf>,
        /// Limit the number of extraction workers
        #[arg(long)]
        threads: Option<NonZeroUsize>,
    },
}

pub fn run(args: Args) -> Result<()> {
    match args.command {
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
        } => {
            let payload = open(&input)?;
            let options = ExtractOptions {
                output_dir: directory.clone(),
                partitions: partition,
                source_dir,
                threads,
                ..Default::default()
            };
            files::directory(&directory, |_| {
                payload
                    .extract(&options, &|_| ())
                    .context("extract Android OTA partitions")?;
                Ok(())
            })
        }
    }
}

fn open(input: &Path) -> Result<Payload> {
    if let Some(url) = input
        .to_str()
        .filter(|part| part.starts_with("http://") || part.starts_with("https://"))
    {
        return Payload::open_url(url).context("open remote Android OTA");
    }
    let reader = LocalFile::from_file(files::open(input)?)?;
    Payload::from_reader(Arc::new(reader)).context("open local Android OTA")
}
