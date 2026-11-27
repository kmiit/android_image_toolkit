use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, Result, ensure};

use crate::files;

const DTC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ait-dtc"));

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: DeviceTreeCommand,
}

#[derive(clap::Subcommand)]
enum DeviceTreeCommand {
    /// Compile DTS source into a DTB or overlay
    Compile {
        source: PathBuf,
        output: PathBuf,
        /// Search path for DTC /include/ and /incbin/ directives
        #[arg(short = 'i', long = "include", value_name = "DIRECTORY")]
        includes: Vec<PathBuf>,
        /// Generate __symbols__ for applying overlays
        #[arg(long, short = '@')]
        symbols: bool,
        /// Set the boot CPU ID stored in the DTB header
        #[arg(long)]
        boot_cpu: Option<u32>,
        /// Sort nodes and properties
        #[arg(long)]
        sort: bool,
    },
    /// Decompile a DTB or overlay into DTS source
    Decompile {
        image: PathBuf,
        output: PathBuf,
        /// Sort nodes and properties
        #[arg(long)]
        sort: bool,
    },
}

pub fn run(args: Args) -> Result<()> {
    match args.command {
        DeviceTreeCommand::Compile {
            source,
            output,
            includes,
            symbols,
            boot_cpu,
            sort,
        } => execute(&source, &output, ["dts", "dtb"], |command| {
            for directory in includes {
                command.arg("-i").arg(directory);
            }
            if symbols {
                command.arg("-@");
            }
            if let Some(cpu) = boot_cpu {
                command.arg("-b").arg(cpu.to_string());
            }
            if sort {
                command.arg("-s");
            }
        }),
        DeviceTreeCommand::Decompile {
            image,
            output,
            sort,
        } => execute(&image, &output, ["dtb", "dts"], |command| {
            if sort {
                command.arg("-s");
            }
        }),
    }
}

fn execute(
    input: &Path,
    output: &Path,
    [from, to]: [&str; 2],
    configure: impl FnOnce(&mut Command),
) -> Result<()> {
    let input = std::path::absolute(input)?;
    files::open(&input)?;
    files::write(output, |output| {
        let directory = tempfile::Builder::new().prefix("ait-dtc-").tempdir()?;
        let tool = directory.path().join("dtc");
        fs::write(&tool, DTC)?;
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
        let mut command = Command::new(&tool);
        command.args(["-I", from, "-O", to, "-o", "-"]);
        configure(&mut command);
        let status = command
            .arg("--")
            .arg(&input)
            .stdin(Stdio::null())
            .stdout(output.try_clone()?)
            .status()
            .context("run embedded DTC")?;
        ensure!(
            status.success(),
            "device tree conversion failed with {status}"
        );
        Ok(())
    })
}
