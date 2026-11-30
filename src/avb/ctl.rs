use std::{
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use rsa::PrivateKey;

use crate::{
    files,
    image::copy_at,
    signing::{AVB_TEST_KEY, KeyArgs},
};

use super::{
    Algorithm,
    auth::{Image, write_signed},
};

#[cfg(any(target_os = "android", test))]
mod android;

const HASHTREE_DISABLED: u32 = 1;
const VERIFICATION_DISABLED: u32 = 2;

/// Stored VBMeta flags and whether the image declares an authentication algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub flags: u32,
    pub signed: bool,
}

impl Status {
    pub fn verity_enabled(self) -> bool {
        self.flags & HASHTREE_DISABLED == 0
    }

    pub fn verification_enabled(self) -> bool {
        self.flags & VERIFICATION_DISABLED == 0
    }

    fn read(image: &Image) -> Self {
        Self {
            flags: image.flags(),
            signed: image.signed(),
        }
    }
}

/// Update either setting or both while preserving the other header flags.
#[derive(Clone, Copy, Debug, Default)]
pub struct Change {
    pub verity: Option<bool>,
    pub verification: Option<bool>,
}

impl Change {
    fn apply(self, flags: u32) -> u32 {
        let mut updated = flags;
        for (mask, enabled) in [
            (HASHTREE_DISABLED, self.verity),
            (VERIFICATION_DISABLED, self.verification),
        ] {
            match enabled {
                Some(true) => updated &= !mask,
                Some(false) => updated |= mask,
                None => {}
            }
        }
        updated
    }
}

/// Read the flags from standalone VBMeta or an image with an AVB footer.
pub fn status(input: &Path) -> Result<Status> {
    Ok(Status::read(&Image::open(input)?))
}

/// Write a new image with only the selected VBMeta flag bits changed.
/// For signed inputs, the existing authentication data is copied as-is.
pub fn set_mode(input: &Path, output: &Path, change: Change) -> Result<Status> {
    Ok(edit_file(input, output, change, None)?.status)
}

struct Outcome {
    status: Status,
    changed: bool,
}

fn edit_file(
    input: &Path,
    output: &Path,
    change: Change,
    key: Option<&PrivateKey>,
) -> Result<Outcome> {
    let mut image = Image::open(input)?;
    let mut status = Status::read(&image);
    let flags = change.apply(status.flags);
    if let Some(key) = key {
        let blob = image.sign_blob(key, Algorithm::Sha256, flags)?;
        write_signed(&mut image, output, &blob)?;
        status.signed = true;
    } else {
        let at = image.flags_offset();
        let after = at + 4;
        files::write(output, |output| {
            copy_at(&mut image.file, output, 0, at)?;
            output.write_all(&flags.to_be_bytes())?;
            copy_at(&mut image.file, output, after, image.len - after)
        })?;
    }
    let changed = status.flags != flags;
    status.flags = flags;
    Ok(Outcome { status, changed })
}

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
    /// Read a local VBMeta image
    #[arg(long, global = true)]
    image: Option<PathBuf>,
    /// Write changed flags to a new image
    #[arg(long, global = true)]
    output: Option<PathBuf>,
    #[command(flatten)]
    signing: KeyArgs,
    /// Select a device partition (defaults to vbmeta)
    #[cfg(target_os = "android")]
    #[arg(long, global = true, value_enum)]
    partition: Option<android::Partition>,
    /// Select the boot slot (defaults to the current slot)
    #[cfg(target_os = "android")]
    #[arg(long, global = true, value_enum)]
    slot: Option<android::Slot>,
    /// Allow writing to a device that reports a locked bootloader
    #[cfg(target_os = "android")]
    #[arg(long, global = true)]
    force: bool,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Report both flags stored in VBMeta
    Status,
    /// Report the dm-verity flag
    GetVerity,
    /// Report the AVB verification flag
    GetVerification,
    /// Enable dm-verity
    EnableVerity,
    /// Disable dm-verity
    DisableVerity,
    /// Enable AVB verification
    EnableVerification,
    /// Disable AVB verification
    DisableVerification,
    /// Set one or both flags in a single operation
    #[command(group(clap::ArgGroup::new("mode").required(true).multiple(true)))]
    Set {
        #[arg(long, value_enum, group = "mode")]
        verity: Option<Mode>,
        #[arg(long, value_enum, group = "mode")]
        verification: Option<Mode>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Mode {
    Enabled,
    Disabled,
}

impl Args {
    pub fn run(&self) -> Result<()> {
        let change = self.command.change();
        ensure!(
            change.is_some() || !(self.signing.test_key || self.signing.key.is_some()),
            "--key and --test-key require an edit command"
        );
        let key = self.signing.load(AVB_TEST_KEY)?;
        if let Some(input) = &self.image {
            #[cfg(target_os = "android")]
            ensure!(
                self.partition.is_none() && self.slot.is_none() && !self.force,
                "--image cannot be combined with --partition, --slot, or --force"
            );
            if let Some(change) = change {
                let output = self
                    .output
                    .as_deref()
                    .context("--image edits require --output")?;
                let outcome = edit_file(input, output, change, key.as_ref())?;
                self.command.print(outcome.status);
                if outcome.changed && outcome.status.signed && key.is_none() {
                    eprintln!(
                        "The flags are covered by the existing AVB signature. Use avb verify to check it or avb sign to re-sign the output."
                    );
                }
            } else {
                ensure!(self.output.is_none(), "--output requires an edit command");
                self.command.print(status(input)?);
            }
            return Ok(());
        }

        ensure!(self.output.is_none(), "--output requires --image");
        #[cfg(target_os = "android")]
        {
            ensure!(
                change.is_some() || !self.force,
                "--force requires an edit command"
            );
            let (path, outcome) = android::control(
                self.partition.unwrap_or_default(),
                self.slot.unwrap_or_default(),
                change,
                key.as_ref(),
                self.force,
            )?;
            println!("Partition: {}", path.display());
            self.command.print(outcome.status);
            if outcome.changed {
                println!("Reboot the selected slot to apply the change.");
            }
            Ok(())
        }
        #[cfg(not(target_os = "android"))]
        anyhow::bail!("provide --image to operate on a VBMeta file")
    }
}

impl Command {
    fn change(&self) -> Option<Change> {
        let (verity, verification) = match self {
            Self::Status | Self::GetVerity | Self::GetVerification => return None,
            Self::EnableVerity => (Some(true), None),
            Self::DisableVerity => (Some(false), None),
            Self::EnableVerification => (None, Some(true)),
            Self::DisableVerification => (None, Some(false)),
            Self::Set {
                verity,
                verification,
            } => (
                verity.map(|mode| matches!(mode, Mode::Enabled)),
                verification.map(|mode| matches!(mode, Mode::Enabled)),
            ),
        };
        Some(Change {
            verity,
            verification,
        })
    }

    fn print(&self, status: Status) {
        let display = |enabled| if enabled { "enabled" } else { "disabled" };
        match self {
            Self::GetVerity | Self::EnableVerity | Self::DisableVerity => {
                println!("verity is {}", display(status.verity_enabled()));
            }
            Self::GetVerification | Self::EnableVerification | Self::DisableVerification => {
                println!("verification is {}", display(status.verification_enabled()));
            }
            Self::Status | Self::Set { .. } => {
                println!("verity is {}", display(status.verity_enabled()));
                println!("verification is {}", display(status.verification_enabled()));
                println!("VBMeta flags: {:#x}", status.flags);
            }
        }
    }
}
