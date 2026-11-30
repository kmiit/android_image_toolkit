use std::{
    fs::File,
    io::{self, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

#[cfg(target_os = "android")]
use std::{fs::OpenOptions, os::unix::fs::FileTypeExt, process::Command};

use anyhow::{Context, Result, bail, ensure};

use super::{Change, Image, Outcome, Status};
use crate::avb::vbmeta::read_at;

#[derive(Clone, Copy, Default, clap::ValueEnum)]
pub(super) enum Partition {
    #[default]
    #[value(name = "vbmeta")]
    Primary,
    #[value(name = "vbmeta_system")]
    System,
    #[value(name = "vbmeta_vendor")]
    Vendor,
}

impl Partition {
    fn name(self) -> &'static str {
        match self {
            Self::Primary => "vbmeta",
            Self::System => "vbmeta_system",
            Self::Vendor => "vbmeta_vendor",
        }
    }
}

#[derive(Clone, Copy, Default, clap::ValueEnum)]
pub(super) enum Slot {
    #[default]
    Current,
    #[value(aliases = ["_a", "0"])]
    A,
    #[value(aliases = ["_b", "1"])]
    B,
    /// Use the unsuffixed partition name on a non-A/B device
    None,
}

impl Slot {
    fn suffix(self, property: impl Fn(&str) -> Result<String>) -> Result<&'static str> {
        Ok(match self {
            Self::A => "_a",
            Self::B => "_b",
            Self::None => "",
            Self::Current => {
                let mut slot = property("ro.boot.slot_suffix")?;
                if slot.is_empty() {
                    slot = property("ro.boot.slot")?;
                }
                match slot.as_str() {
                    "a" | "_a" => "_a",
                    "b" | "_b" => "_b",
                    "" => "",
                    _ => bail!("unrecognized Android boot slot {slot:?}; select --slot explicitly"),
                }
            }
        })
    }
}

#[cfg(target_os = "android")]
pub(super) fn control(
    partition: Partition,
    slot: Slot,
    change: Option<Change>,
    force: bool,
) -> Result<(PathBuf, Outcome)> {
    let suffix = slot.suffix(property)?;
    let directories = [
        Path::new("/dev/block/by-name"),
        Path::new("/dev/block/bootdevice/by-name"),
    ];
    let path = partition_path(&directories, partition, suffix)?;
    let file = OpenOptions::new()
        .read(true)
        .write(change.is_some())
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    ensure!(
        file.metadata()?.file_type().is_block_device(),
        "{} is not a block device",
        path.display()
    );
    let outcome = edit_partition(file, change, || {
        if !force {
            require_unlocked(property)?;
        }
        Ok(())
    })
    .with_context(|| format!("update VBMeta at {}", path.display()))?;
    Ok((path, outcome))
}

#[cfg(target_os = "android")]
fn property(name: &str) -> Result<String> {
    let output = Command::new("/system/bin/getprop").arg(name).output()?;
    ensure!(output.status.success(), "getprop {name}: {}", output.status);
    Ok(std::str::from_utf8(&output.stdout)?.trim().to_owned())
}

fn require_unlocked(property: impl Fn(&str) -> Result<String>) -> Result<()> {
    let state = property("ro.boot.vbmeta.device_state")?;
    ensure!(
        state != "locked" && !(state.is_empty() && property("ro.boot.flash.locked")? == "1"),
        "the bootloader reports a locked device; --force is required to write VBMeta"
    );
    Ok(())
}

fn partition_path(directories: &[&Path], partition: Partition, suffix: &str) -> Result<PathBuf> {
    let name = format!("{}{suffix}", partition.name());
    for directory in directories {
        let path = directory.join(&name);
        match path.metadata() {
            Ok(_) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("stat {}", path.display())),
        }
    }
    bail!("partition {name} not found in Android by-name directories")
}

fn edit_partition(
    mut file: File,
    change: Option<Change>,
    authorize_write: impl FnOnce() -> Result<()>,
) -> Result<Outcome> {
    if change.is_some() {
        file.lock()?;
    }
    let len = file.seek(SeekFrom::End(0))?;
    let mut image = Image::from_partition(file, len)?;
    let mut status = Status::read(&image);
    let flags = change.map_or(status.flags, |change| change.apply(status.flags));
    let changed = flags != status.flags;
    if changed {
        authorize_write()?;
        let offset = image.flags_offset();
        image.file.seek(SeekFrom::Start(offset))?;
        image.file.write_all(&flags.to_be_bytes())?;
        image.file.sync_all()?;
        let mut written = [0; 4];
        read_at(&mut image.file, offset, &mut written)?;
        ensure!(
            written == flags.to_be_bytes(),
            "VBMeta flags failed readback"
        );
        status.flags = flags;
    }
    Ok(Outcome { status, changed })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::avb::vbmeta::{FLAGS_OFFSET, put32};

    #[test]
    fn resolves_selected_slot_without_falling_back_to_another_slot() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let modern = temp.path().join("modern");
        let legacy = temp.path().join("legacy");
        fs::create_dir(&modern)?;
        fs::create_dir(&legacy)?;
        let slots = [modern.as_path(), legacy.as_path()];
        fs::write(modern.join("vbmeta_a"), [])?;
        fs::write(legacy.join("vbmeta_system_b"), [])?;
        fs::write(legacy.join("vbmeta_vendor"), [])?;
        let current = Slot::Current
            .suffix(|name| Ok(if name == "ro.boot.slot" { "b" } else { "" }.to_owned()))?;
        assert_eq!(current, "_b");
        let unused = |_: &str| unreachable!();
        assert_eq!(Slot::B.suffix(unused)?, current);
        assert!(partition_path(&slots, Partition::Primary, current).is_err());
        assert_eq!(
            partition_path(&slots, Partition::Primary, Slot::A.suffix(unused)?)?,
            modern.join("vbmeta_a")
        );
        assert_eq!(
            partition_path(&slots, Partition::System, current)?,
            legacy.join("vbmeta_system_b")
        );
        assert_eq!(
            partition_path(&slots, Partition::Vendor, Slot::None.suffix(unused)?)?,
            legacy.join("vbmeta_vendor")
        );
        Ok(())
    }

    #[test]
    fn partition_edit_checks_lock_state_and_changes_only_flags() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let mut expected = vec![0; 4096];
        expected[..4].copy_from_slice(b"AVB0");
        put32(&mut expected, 4, 1);
        put32(&mut expected, FLAGS_OFFSET, 0x80);
        expected[4095] = 42;
        fs::write(file.path(), &expected)?;

        let change = Some(Change {
            verity: None,
            verification: Some(false),
        });
        let locked = || require_unlocked(|_| Ok("locked".to_owned()));
        assert!(edit_partition(file.reopen()?, change, locked).is_err());
        assert_eq!(fs::read(file.path())?, expected);

        let result = edit_partition(file.reopen()?, change, || {
            require_unlocked(|_| Ok("unlocked".to_owned()))
        })?;
        assert!(result.changed);
        assert!(result.status.verity_enabled());
        assert!(!result.status.verification_enabled());
        put32(&mut expected, FLAGS_OFFSET, 0x82);
        assert_eq!(fs::read(file.path())?, expected);
        assert!(!edit_partition(file.reopen()?, change, locked)?.changed);
        assert_eq!(
            edit_partition(file.reopen()?, None, locked)?.status,
            result.status
        );
        Ok(())
    }
}
