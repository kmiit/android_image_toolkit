use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata},
    io::{BufRead, BufReader, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

#[cfg(not(unix))]
const DIR: u16 = 0o040000;
#[cfg(not(unix))]
const REG: u16 = 0o100000;
const LINK: u16 = 0o120000;

/// On a portable workspace a symlink is stored as a file containing its target.
/// Paths with a common hardlink group have separate host files.
#[derive(Default, Serialize, Deserialize)]
pub struct Layout {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub portable: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    hardlinks: BTreeMap<String, String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkKey<'a> {
    Workspace(&'a str),
    #[cfg(unix)]
    Inode(u64, u64),
}

impl Layout {
    pub fn for_unpack(portable: bool) -> Self {
        Self {
            portable: portable || !cfg!(unix),
            ..Self::default()
        }
    }

    pub fn link_key<'a>(&'a self, path: &str, meta: &Metadata) -> Option<LinkKey<'a>> {
        if let Some(group) = self.hardlinks.get(path) {
            return Some(LinkKey::Workspace(group));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                return Some(LinkKey::Inode(meta.dev(), meta.ino()));
            }
        }
        let _ = meta;
        None
    }

    pub fn make_hardlink(&mut self, root: &Path, first: &Path, path: &Path) -> Result<()> {
        if self.portable {
            let first_name = relative(root, first)?;
            let name = relative(root, path)?;
            let mut input = crate::files::open(first)?;
            let mut output = File::create_new(path)?;
            std::io::copy(&mut input, &mut output)?;
            self.hardlinks
                .insert(first_name.clone(), first_name.clone());
            self.hardlinks.insert(name, first_name);
        } else {
            fs::hard_link(first, path)?;
        }
        Ok(())
    }
}

fn relative(root: &Path, path: &Path) -> Result<String> {
    path.strip_prefix(root)?
        .components()
        .map(|part| {
            part.as_os_str()
                .to_str()
                .context("workspace path must be UTF-8")
        })
        .collect::<Result<Vec<_>>>()
        .map(|parts| parts.join("/"))
}

pub fn check_component(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && !name.contains(['/', '\0']),
        "invalid path component {name:?}"
    );
    #[cfg(windows)]
    ensure!(
        !name.contains(['\\', ':', '*', '?', '"', '<', '>', '|'])
            && !name.ends_with(['.', ' '])
            && !name.bytes().any(|byte| byte < 32)
            && !windows_device_name(name),
        "path component {name:?} cannot be represented by Windows"
    );
    Ok(())
}

#[cfg(windows)]
fn windows_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap()
        .trim_end()
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|number| {
            matches!(
                number,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

pub fn mode(meta: &Metadata, portable_link: bool) -> u16 {
    if portable_link && meta.is_file() {
        return LINK | 0o777;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mode() as u16
    }
    #[cfg(not(unix))]
    {
        if meta.is_dir() {
            DIR | 0o755
        } else if meta.is_file() {
            REG | if meta.permissions().readonly() {
                0o444
            } else {
                0o644
            }
        } else if meta.is_symlink() {
            LINK | 0o777
        } else {
            0
        }
    }
}

pub fn mtime(meta: &Metadata) -> Result<(i64, u32)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok((meta.mtime(), u32::try_from(meta.mtime_nsec())?))
    }
    #[cfg(not(unix))]
    {
        use std::time::UNIX_EPOCH;
        Ok(match meta.modified()?.duration_since(UNIX_EPOCH) {
            Ok(time) => (i64::try_from(time.as_secs())?, time.subsec_nanos()),
            Err(error) => {
                let time = error.duration();
                let seconds = -i64::try_from(time.as_secs())?;
                match time.subsec_nanos() {
                    0 => (seconds, 0),
                    nanos => (seconds - 1, 1_000_000_000 - nanos),
                }
            }
        })
    }
}

pub fn make_link(path: &Path, target: &[u8], portable: bool) -> Result<()> {
    ensure!(
        !target.is_empty() && !target.contains(&0),
        "invalid symlink target for {}",
        path.display()
    );
    if portable {
        File::create_new(path)?.write_all(target)?;
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::{
            ffi::OsStr,
            os::unix::{ffi::OsStrExt, fs::symlink},
        };
        symlink(OsStr::from_bytes(target), path)?;
        Ok(())
    }
    #[cfg(not(unix))]
    anyhow::bail!("this host requires a portable workspace")
}

pub fn link_target(path: &Path, portable: bool) -> Result<Vec<u8>> {
    let target = if portable && fs::symlink_metadata(path)?.is_file() {
        let mut file = crate::files::open(path)?;
        let size = file.metadata()?.len();
        ensure!(
            (1..=4096).contains(&size),
            "invalid symlink length for {}",
            path.display()
        );
        let mut bytes = vec![0; size as usize];
        std::io::Read::read_exact(&mut file, &mut bytes)?;
        bytes
    } else {
        let target = fs::read_link(path)?;
        #[cfg(unix)]
        use std::os::unix::ffi::OsStrExt;
        #[cfg(unix)]
        let bytes = target.as_os_str().as_bytes().to_vec();
        #[cfg(not(unix))]
        let bytes = target
            .to_str()
            .context("symlink target must be UTF-8")?
            .as_bytes()
            .to_vec();
        bytes
    };
    ensure!(
        !target.is_empty() && !target.contains(&0),
        "invalid symlink target for {}",
        path.display()
    );
    Ok(target)
}

pub fn verify_link_copy(first: &Path, path: &Path) -> Result<()> {
    let mut a = BufReader::new(crate::files::open(first)?);
    let mut b = BufReader::new(crate::files::open(path)?);
    loop {
        let left = a.fill_buf()?;
        let right = b.fill_buf()?;
        let bytes = left.len().min(right.len());
        ensure!(
            left[..bytes] == right[..bytes] && (left.is_empty() == right.is_empty()),
            "hardlink copies {} and {} differ; update both copies or remove the hardlinks association",
            first.display(),
            path.display()
        );
        if bytes == 0 {
            return Ok(());
        }
        a.consume(bytes);
        b.consume(bytes);
    }
}
