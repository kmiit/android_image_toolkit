use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use crate::files;

const TYPE: u16 = 0o170000;
const DIR: u16 = 0o040000;
const REG: u16 = 0o100000;
const LINK: u16 = 0o120000;

#[derive(clap::Args)]
pub struct Options {
    /// Android canned filesystem config for new entries
    #[arg(long)]
    fs_config: Option<PathBuf>,
    /// Override entry metadata with a JSON object keyed by workspace path
    #[arg(long)]
    metadata_overrides: Option<PathBuf>,
    /// Image path prefix when matching Android rules, such as /vendor
    #[arg(long)]
    mount_point: Option<String>,
}

#[derive(Clone, Copy)]
pub struct Permissions {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
}

impl Permissions {
    pub fn new_entry(path: &str, host_mode: u16) -> Self {
        let kind = host_mode & TYPE;
        let executable = || {
            host_mode & 0o111 != 0
                || path.rsplit_once('/').is_some_and(|(parent, _)| {
                    parent.split('/').any(|part| matches!(part, "bin" | "xbin"))
                })
        };
        let permissions = match kind {
            LINK => 0o777,
            DIR => 0o755,
            REG if executable() => 0o755,
            _ => 0o644,
        };
        Self {
            mode: kind | permissions,
            uid: 0,
            gid: 0,
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Mode {
    Integer(u16),
    Octal(String),
}

impl Mode {
    fn value(&self) -> Result<u16> {
        let mode = match self {
            Self::Integer(mode) => *mode,
            Self::Octal(text) => parse_mode(text)?,
        };
        ensure!(mode <= 0o7777, "permission bits must be at most 07777");
        Ok(mode)
    }
}

fn parse_mode(text: &str) -> Result<u16> {
    let mode = u16::from_str_radix(text.strip_prefix("0o").unwrap_or(text), 8)
        .context("invalid octal mode")?;
    ensure!(mode <= 0o7777, "permission bits must be at most 07777");
    Ok(mode)
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Override {
    mode: Option<Mode>,
    uid: Option<u32>,
    gid: Option<u32>,
    selabel: Option<String>,
    capabilities: Option<u64>,
}

struct FsRule {
    permissions: Permissions,
    capabilities: Option<u64>,
}

fn config(path: &Path) -> Result<BTreeMap<String, FsRule>> {
    let mut rules = BTreeMap::new();
    for (line_number, line) in BufReader::new(files::open(path)?).lines().enumerate() {
        let line = line?;
        let line = line.split_once('#').map_or(line.as_str(), |(body, _)| body);
        let columns: Vec<_> = line.split_ascii_whitespace().collect();
        if columns.is_empty() {
            continue;
        }
        (|| -> Result<()> {
            // AOSP emits the filesystem root with an empty path column.
            let (name, values) = if columns.len() == 3
                || (columns.len() == 4 && columns[3].starts_with("capabilities="))
            {
                ("", columns.as_slice())
            } else {
                (columns[0].trim_matches('/'), &columns[1..])
            };
            let [uid, gid, mode, optional @ ..] = values else {
                anyhow::bail!("expected PATH UID GID MODE [capabilities=MASK]");
            };
            let capabilities = match optional {
                [] => None,
                [field] => {
                    let value = field
                        .strip_prefix("capabilities=")
                        .context("expected capabilities=MASK")?;
                    Some(if let Some(hex) = value.strip_prefix("0x") {
                        u64::from_str_radix(hex, 16)?
                    } else {
                        value.parse()?
                    })
                }
                _ => anyhow::bail!("unexpected fs_config fields"),
            };
            let permissions = Permissions {
                mode: parse_mode(mode)?,
                uid: uid.parse()?,
                gid: gid.parse()?,
            };
            ensure!(
                rules
                    .insert(
                        name.to_owned(),
                        FsRule {
                            permissions,
                            capabilities
                        }
                    )
                    .is_none(),
                "duplicate fs_config path {name:?}"
            );
            Ok(())
        })()
        .with_context(|| format!("{} line {}", path.display(), line_number + 1))?;
    }
    Ok(rules)
}

pub struct Policy {
    mount_point: String,
    permissions: BTreeMap<String, FsRule>,
    overrides: BTreeMap<String, Override>,
    #[cfg(any(feature = "ext4", feature = "erofs"))]
    contexts: Vec<ContextRule>,
}

pub struct Resolved<'a> {
    pub permissions: Permissions,
    pub label: Option<&'a str>,
    pub capabilities: Option<u64>,
}

impl Policy {
    pub fn load(options: &Options) -> Result<Self> {
        let mount = options.mount_point.as_deref().unwrap_or("/");
        ensure!(
            mount.starts_with('/')
                && mount
                    .trim_end_matches('/')
                    .split('/')
                    .skip(1)
                    .all(|p| { !matches!(p, "" | "." | "..") && !p.contains('\0') }),
            "invalid absolute --mount-point {mount:?}"
        );
        let mut overrides: BTreeMap<String, Override> = options
            .metadata_overrides
            .as_deref()
            .map(|path| {
                serde_json::from_reader(BufReader::new(files::open(path)?))
                    .with_context(|| format!("parse {}", path.display()))
            })
            .transpose()?
            .unwrap_or_default();
        if let Some(root) = overrides.remove(".") {
            ensure!(
                overrides.insert(String::new(), root).is_none(),
                "multiple root overrides"
            );
        }
        Ok(Self {
            mount_point: mount.trim_end_matches('/').to_owned(),
            permissions: options
                .fs_config
                .as_deref()
                .map(config)
                .transpose()?
                .unwrap_or_default(),
            overrides,
            #[cfg(any(feature = "ext4", feature = "erofs"))]
            contexts: Vec::new(),
        })
    }

    fn path(&self, path: &str) -> String {
        if path.is_empty() && !self.mount_point.is_empty() {
            self.mount_point.clone()
        } else {
            format!("{}/{path}", self.mount_point)
        }
    }

    pub fn resolve(&self, path: &str, original: Permissions, new: bool) -> Result<Resolved<'_>> {
        let mut permissions = original;
        let mut capabilities = None;
        let full = self.path(path);
        if new {
            let fs_path = full.trim_start_matches('/');
            let rule = self
                .permissions
                .get(fs_path)
                .or_else(|| self.permissions.get(path))
                .or_else(|| {
                    self.permissions
                        .iter()
                        .filter_map(|(pattern, rule)| {
                            let prefix = pattern.strip_suffix('*')?;
                            (fs_path.starts_with(prefix) || path.starts_with(prefix))
                                .then_some((prefix.len(), rule))
                        })
                        .max_by_key(|(length, _)| *length)
                        .map(|(_, rule)| rule)
                });
            if let Some(rule) = rule {
                permissions = rule.permissions;
                permissions.mode |= original.mode & TYPE;
                capabilities = rule.capabilities;
            }
        }
        let mut label = None;
        #[cfg(any(feature = "ext4", feature = "erofs"))]
        if new {
            let candidates = self
                .contexts
                .iter()
                .rev()
                .filter(|rule| rule.literal)
                .chain(self.contexts.iter().rev().filter(|rule| !rule.literal))
                .filter(|rule| rule.kind.is_none_or(|kind| kind == original.mode & TYPE));
            for rule in candidates {
                if rule.regex.is_match(full.as_bytes())? {
                    label = Some(rule.label.as_str());
                    break;
                }
            }
        }
        if let Some(rule) = self.overrides.get(path) {
            if let Some(mode) = &rule.mode {
                permissions.mode = (original.mode & TYPE) | mode.value()?;
            }
            permissions.uid = rule.uid.unwrap_or(permissions.uid);
            permissions.gid = rule.gid.unwrap_or(permissions.gid);
            label = rule.selabel.as_deref().or(label);
            capabilities = rule.capabilities.or(capabilities);
        }
        if let Some(label) = label {
            ensure!(
                !label.contains('\0'),
                "SELinux label must be a context string"
            );
        }
        Ok(Resolved {
            permissions,
            label,
            capabilities,
        })
    }

    pub fn check_overrides<'a>(&self, paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
        if !self.overrides.is_empty() {
            let paths: BTreeSet<_> = paths.into_iter().collect();
            for path in self.overrides.keys() {
                ensure!(
                    paths.contains(path.as_str()),
                    "metadata override path {path:?} is absent"
                );
            }
        }
        Ok(())
    }
}

#[cfg(any(feature = "ext4", feature = "erofs"))]
struct ContextRule {
    regex: pcre2::bytes::Regex,
    literal: bool,
    kind: Option<u16>,
    label: String,
}

#[cfg(any(feature = "ext4", feature = "erofs"))]
impl Policy {
    pub fn add_contexts(&mut self, files: &[PathBuf]) -> Result<()> {
        for path in files {
            for (line_number, line) in BufReader::new(crate::files::open(path)?)
                .lines()
                .enumerate()
            {
                let line = line?;
                if line.trim().is_empty() || line.trim_start().starts_with('#') {
                    continue;
                }
                (|| -> Result<()> {
                    let fields: Vec<_> = line.split_ascii_whitespace().collect();
                    let (pattern, kind, label) = match fields.as_slice() {
                        [pattern, label] => (*pattern, None, *label),
                        [pattern, flag, label] => (*pattern, Some(context_kind(flag)?), *label),
                        _ => anyhow::bail!("expected REGEX [TYPE] CONTEXT"),
                    };
                    let regex = pcre2::bytes::RegexBuilder::new()
                        .dotall(true)
                        .build(&format!("^{pattern}$"))?;
                    let mut chars = pattern.chars();
                    let mut literal = true;
                    while let Some(c) = chars.next() {
                        if c == '\\' {
                            literal &= chars
                                .next()
                                .is_some_and(|escape| !escape.is_ascii_alphanumeric());
                        } else if ".^$?*+|[({".contains(c) {
                            literal = false;
                        }
                    }
                    self.contexts.push(ContextRule {
                        regex,
                        literal,
                        kind,
                        label: label.to_owned(),
                    });
                    Ok(())
                })()
                .with_context(|| format!("{} line {}", path.display(), line_number + 1))?;
            }
        }
        Ok(())
    }
}

#[cfg(any(feature = "ext4", feature = "erofs"))]
fn context_kind(flag: &str) -> Result<u16> {
    Ok(match flag {
        "--" => REG,
        "-d" => DIR,
        "-l" => LINK,
        "-b" => 0o060000,
        "-c" => 0o020000,
        "-p" => 0o010000,
        "-s" => 0o140000,
        _ => anyhow::bail!("invalid file_contexts type {flag:?}"),
    })
}
