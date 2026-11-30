use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::files;

const TYPE: u16 = 0o170000;
const DIR: u16 = 0o040000;
const REG: u16 = 0o100000;
const LINK: u16 = 0o120000;

pub const FS_CONFIG: &str = "fs_config";
#[cfg(any(feature = "ext4", feature = "erofs"))]
pub const FILE_CONTEXTS: &str = "file_contexts";

/// Options for exporting Android filesystem metadata.
#[derive(clap::Args)]
pub struct ExportOptions {
    /// Android path prefix for exported metadata, such as /vendor
    #[arg(long, default_value = "/")]
    pub mount_point: String,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            mount_point: "/".into(),
        }
    }
}

impl ExportOptions {
    pub fn mount_point(&self) -> Result<String> {
        normalize_mount_point(&self.mount_point)
    }
}

/// Android metadata rules and overrides applied during packing.
#[derive(Default, clap::Args)]
pub struct MetadataOptions {
    /// Android canned filesystem config for new entries
    #[arg(long)]
    pub fs_config: Option<PathBuf>,
    /// Override entry metadata with a JSON object keyed by workspace path
    #[arg(long)]
    pub metadata_overrides: Option<PathBuf>,
    /// Image path prefix when matching Android rules, such as /vendor
    #[arg(long)]
    pub mount_point: Option<String>,
}

#[derive(Clone, Copy)]
pub struct Permissions {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Serialize, Deserialize)]
pub struct StoredEntry<T> {
    #[serde(flatten)]
    pub entry: T,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_fs_config: bool,
    #[cfg(any(feature = "ext4", feature = "erofs"))]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub selinux_without_nul: bool,
}

impl<T> StoredEntry<T> {
    pub fn new(entry: T, from_fs_config: bool) -> Self {
        Self {
            entry,
            from_fs_config,
            #[cfg(any(feature = "ext4", feature = "erofs"))]
            selinux_without_nul: false,
        }
    }
}

fn normalize_mount_point(mount: &str) -> Result<String> {
    let trimmed = mount.trim_end_matches('/');
    ensure!(
        mount.starts_with('/')
            && trimmed.split('/').skip(1).all(|part| {
                !matches!(part, "" | "." | "..")
                    && !part.contains(['\0', '#'])
                    && !part.bytes().any(|b| b.is_ascii_whitespace())
            })
            && !trimmed.ends_with('*'),
        "invalid absolute --mount-point {mount:?}"
    );
    Ok(if trimmed.is_empty() { "/" } else { trimmed }.to_owned())
}

fn android_path(mount: &str, path: &str) -> String {
    if path.is_empty() {
        mount.to_owned()
    } else {
        format!("{}/{path}", mount.trim_end_matches('/'))
    }
}

pub fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// Returns false when the canned format cannot describe the path literally.
pub fn write_permissions(
    output: &mut impl Write,
    mount: &str,
    path: &str,
    permissions: Permissions,
    capabilities: Option<u64>,
) -> Result<bool> {
    let absolute = android_path(mount, path);
    // AOSP image builders look up the root with an empty path even with a mount point.
    let name = if path.is_empty() {
        ""
    } else {
        absolute.trim_start_matches('/')
    };
    if name.ends_with('*') || name.contains('#') || name.bytes().any(|b| b.is_ascii_whitespace()) {
        return Ok(false);
    }
    write!(
        output,
        "{name} {} {} {:04o}",
        permissions.uid,
        permissions.gid,
        permissions.mode & !TYPE
    )?;
    if let Some(capabilities) = capabilities {
        write!(output, " capabilities={capabilities:#x}")?;
    }
    writeln!(output)?;
    Ok(true)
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
    mount_point: Option<String>,
    workspace_mount: String,
    permissions: BTreeMap<String, FsRule>,
    workspace_permissions: BTreeMap<String, FsRule>,
    overrides: BTreeMap<String, Override>,
    #[cfg(any(feature = "ext4", feature = "erofs"))]
    contexts: ContextRules,
    #[cfg(any(feature = "ext4", feature = "erofs"))]
    workspace_contexts: ContextRules,
}

pub struct Resolved<'a> {
    pub permissions: Permissions,
    pub label: Option<&'a str>,
    pub capabilities: Option<u64>,
}

impl Policy {
    pub fn load(options: &MetadataOptions) -> Result<Self> {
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
            mount_point: options
                .mount_point
                .as_deref()
                .map(normalize_mount_point)
                .transpose()?,
            workspace_mount: "/".to_owned(),
            permissions: options
                .fs_config
                .as_deref()
                .map(config)
                .transpose()?
                .unwrap_or_default(),
            workspace_permissions: BTreeMap::new(),
            overrides,
            #[cfg(any(feature = "ext4", feature = "erofs"))]
            contexts: ContextRules::default(),
            #[cfg(any(feature = "ext4", feature = "erofs"))]
            workspace_contexts: ContextRules::default(),
        })
    }

    pub fn read_workspace(&mut self, workspace: &Path, mount: Option<&str>) -> Result<()> {
        if let Some(mount) = mount {
            self.workspace_mount = normalize_mount_point(mount)?;
            self.workspace_permissions = config(&workspace.join(FS_CONFIG))?;
        }
        Ok(())
    }

    pub fn resolve(
        &self,
        path: &str,
        original: Permissions,
        new: bool,
        from_fs_config: bool,
    ) -> Result<Resolved<'_>> {
        let workspace_path = android_path(&self.workspace_mount, path);
        let full = android_path(
            self.mount_point.as_deref().unwrap_or(&self.workspace_mount),
            path,
        );
        let config_path = if path.is_empty() { "" } else { &workspace_path };
        let workspace_rule = fs_rule(&self.workspace_permissions, config_path, None);
        ensure!(
            !from_fs_config || workspace_rule.is_some(),
            "missing workspace fs_config entry for {workspace_path:?}"
        );
        let rule = workspace_rule.or_else(|| {
            if new {
                fs_rule(&self.permissions, &full, Some(path))
            } else {
                None
            }
        });
        let mut permissions = original;
        let mut capabilities = rule.and_then(|rule| rule.capabilities);
        if let Some(rule) = rule {
            permissions = rule.permissions;
            permissions.mode |= original.mode & TYPE;
        }
        #[cfg(not(any(feature = "ext4", feature = "erofs")))]
        let mut label = None;
        #[cfg(any(feature = "ext4", feature = "erofs"))]
        let mut label = self
            .workspace_contexts
            .lookup(&workspace_path, original.mode & TYPE)?;
        #[cfg(any(feature = "ext4", feature = "erofs"))]
        if label.is_none() && new {
            label = self.contexts.lookup(&full, original.mode & TYPE)?;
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

fn fs_rule<'a>(
    rules: &'a BTreeMap<String, FsRule>,
    full: &str,
    relative: Option<&str>,
) -> Option<&'a FsRule> {
    let full = full.trim_start_matches('/');
    rules
        .get(full)
        .or_else(|| relative.and_then(|path| rules.get(path)))
        .or_else(|| {
            rules
                .iter()
                .filter_map(|(pattern, rule)| {
                    let prefix = pattern.strip_suffix('*')?;
                    (full.starts_with(prefix)
                        || relative.is_some_and(|path| path.starts_with(prefix)))
                    .then_some((prefix.len(), rule))
                })
                .max_by_key(|(length, _)| *length)
                .map(|(_, rule)| rule)
        })
}

#[cfg(any(feature = "ext4", feature = "erofs"))]
struct ContextRule {
    kind: Option<u16>,
    label: String,
}

#[cfg(any(feature = "ext4", feature = "erofs"))]
#[derive(Default)]
struct ContextRules {
    literals: BTreeMap<String, Vec<ContextRule>>,
    patterns: Vec<(pcre2::bytes::Regex, ContextRule)>,
}

#[cfg(any(feature = "ext4", feature = "erofs"))]
impl Policy {
    pub fn add_contexts(&mut self, files: &[PathBuf]) -> Result<()> {
        for path in files {
            self.contexts.read(path)?;
        }
        Ok(())
    }

    pub fn read_workspace_contexts(&mut self, workspace: &Path, required: bool) -> Result<()> {
        if required {
            self.workspace_contexts
                .read(&workspace.join(FILE_CONTEXTS))?;
        }
        Ok(())
    }
}

#[cfg(any(feature = "ext4", feature = "erofs"))]
const REGEX_META: &[u8] = br"\.^$?*+|[]{}()";

#[cfg(any(feature = "ext4", feature = "erofs"))]
impl ContextRules {
    fn read(&mut self, path: &Path) -> Result<()> {
        for (line_number, line) in BufReader::new(files::open(path)?).lines().enumerate() {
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
                let rule = ContextRule {
                    kind,
                    label: label.to_owned(),
                };
                if let Some(path) = literal_path(pattern) {
                    self.literals.entry(path).or_default().push(rule);
                } else {
                    let regex = pcre2::bytes::RegexBuilder::new()
                        .dotall(true)
                        .build(&format!(r"\A(?:{pattern})\z"))?;
                    self.patterns.push((regex, rule));
                }
                Ok(())
            })()
            .with_context(|| format!("{} line {}", path.display(), line_number + 1))?;
        }
        Ok(())
    }

    fn lookup(&self, path: &str, kind: u16) -> Result<Option<&str>> {
        let matches_kind = |rule: &ContextRule| rule.kind.is_none_or(|expected| expected == kind);
        if let Some(rule) = self
            .literals
            .get(path)
            .into_iter()
            .flatten()
            .rev()
            .find(|rule| matches_kind(rule))
        {
            return Ok(Some(&rule.label));
        }
        for (regex, rule) in self.patterns.iter().rev() {
            if matches_kind(rule) && regex.is_match(path.as_bytes())? {
                return Ok(Some(&rule.label));
            }
        }
        Ok(None)
    }
}

#[cfg(any(feature = "ext4", feature = "erofs"))]
fn literal_path(pattern: &str) -> Option<String> {
    let mut bytes = pattern.bytes();
    let mut literal = Vec::with_capacity(pattern.len());
    while let Some(byte) = bytes.next() {
        let byte = match byte {
            b'\\' => match bytes.next()? {
                b'x' => {
                    let high = char::from(bytes.next()?).to_digit(16)?;
                    let low = char::from(bytes.next()?).to_digit(16)?;
                    ((high << 4) | low) as u8
                }
                escaped if escaped.is_ascii_punctuation() => escaped,
                _ => return None,
            },
            metachar if REGEX_META.contains(&metachar) => return None,
            literal => literal,
        };
        literal.push(byte);
    }
    String::from_utf8(literal).ok()
}

#[cfg(any(feature = "ext4", feature = "erofs"))]
pub fn write_context(
    output: &mut impl Write,
    mount: &str,
    path: &str,
    kind: u16,
    label: &str,
) -> Result<()> {
    use std::fmt::Write as _;
    let mut pattern = String::new();
    for c in android_path(mount, path).chars() {
        if c.is_ascii_control() || c.is_ascii_whitespace() || c == '#' {
            write!(&mut pattern, "\\x{:02x}", c as u32)?;
        } else {
            if c.is_ascii() && REGEX_META.contains(&(c as u8)) {
                pattern.push('\\');
            }
            pattern.push(c);
        }
    }
    let flag = match kind {
        REG => "--",
        DIR => "-d",
        LINK => "-l",
        0o060000 => "-b",
        0o020000 => "-c",
        0o010000 => "-p",
        0o140000 => "-s",
        _ => anyhow::bail!("invalid file_contexts node type {kind:06o}"),
    };
    writeln!(output, "{pattern} {flag} {label}")?;
    Ok(())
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
