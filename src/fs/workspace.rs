use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, Metadata},
    io::{BufReader, BufWriter, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::files;

use super::{
    metadata_policy::{self, Permissions, Policy, StoredEntry},
    workspace_host::{self, Layout},
};

pub const DIR: u16 = 0o040000;
pub const REG: u16 = 0o100000;
pub const LINK: u16 = 0o120000;
pub const BLOCK: u16 = 0o060000;
pub const CHAR: u16 = 0o020000;
pub const FIFO: u16 = 0o010000;
pub const SOCKET: u16 = 0o140000;

const MASK: u16 = 0o170000;
const SELINUX: &str = "security.selinux";
const CAPABILITY: &str = "security.capability";
pub(super) const FILE_BUFFER_SIZE: usize = 128 * 1024;

/// Ownership, permissions, and SELinux rules for packing a filesystem image.
#[derive(Default, clap::Args)]
pub struct PackMetadata {
    #[command(flatten)]
    pub ownership: metadata_policy::MetadataOptions,
    /// Android text file_contexts for labelling new entries (repeatable)
    #[arg(long)]
    pub file_contexts: Vec<PathBuf>,
}

impl PackMetadata {
    pub(super) fn load(&self) -> Result<Policy> {
        let mut policy = Policy::load(&self.ownership)?;
        policy.add_contexts(&self.file_contexts)?;
        Ok(policy)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Attr {
    Text(String),
    Bytes(Vec<u8>),
}

impl Attr {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Text(text) => text.as_bytes(),
            Self::Bytes(bytes) => bytes,
        }
    }

    fn from_bytes(bytes: Vec<u8>) -> Self {
        match String::from_utf8(bytes) {
            Ok(text) => Self::Text(text),
            Err(error) => Self::Bytes(error.into_bytes()),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Entry {
    pub mode: u16,
    #[serde(default, skip_serializing_if = "metadata_policy::is_zero")]
    pub uid: u32,
    #[serde(default, skip_serializing_if = "metadata_policy::is_zero")]
    pub gid: u32,
    pub mtime: i64,
    pub mtime_nsec: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<(u32, u32)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub xattrs: BTreeMap<String, Attr>,
}

impl Entry {
    pub fn kind(&self) -> u16 {
        self.mode & MASK
    }

    fn label(&self) -> Option<&[u8]> {
        self.xattrs.get(SELINUX).map(Attr::bytes)
    }
}

pub fn attrs(raw: Vec<(Vec<u8>, Vec<u8>)>) -> Result<BTreeMap<String, Attr>> {
    let mut result = BTreeMap::new();
    for (name, bytes) in raw {
        let name = String::from_utf8(name).context("non-UTF-8 xattr name")?;
        ensure!(
            result.insert(name, Attr::from_bytes(bytes)).is_none(),
            "duplicate xattr name"
        );
    }
    Ok(result)
}

#[derive(Deserialize, Serialize)]
pub struct Volume {
    pub block_size: u64,
    pub image_size: u64,
    pub uuid: [u8; 16],
    #[serde(default)]
    pub name: String,
}

#[derive(Deserialize, Serialize)]
struct Manifest {
    volume: Volume,
    entries: BTreeMap<String, StoredEntry<Entry>>,
    #[serde(default)]
    mount_point: Option<String>,
    #[serde(flatten)]
    layout: Layout,
}

pub struct Stat {
    pub entry: Entry,
    pub size: u64,
}

pub trait Image {
    fn root(&self) -> u64;
    fn kind_size(&self, inode: u64) -> Result<(u16, u64)>;
    fn stat(&self, inode: u64) -> Result<Stat>;
    fn children(&self, inode: u64) -> Result<Vec<(Vec<u8>, u64)>>;
    fn read(&self, inode: u64, offset: u64, buffer: &mut [u8]) -> Result<()>;
    fn symlink(&self, inode: u64) -> Result<Vec<u8>>;
}

pub(super) fn unpack(
    image: &impl Image,
    volume: Volume,
    workspace: &Path,
    portable: bool,
    mount_point: String,
    flat: bool,
    extract_files: impl FnOnce(&[FileJob], &crate::progress::Counter) -> Result<()>,
) -> Result<()> {
    use crate::progress::{self, Unit};

    let scanning = progress::count(
        format_args!("Reading filesystem entries for {workspace:?}"),
        Unit::Items("entries"),
        None,
    );
    files::directory(workspace, |workspace| {
        let root = workspace_host::create_root(workspace, flat)?;
        let mut entries = BTreeMap::new();
        let mut state = Extractor {
            root: &root,
            files: HashMap::new(),
            directories: HashSet::new(),
            jobs: Vec::new(),
            hardlinks: Vec::new(),
            layout: Layout::for_unpack(portable),
            scanning,
        };
        state.visit(image, image.root(), "", &mut entries)?;
        let bytes = state
            .jobs
            .iter()
            .try_fold(0u64, |total, job| total.checked_add(job.size));
        let progress = progress::count(
            format_args!("Extracting files into {workspace:?}"),
            Unit::Bytes,
            bytes,
        );
        extract_files(&state.jobs, &progress)?;
        if !state.hardlinks.is_empty() {
            let progress = progress::count(
                "Restoring filesystem hard links",
                Unit::Items("links"),
                Some(state.hardlinks.len() as u64),
            );
            for (first, alias) in &state.hardlinks {
                state.layout.make_hardlink(&root, first, alias)?;
                progress.advance(1);
            }
        }
        progress::stage("Writing filesystem metadata");
        let metadata = workspace_host::create_metadata_dir(workspace, flat)?;
        let entries = export_metadata(&metadata, &mount_point, entries)?;
        let output = File::create_new(metadata.join("metadata.json"))?;
        let mut output = BufWriter::new(output);
        serde_json::to_writer_pretty(
            &mut output,
            &Manifest {
                volume,
                entries,
                mount_point: Some(mount_point),
                layout: state.layout,
            },
        )?;
        output.write_all(b"\n")?;
        output.flush()?;
        Ok(())
    })
}

fn export_metadata(
    workspace: &Path,
    mount: &str,
    entries: BTreeMap<String, Entry>,
) -> Result<BTreeMap<String, StoredEntry<Entry>>> {
    let mut config = BufWriter::new(File::create_new(
        workspace.join(metadata_policy::FS_CONFIG),
    )?);
    let mut contexts = BufWriter::new(File::create_new(
        workspace.join(metadata_policy::FILE_CONTEXTS),
    )?);
    let mut stored = BTreeMap::new();
    for (path, mut entry) in entries {
        let capabilities = entry.xattrs.get(CAPABILITY).and_then(capability_mask);
        let exported = metadata_policy::write_permissions(
            &mut config,
            mount,
            &path,
            Permissions {
                mode: entry.mode,
                uid: entry.uid,
                gid: entry.gid,
            },
            capabilities,
        )?;
        if exported {
            entry.mode = entry.kind();
            entry.uid = 0;
            entry.gid = 0;
            if capabilities.is_some() {
                entry.xattrs.remove(CAPABILITY);
            }
        }
        let mut selinux_without_nul = false;
        if let Some(bytes) = entry.label() {
            let text = bytes.strip_suffix(&[0]).unwrap_or(bytes);
            if let Ok(label) = std::str::from_utf8(text)
                && !label.is_empty()
                && label != "<<none>>"
                && !label
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            {
                metadata_policy::write_context(&mut contexts, mount, &path, entry.kind(), label)?;
                selinux_without_nul = text.len() == bytes.len();
                entry.xattrs.remove(SELINUX);
            }
        }
        let mut record = StoredEntry::new(entry, exported);
        record.selinux_without_nul = selinux_without_nul;
        stored.insert(path, record);
    }
    config.flush()?;
    contexts.flush()?;
    Ok(stored)
}

fn capability_mask(attr: &Attr) -> Option<u64> {
    let [flags, low, low_inheritable, high, high_inheritable] = attr.bytes().as_chunks::<4>().0
    else {
        return None;
    };
    if attr.bytes().len() != 20
        || u32::from_le_bytes(*flags) != 0x0200_0001
        || *low_inheritable != [0; 4]
        || *high_inheritable != [0; 4]
    {
        return None;
    }
    let mask = u64::from(u32::from_le_bytes(*low)) | (u64::from(u32::from_le_bytes(*high)) << 32);
    (mask != 0).then_some(mask)
}

struct Extractor<'a> {
    root: &'a Path,
    files: HashMap<u64, PathBuf>,
    directories: HashSet<u64>,
    jobs: Vec<FileJob>,
    hardlinks: Vec<(PathBuf, PathBuf)>,
    layout: Layout,
    scanning: crate::progress::Counter,
}

impl Extractor<'_> {
    fn visit(
        &mut self,
        image: &impl Image,
        inode: u64,
        name: &str,
        entries: &mut BTreeMap<String, Entry>,
    ) -> Result<()> {
        let Stat { entry, size } = image
            .stat(inode)
            .with_context(|| format!("read image entry {name:?}"))?;
        let kind = entry.kind();
        let mode = entry.mode;
        ensure!(
            !name.is_empty() || kind == DIR,
            "image root is not a directory"
        );
        let path = self.root.join(name);
        ensure!(
            entries.insert(name.to_owned(), entry).is_none(),
            "duplicate path {name:?}"
        );
        self.scanning.advance(1);
        match kind {
            DIR => {
                ensure!(
                    self.directories.insert(inode),
                    "duplicate directory inode for {name:?}"
                );
                if !name.is_empty() {
                    fs::create_dir(&path)?;
                }
                for (child, inode) in image.children(inode)? {
                    let Some(relative) = child_name(name, &child)? else {
                        continue;
                    };
                    self.visit(image, inode, &relative, entries)?;
                }
            }
            REG | LINK => {
                if let Some(first) = self.files.get(&inode) {
                    self.hardlinks.push((first.clone(), path));
                    return Ok(());
                }
                if kind == LINK {
                    workspace_host::make_link(&path, &image.symlink(inode)?, self.layout.portable)?;
                } else {
                    self.jobs.push(FileJob {
                        inode,
                        size,
                        path: path.clone(),
                        #[cfg(unix)]
                        executable: !self.layout.portable && mode & 0o111 != 0,
                    });
                }
                self.files.insert(inode, path);
            }
            BLOCK | CHAR | FIFO | SOCKET => {}
            _ => anyhow::bail!("unsupported mode {mode:o} for {name:?}"),
        }
        Ok(())
    }
}

pub(super) fn write_files(
    image: &impl Image,
    jobs: &[FileJob],
    progress: &crate::progress::Counter,
) -> Result<()> {
    let mut buffer = vec![0; FILE_BUFFER_SIZE];
    let reporter = crate::progress::reporter();
    jobs.iter()
        .try_for_each(|job| job.write(image, &mut buffer, progress, &reporter))
}

pub(super) struct FileJob {
    inode: u64,
    size: u64,
    path: PathBuf,
    #[cfg(unix)]
    executable: bool,
}

impl FileJob {
    pub(super) fn write(
        &self,
        image: &impl Image,
        buffer: &mut [u8],
        progress: &crate::progress::Counter,
        reporter: &crate::progress::Reporter,
    ) -> Result<()> {
        let file = reporter.file(format_args!("Extracting {:?}", self.path), Some(self.size));
        let result = self.write_content(image, buffer, progress, &file.counter());
        file.finish(result.is_ok());
        result.with_context(|| format!("extract {}", self.path.display()))
    }

    fn write_content(
        &self,
        image: &impl Image,
        buffer: &mut [u8],
        progress: &crate::progress::Counter,
        file_progress: &crate::progress::Counter,
    ) -> Result<()> {
        let mut out = File::create_new(&self.path)?;
        copy_file(image, self.inode, self.size, &mut out, buffer, |bytes| {
            progress.advance(bytes);
            file_progress.advance(bytes);
        })?;
        #[cfg(unix)]
        if self.executable {
            use std::os::unix::fs::PermissionsExt;
            out.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
}

pub(super) fn copy_file(
    image: &(impl Image + ?Sized),
    inode: u64,
    size: u64,
    output: &mut impl Write,
    buffer: &mut [u8],
    mut advance: impl FnMut(u64),
) -> Result<()> {
    let mut offset = 0;
    while offset < size {
        let len = (size - offset).min(buffer.len() as u64) as usize;
        let bytes = &mut buffer[..len];
        image.read(inode, offset, bytes)?;
        output.write_all(bytes)?;
        offset += len as u64;
        advance(len as u64);
    }
    Ok(())
}

fn child_name(parent: &str, child: &[u8]) -> Result<Option<String>> {
    let name = std::str::from_utf8(child).context("non-UTF-8 image path")?;
    if matches!(name, "." | "..") {
        return Ok(None);
    }
    workspace_host::check_component(name)?;
    Ok(Some(if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }))
}

pub struct Node {
    pub entry: Entry,
    pub size: u64,
    pub hardlink: Option<String>,
}

pub struct Tree {
    pub root: PathBuf,
    pub volume: Volume,
    pub nodes: BTreeMap<String, Node>,
    layout: Layout,
}

impl Tree {
    pub fn read(workspace: &Path, mut policy: Policy) -> Result<Self> {
        crate::progress::stage(format_args!("Reading filesystem workspace {workspace:?}"));
        let (root, metadata) = workspace_host::read_paths(workspace)?;
        let input = BufReader::new(files::open(&metadata.join("metadata.json"))?);
        let Manifest {
            volume,
            mut entries,
            mount_point,
            layout,
        } = serde_json::from_reader(input).context("parse filesystem metadata")?;
        policy.read_workspace(&metadata, mount_point.as_deref())?;
        policy.read_workspace_contexts(&metadata, mount_point.is_some())?;
        ensure!(
            fs::symlink_metadata(&root)?.is_dir(),
            "workspace root is not a directory"
        );
        ensure!(entries.contains_key(""), "missing root metadata entry");
        let mut host = BTreeMap::new();
        list_host(&root, "", &metadata, &mut host)?;
        let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
        let mut inodes: HashMap<_, String> = HashMap::new();
        for (path, metadata) in host {
            let manifest_entry = entries.remove(&path);
            let mode = workspace_host::mode(
                &metadata,
                layout.portable
                    && manifest_entry
                        .as_ref()
                        .is_some_and(|record| record.entry.kind() == LINK),
            );
            let kind = mode & MASK;
            ensure!(
                matches!(kind, DIR | REG | LINK),
                "unsupported host node {path:?}"
            );
            let new = manifest_entry.is_none();
            let mut entry = match manifest_entry {
                Some(entry) => {
                    ensure!(
                        entry.entry.kind() == kind,
                        "file type changed for {path:?}; update its metadata"
                    );
                    entry
                }
                None => {
                    let (mtime, mtime_nsec) = workspace_host::mtime(&metadata)?;
                    let permissions = Permissions::new_entry(&path, mode);
                    let mut xattrs = BTreeMap::new();
                    let mut ancestor = split_path(&path).0;
                    loop {
                        if let Some(label) = nodes
                            .get(ancestor)
                            .and_then(|node| node.entry.xattrs.get(SELINUX))
                        {
                            xattrs.insert(SELINUX.into(), label.clone());
                            break;
                        }
                        if ancestor.is_empty() {
                            break;
                        }
                        ancestor = split_path(ancestor).0;
                    }
                    StoredEntry::new(
                        Entry {
                            mode: permissions.mode,
                            uid: permissions.uid,
                            gid: permissions.gid,
                            mtime,
                            mtime_nsec,
                            device: None,
                            xattrs,
                        },
                        false,
                    )
                }
            };
            apply_policy(&policy, &path, &mut entry, new)?;
            let entry = entry.entry;
            let mut hardlink = None;
            if matches!(kind, REG | LINK)
                && let Some(key) = layout.link_key(&path, &metadata)
            {
                if let Some(first) = inodes.get(&key) {
                    ensure!(
                        nodes[first].entry == entry,
                        "hard links {first:?} and {path:?} have different metadata"
                    );
                    if matches!(key, workspace_host::LinkKey::Workspace(_)) {
                        let first_path = root.join(first);
                        let other_path = root.join(&path);
                        if kind == LINK {
                            ensure!(
                                workspace_host::link_target(&first_path, layout.portable)?
                                    == workspace_host::link_target(&other_path, layout.portable)?,
                                "hardlinked symlink copies {first:?} and {path:?} differ"
                            );
                        } else {
                            workspace_host::verify_link_copy(&first_path, &other_path)?;
                        }
                    }
                    hardlink = Some(first.clone());
                } else {
                    inodes.insert(key, path.clone());
                }
            }
            nodes.insert(
                path,
                Node {
                    entry,
                    size: metadata.len(),
                    hardlink,
                },
            );
        }

        for (path, mut record) in entries {
            if !matches!(record.entry.kind(), BLOCK | CHAR | FIFO | SOCKET) {
                continue;
            }
            ensure!(
                !path.is_empty()
                    && !path.contains('\0')
                    && path.split('/').all(|part| !matches!(part, "" | "." | "..")),
                "invalid special file path {path:?}"
            );
            for name in path.split('/') {
                workspace_host::check_component(name)?;
            }
            let (parent, _) = split_path(&path);
            if let Some(node) = nodes.get(parent) {
                ensure!(
                    node.entry.kind() == DIR,
                    "special file parent is not a directory for {path:?}"
                );
                apply_policy(&policy, &path, &mut record, false)?;
                nodes.insert(
                    path,
                    Node {
                        entry: record.entry,
                        size: 0,
                        hardlink: None,
                    },
                );
            }
        }
        policy.check_overrides(nodes.keys().map(String::as_str))?;
        Ok(Self {
            root,
            volume,
            nodes,
            layout,
        })
    }

    pub fn link_target(&self, path: &str) -> Result<Vec<u8>> {
        workspace_host::link_target(&self.root.join(path), self.layout.portable)
    }

    pub fn verify_labels(&self, image: &impl Image) -> Result<()> {
        let progress = crate::progress::count(
            "Verifying rebuilt filesystem metadata",
            crate::progress::Unit::Items("entries"),
            Some(self.nodes.len() as u64),
        );
        let mut visited = 0;
        self.verify_at(image, "", image.root(), &mut visited, &progress)?;
        ensure!(
            visited == self.nodes.len(),
            "rebuilt filesystem is missing paths"
        );
        Ok(())
    }

    fn verify_at(
        &self,
        image: &impl Image,
        path: &str,
        inode: u64,
        seen: &mut usize,
        progress: &crate::progress::Counter,
    ) -> Result<()> {
        let expected = &self
            .nodes
            .get(path)
            .with_context(|| format!("unexpected path {path:?} in rebuilt image"))?
            .entry;
        let actual = image.stat(inode)?.entry;
        ensure!(
            expected.kind() == actual.kind(),
            "file type mismatch on {path:?}"
        );
        ensure!(
            expected.label() == actual.label(),
            "SELinux label mismatch on {path:?}"
        );
        *seen += 1;
        progress.advance(1);
        if expected.kind() == DIR {
            for (child, inode) in image.children(inode)? {
                if let Some(name) = child_name(path, &child)? {
                    self.verify_at(image, &name, inode, seen, progress)?;
                }
            }
        }
        Ok(())
    }
}

fn apply_policy(
    policy: &Policy,
    path: &str,
    record: &mut StoredEntry<Entry>,
    new: bool,
) -> Result<()> {
    let entry = &mut record.entry;
    let resolved = policy
        .resolve(
            path,
            Permissions {
                mode: entry.mode,
                uid: entry.uid,
                gid: entry.gid,
            },
            new,
            record.from_fs_config,
        )
        .with_context(|| format!("metadata for {path:?}"))?;
    entry.mode = resolved.permissions.mode;
    entry.uid = resolved.permissions.uid;
    entry.gid = resolved.permissions.gid;
    if let Some(label) = resolved.label {
        if label.is_empty() || label == "<<none>>" {
            entry.xattrs.remove(SELINUX);
        } else {
            let mut label = label.to_owned();
            if !record.selinux_without_nul {
                label.push('\0');
            }
            entry.xattrs.insert(SELINUX.to_owned(), Attr::Text(label));
        }
    }
    if let Some(capabilities) = resolved.capabilities {
        if capabilities == 0 {
            entry.xattrs.remove(CAPABILITY);
        } else {
            // Linux VFS_CAP_REVISION_2 with an effective permitted mask.
            let xattr = [
                0x0200_0001,
                capabilities as u32,
                0,
                (capabilities >> 32) as u32,
                0,
            ]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
            entry
                .xattrs
                .insert(CAPABILITY.to_owned(), Attr::Bytes(xattr));
        }
    }
    Ok(())
}

pub fn split_path(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn list_host(
    root: &Path,
    relative: &str,
    metadata_dir: &Path,
    nodes: &mut BTreeMap<String, Metadata>,
) -> Result<()> {
    let path = root.join(relative);
    let metadata = fs::symlink_metadata(&path)?;
    if metadata.is_dir() {
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            if relative.is_empty() && entry.path() == metadata_dir {
                continue;
            }
            let name = entry.file_name();
            if let Some(child) = child_name(
                relative,
                name.to_str()
                    .context("workspace path must be UTF-8")?
                    .as_bytes(),
            )? {
                list_host(root, &child, metadata_dir, nodes)?;
            }
        }
    }
    nodes.insert(relative.to_owned(), metadata);
    Ok(())
}
