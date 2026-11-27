use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsStr,
    fs::{self, File, Metadata},
    io::{BufReader, BufWriter, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::files;

pub const DIR: u16 = 0o040000;
pub const REG: u16 = 0o100000;
pub const LINK: u16 = 0o120000;
pub const BLOCK: u16 = 0o060000;
pub const CHAR: u16 = 0o020000;
pub const FIFO: u16 = 0o010000;
pub const SOCKET: u16 = 0o140000;

const MASK: u16 = 0o170000;
const SELINUX: &str = "security.selinux";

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
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    pub mtime_nsec: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<(u32, u32)>,
    #[serde(default)]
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
    pub block_size: u32,
    pub image_size: u64,
    pub uuid: [u8; 16],
    #[serde(default)]
    pub name: String,
}

#[derive(Deserialize, Serialize)]
struct Manifest {
    volume: Volume,
    entries: BTreeMap<String, Entry>,
}

pub struct Stat {
    pub entry: Entry,
    pub size: u64,
}

pub trait Image {
    fn root(&self) -> u64;
    fn stat(&self, inode: u64) -> Result<Stat>;
    fn children(&self, inode: u64) -> Result<Vec<(Vec<u8>, u64)>>;
    fn read(&self, inode: u64, offset: u64, buffer: &mut [u8]) -> Result<()>;
    fn symlink(&self, inode: u64) -> Result<Vec<u8>>;
}

pub fn unpack(image: &impl Image, volume: Volume, workspace: &Path) -> Result<()> {
    files::directory(workspace, |workspace| {
        let root = workspace.join("root");
        fs::create_dir(&root)?;
        let mut entries = BTreeMap::new();
        let mut state = Extractor {
            root: &root,
            files: HashMap::new(),
            directories: HashSet::new(),
            buffer: vec![0; 128 * 1024],
        };
        state.visit(image, image.root(), "", &mut entries)?;
        let output = File::create_new(workspace.join("metadata.json"))?;
        let mut output = BufWriter::new(output);
        serde_json::to_writer_pretty(&mut output, &Manifest { volume, entries })?;
        output.write_all(b"\n")?;
        output.flush()?;
        Ok(())
    })
}

struct Extractor<'a> {
    root: &'a Path,
    files: HashMap<u64, PathBuf>,
    directories: HashSet<u64>,
    buffer: Vec<u8>,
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
        ensure!(
            !name.is_empty() || kind == DIR,
            "image root is not a directory"
        );
        let path = self.root.join(name);
        ensure!(
            entries.insert(name.to_owned(), entry).is_none(),
            "duplicate path {name:?}"
        );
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
                    fs::hard_link(first, &path)?;
                } else if kind == LINK {
                    symlink(OsStr::from_bytes(&image.symlink(inode)?), &path)?;
                } else {
                    let mut out = File::create_new(&path)?;
                    let mut offset = 0;
                    while offset < size {
                        let count = (size - offset).min(self.buffer.len() as u64) as usize;
                        let bytes = &mut self.buffer[..count];
                        image.read(inode, offset, bytes)?;
                        out.write_all(bytes)?;
                        offset += count as u64;
                    }
                    if entries[name].mode & 0o111 != 0 {
                        out.set_permissions(fs::Permissions::from_mode(0o700))?;
                    }
                }
                self.files.entry(inode).or_insert(path);
            }
            BLOCK | CHAR | FIFO | SOCKET => {}
            _ => anyhow::bail!("unsupported mode {:o} for {name:?}", entries[name].mode),
        }
        Ok(())
    }
}

fn child_name(parent: &str, child: &[u8]) -> Result<Option<String>> {
    let name = std::str::from_utf8(child).context("non-UTF-8 image path")?;
    if matches!(name, "." | "..") {
        return Ok(None);
    }
    ensure!(
        !name.is_empty() && !name.contains(['/', '\0']),
        "invalid image entry {name:?}"
    );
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
}

impl Tree {
    pub fn read(workspace: &Path) -> Result<Self> {
        let input = BufReader::new(files::open(&workspace.join("metadata.json"))?);
        let Manifest {
            volume,
            mut entries,
        } = serde_json::from_reader(input).context("parse filesystem metadata")?;
        let root = workspace.join("root");
        ensure!(
            fs::symlink_metadata(&root)?.is_dir(),
            "workspace root is not a directory"
        );
        ensure!(entries.contains_key(""), "missing root metadata entry");
        let labelled = entries.values().any(|e| e.xattrs.contains_key(SELINUX));

        let mut host = BTreeMap::new();
        list_host(&root, "", &mut host)?;
        let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
        let mut inodes: HashMap<(u64, u64), String> = HashMap::new();
        for (path, metadata) in host {
            let mode = metadata.mode() as u16;
            let kind = mode & MASK;
            ensure!(
                matches!(kind, DIR | REG | LINK),
                "unsupported host node {path:?}"
            );
            let entry = match entries.remove(&path) {
                Some(entry) => {
                    ensure!(
                        entry.kind() == kind,
                        "file type changed for {path:?}; update its metadata"
                    );
                    entry
                }
                None => {
                    ensure!(
                        !labelled,
                        "missing metadata for {path:?}; add its security.selinux label explicitly"
                    );
                    Entry {
                        mode,
                        uid: 0,
                        gid: 0,
                        mtime: metadata.mtime(),
                        mtime_nsec: u32::try_from(metadata.mtime_nsec())?,
                        device: None,
                        xattrs: BTreeMap::new(),
                    }
                }
            };
            let mut hardlink = None;
            if metadata.nlink() > 1 && matches!(kind, REG | LINK) {
                let key = (metadata.dev(), metadata.ino());
                if let Some(first) = inodes.get(&key) {
                    ensure!(
                        nodes[first].entry == entry,
                        "hard links {first:?} and {path:?} have different metadata"
                    );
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

        for (path, entry) in entries {
            if !matches!(entry.kind(), BLOCK | CHAR | FIFO | SOCKET) {
                continue;
            }
            ensure!(
                !path.is_empty()
                    && !path.contains('\0')
                    && path.split('/').all(|part| !matches!(part, "" | "." | "..")),
                "invalid special file path {path:?}"
            );
            let (parent, _) = split_path(&path);
            if let Some(node) = nodes.get(parent) {
                ensure!(
                    node.entry.kind() == DIR,
                    "special file parent is not a directory for {path:?}"
                );
                nodes.insert(
                    path,
                    Node {
                        entry,
                        size: 0,
                        hardlink: None,
                    },
                );
            }
        }
        Ok(Self {
            root,
            volume,
            nodes,
        })
    }

    pub fn verify_labels(&self, image: &impl Image) -> Result<()> {
        let mut visited = 0;
        self.verify_at(image, "", image.root(), &mut visited)?;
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
        if expected.kind() == DIR {
            for (child, inode) in image.children(inode)? {
                if let Some(name) = child_name(path, &child)? {
                    self.verify_at(image, &name, inode, seen)?;
                }
            }
        }
        Ok(())
    }
}

pub fn split_path(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn list_host(root: &Path, relative: &str, nodes: &mut BTreeMap<String, Metadata>) -> Result<()> {
    let path = root.join(relative);
    let metadata = fs::symlink_metadata(&path)?;
    if metadata.is_dir() {
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(child) = child_name(relative, name.as_bytes())? {
                list_host(root, &child, nodes)?;
            }
        }
    }
    nodes.insert(relative.to_owned(), metadata);
    Ok(())
}
