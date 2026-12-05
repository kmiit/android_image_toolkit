use std::{
    collections::HashSet,
    io::{self, BufWriter, Write},
    path::PathBuf,
    sync::Arc,
};

#[cfg(feature = "payload")]
use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};

use crate::{
    files,
    input::Device,
    progress::{self, Unit},
};

use super::workspace::{DIR, FILE_BUFFER_SIZE, Image, REG, copy_file};

#[derive(clap::Args)]
struct Input {
    /// Raw or sparse filesystem image, super image, or OTA payload
    input: PathBuf,
    /// Limit processing to these partition names
    #[arg(short, long, value_delimiter = ',')]
    partition: Vec<String>,
    /// Super metadata slot (default 0)
    #[cfg(feature = "super")]
    #[arg(long)]
    slot: Option<u32>,
    /// Original partition images for an incremental payload
    #[cfg(feature = "payload")]
    #[arg(long)]
    source_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct ListArgs {
    #[command(flatten)]
    input: Input,
}

impl ListArgs {
    pub fn run(self) -> Result<()> {
        let mut output = BufWriter::new(io::stdout().lock());
        self.input.visit(|partition, image| {
            let progress = progress::count(
                format_args!("Listing files in {}", partition.unwrap_or("image")),
                Unit::Items("paths"),
                None,
            );
            list(&*image, partition, &mut output, &progress)
        })?;
        Ok(output.flush()?)
    }
}

#[derive(clap::Args)]
pub struct ExtractArgs {
    #[command(flatten)]
    input: Input,
    /// File path within the image, optionally prefixed with PARTITION:
    path: String,
    /// New output file
    output: PathBuf,
}

impl ExtractArgs {
    pub fn run(mut self) -> Result<()> {
        if let Some((partition, path)) = self.path.split_once(":/")
            && !partition.contains('/')
        {
            ensure!(
                valid_partition(partition),
                "invalid partition name {partition:?}"
            );
            ensure!(
                self.input.partition.is_empty() || self.input.partition == [partition],
                "path partition conflicts with --partition"
            );
            self.input.partition = vec![partition.to_owned()];
            self.path = format!("/{path}");
        }
        ensure!(
            self.input.partition.len() <= 1,
            "extract-file accepts only one partition"
        );
        let path = decode_path(&self.path)?;
        let parts: Vec<_> = path
            .strip_prefix(b"/")
            .unwrap_or(&path)
            .split(|&byte| byte == b'/')
            .collect();
        ensure!(
            parts
                .iter()
                .all(|name| valid_child(name) && !matches!(*name, b"." | b"..")),
            "invalid file path {:?}",
            self.path
        );
        let source = self.input.open()?;
        ensure!(
            !self.input.partition.is_empty() || matches!(source, Source::Image(_)),
            "choose a partition with --partition or use PARTITION:/path"
        );
        source.visit(&self.input.partition, |_, image| {
            let (inode, kind, size) = lookup(&*image, &parts)?
                .with_context(|| format!("file {:?} was not found", self.path))?;
            ensure!(kind == REG, "{:?} is not a regular file", self.path);
            let progress = progress::count(
                format_args!("Extracting {:?}", self.path),
                Unit::Bytes,
                Some(size),
            );
            files::write(&self.output, |output| {
                copy_file(
                    &*image,
                    inode,
                    size,
                    output,
                    &mut vec![0; FILE_BUFFER_SIZE],
                    |bytes| progress.advance(bytes),
                )
            })
        })
    }
}

type Visitor<'a> = dyn FnMut(Option<&str>, Box<dyn Image>) -> Result<()> + 'a;

impl Input {
    fn visit(&self, visitor: impl FnMut(Option<&str>, Box<dyn Image>) -> Result<()>) -> Result<()> {
        self.open()?.visit(&self.partition, visitor)
    }

    fn open(&self) -> Result<Source> {
        #[cfg(all(feature = "payload", not(feature = "http")))]
        if self
            .input
            .to_str()
            .is_some_and(|input| input.starts_with("http://") || input.starts_with("https://"))
        {
            return self.payload(crate::payload::open(&self.input)?);
        }
        #[cfg(any(feature = "sparse", feature = "super"))]
        crate::block::require_complete_sparse(&self.input)?;
        progress::stage("Opening image input");
        let device = Device::open(&self.input)?;
        let header = device.header(4)?;
        #[cfg(feature = "payload")]
        if header.starts_with(b"CrAU") || header.starts_with(b"PK\x03\x04") {
            return self.payload(
                unpayload::Payload::from_reader(Arc::new(device))
                    .context("open Android OTA payload")?,
            );
        }
        #[cfg(feature = "payload")]
        ensure!(
            self.source_dir.is_none(),
            "--source-dir requires an OTA payload"
        );
        #[cfg(feature = "super")]
        let slot = self.slot;
        #[cfg(not(feature = "super"))]
        let slot = None;
        Source::image(device, &header, slot)
    }

    #[cfg(feature = "payload")]
    fn payload(&self, payload: unpayload::Payload) -> Result<Source> {
        #[cfg(feature = "super")]
        ensure!(self.slot.is_none(), "--slot requires a super image");
        Ok(Source::Payload(
            payload,
            unpayload::ImageOptions {
                source_dir: self.source_dir.clone(),
                ..Default::default()
            },
        ))
    }
}

enum Source {
    Image(Device),
    #[cfg(feature = "payload")]
    Payload(unpayload::Payload, unpayload::ImageOptions),
    #[cfg(feature = "super")]
    Super(Box<crate::super_image::contents::Super>),
}

impl Source {
    fn image(device: Device, header: &[u8], slot: Option<u32>) -> Result<Self> {
        let device = if header.starts_with(&0xed26_ff3au32.to_le_bytes()) {
            #[cfg(any(feature = "sparse", feature = "super"))]
            {
                let input = std::io::BufReader::new(device.cursor());
                let sparse = crate::block::open_sparse(input, device.size())?;
                let size = sparse.total_size();
                Device::reader(sparse, size)
            }
            #[cfg(not(any(feature = "sparse", feature = "super")))]
            anyhow::bail!("Android sparse images require the sparse or super feature");
        } else {
            device
        };
        #[cfg(feature = "super")]
        if crate::super_image::contents::is_super(&device.header(16 * 1024)?) {
            return Ok(Self::Super(Box::new(
                crate::super_image::contents::Super::open(device, slot.unwrap_or(0))?,
            )));
        }
        ensure!(slot.is_none(), "--slot requires a super image");
        Ok(Self::Image(device))
    }

    fn visit(
        self,
        selection: &[String],
        mut visitor: impl FnMut(Option<&str>, Box<dyn Image>) -> Result<()>,
    ) -> Result<()> {
        match self {
            Self::Image(device) => {
                ensure!(
                    selection.is_empty(),
                    "--partition requires a payload or super image"
                );
                inspect_partition(None, device, true, &mut visitor)
            }
            #[cfg(feature = "payload")]
            Self::Payload(payload, options) => {
                let available: BTreeSet<_> = payload
                    .partitions()
                    .iter()
                    .map(|part| part.partition_name.as_str())
                    .collect();
                let selected = if selection.is_empty() {
                    available
                } else {
                    for name in selection {
                        ensure!(
                            available.contains(name.as_str()),
                            "unknown payload partition {name:?}"
                        );
                    }
                    selection.iter().map(String::as_str).collect()
                };
                for name in selected {
                    ensure!(
                        valid_partition(name),
                        "invalid payload partition name {name:?}"
                    );
                    progress::stage(format_args!("Opening OTA partition {name}"));
                    let image = payload
                        .open_image(name, &options)
                        .with_context(|| format!("open OTA partition {name}"))?;
                    inspect_partition(
                        Some(name),
                        Device::new(image),
                        !selection.is_empty(),
                        &mut visitor,
                    )
                    .with_context(|| format!("read files in OTA partition {name}"))?;
                }
                Ok(())
            }
            #[cfg(feature = "super")]
            Self::Super(super_image) => super_image.visit(selection, |name, device| {
                inspect_partition(Some(name), device, !selection.is_empty(), &mut visitor)
            }),
        }
    }
}

fn inspect_partition(
    partition: Option<&str>,
    device: Device,
    required: bool,
    visitor: &mut Visitor<'_>,
) -> Result<()> {
    if let Some(image) = open_filesystem(device)? {
        return visitor(partition, image);
    }
    ensure!(
        !required,
        "{} is not a supported ext4 or EROFS filesystem image",
        partition.unwrap_or("input")
    );
    Ok(())
}

fn open_filesystem(device: Device) -> Result<Option<Box<dyn Image>>> {
    let mut header = [0; 1082];
    let len = device.size().min(header.len() as u64) as usize;
    device.read_at(0, &mut header[..len])?;
    #[cfg(feature = "erofs")]
    if header.get(1024..1028) == Some(&fs_erofs::EROFS_SUPER_MAGIC_V1.to_le_bytes()) {
        let image = fs_erofs::Filesystem::open(Arc::new(device)).context("open EROFS image")?;
        return Ok(Some(Box::new(image)));
    }
    #[cfg(feature = "ext4")]
    if header.get(1080..1082) == Some(&[0x53, 0xef])
        && matches!(header.get(1048..1052), Some([0..=6, 0, 0, 0]))
    {
        return Ok(Some(Box::new(super::ext4::mount(Arc::new(device))?)));
    }
    Ok(None)
}

#[cfg(feature = "meta")]
pub(crate) fn visit_build_properties(
    device: Device,
    slot: Option<u32>,
    mut visit: impl FnMut(Option<&str>, Vec<u8>) -> Result<()>,
) -> Result<()> {
    let header = device.header(4)?;
    match Source::image(device, &header, slot)? {
        Source::Image(device) => {
            for props in build_properties(device)? {
                visit(None, props)?;
            }
        }
        #[cfg(feature = "super")]
        Source::Super(image) => image.visit(&[], |name, device| {
            if crate::meta::property_partition(name).is_some() {
                for props in build_properties(device)? {
                    visit(Some(name), props)?;
                }
            }
            Ok(())
        })?,
        #[cfg(feature = "payload")]
        Source::Payload(..) => unreachable!("image sources do not contain a payload"),
    }
    Ok(())
}

#[cfg(feature = "meta")]
pub(crate) fn build_properties(device: Device) -> Result<Vec<Vec<u8>>> {
    let Some(image) = open_filesystem(device)? else {
        return Ok(Vec::new());
    };
    let mut properties = Vec::new();
    for path in [
        &["system", "build.prop"][..],
        &["build.prop"],
        &["etc", "build.prop"],
        &["system", "etc", "build.prop"],
        &["default.prop"],
    ] {
        let parts: Vec<_> = path.iter().map(|part| part.as_bytes()).collect();
        if let Some((inode, REG, size)) = lookup(&*image, &parts)? {
            ensure!(size <= 1024 * 1024, "Android property file exceeds 1 MiB");
            let mut bytes = vec![0; size as usize];
            image.read(inode, 0, &mut bytes)?;
            properties.push(bytes);
        }
    }
    Ok(properties)
}

fn lookup(image: &dyn Image, parts: &[&[u8]]) -> Result<Option<(u64, u16, u64)>> {
    let mut inode = image.root();
    let (mut kind, mut size) = image.kind_size(inode)?;
    for name in parts {
        if kind != DIR {
            return Ok(None);
        }
        let Some(next) = image
            .children(inode)?
            .into_iter()
            .find_map(|(entry, inode)| (entry == *name).then_some(inode))
        else {
            return Ok(None);
        };
        inode = next;
        (kind, size) = image.kind_size(inode)?;
    }
    Ok(Some((inode, kind, size)))
}

fn list(
    image: &dyn Image,
    partition: Option<&str>,
    output: &mut impl Write,
    progress: &progress::Counter,
) -> Result<()> {
    let root = image.root();
    let mut seen = HashSet::from([root]);
    let mut pending = Vec::new();
    push_children(image, root, b"/", &mut pending)?;
    while let Some((mut path, inode)) = pending.pop() {
        let (kind, _) = image.kind_size(inode)?;
        if kind == DIR {
            ensure!(
                seen.insert(inode),
                "duplicate directory inode at {}",
                escape(&path)
            );
            path.push(b'/');
            push_children(image, inode, &path, &mut pending)?;
        }
        if let Some(partition) = partition {
            write!(output, "{partition}:")?;
        }
        writeln!(output, "{}", escape(&path))?;
        progress.advance(1);
    }
    Ok(())
}

fn push_children(
    image: &dyn Image,
    inode: u64,
    parent: &[u8],
    pending: &mut Vec<(Vec<u8>, u64)>,
) -> Result<()> {
    let mut children = image.children(inode)?;
    children.sort_unstable_by(|left, right| right.0.cmp(&left.0));
    for (name, inode) in children {
        if matches!(&*name, b"." | b"..") {
            continue;
        }
        ensure!(
            valid_child(&name),
            "invalid directory entry in {}",
            escape(parent)
        );
        let mut path = parent.to_vec();
        path.extend(name);
        pending.push((path, inode));
    }
    Ok(())
}

fn valid_partition(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn valid_child(name: &[u8]) -> bool {
    !name.is_empty() && !name.contains(&0) && !name.contains(&b'/')
}

fn escape(path: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::new();
    for chunk in path.utf8_chunks() {
        for character in chunk.valid().chars() {
            match character {
                '\\' => output.push_str(r"\\"),
                '\n' => output.push_str(r"\n"),
                '\r' => output.push_str(r"\r"),
                '\t' => output.push_str(r"\t"),
                character if character.is_control() => {
                    let mut buf = [0; 4];
                    for byte in character.encode_utf8(&mut buf).as_bytes() {
                        let _ = write!(output, r"\x{byte:02x}");
                    }
                }
                character => output.push(character),
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(output, r"\x{byte:02x}");
        }
    }
    output
}

fn decode_path(path: &str) -> Result<Vec<u8>> {
    let mut bytes = path.bytes();
    let mut output = Vec::with_capacity(path.len());
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            output.push(byte);
            continue;
        }
        let byte = match bytes.next() {
            Some(b'\\') => b'\\',
            Some(b'n') => b'\n',
            Some(b'r') => b'\r',
            Some(b't') => b'\t',
            Some(b'x') => {
                let mut hex = || {
                    bytes
                        .next()
                        .and_then(|byte| char::from(byte).to_digit(16))
                        .context("invalid hexadecimal escape in file path")
                };
                (hex()? * 16 + hex()?) as u8
            }
            _ => anyhow::bail!("invalid escape in file path"),
        };
        output.push(byte);
    }
    Ok(output)
}

#[cfg(feature = "erofs")]
impl fs_core::BlockRead for Device {
    fn size_bytes(&self) -> u64 {
        self.size()
    }

    fn read_at(&self, offset: u64, output: &mut [u8]) -> fs_core::error::Result<()> {
        Ok(self.read_at(offset, output)?)
    }
}

#[cfg(feature = "ext4")]
impl fs_ext4::block_io::BlockDevice for Device {
    fn size_bytes(&self) -> u64 {
        self.size()
    }

    fn read_at(&self, offset: u64, output: &mut [u8]) -> fs_ext4::error::Result<()> {
        Ok(self.read_at(offset, output)?)
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_path, escape};

    #[test]
    fn displayed_paths_round_trip_arbitrary_filename_bytes() {
        let path = b"/dir/name: \\ \t\r\n\xff";
        let displayed = escape(path);
        assert!(!displayed.contains(['\t', '\r', '\n']));
        assert_eq!(decode_path(&displayed).unwrap(), path);
    }
}
