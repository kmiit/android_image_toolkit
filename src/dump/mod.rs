use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, BufRead, BufReader, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use crate::{
    compression::{self, Format},
    files, progress,
};

mod archive;
mod manifest;

const MAX_LAYERS: usize = 24;

#[derive(clap::Args)]
pub struct Args {
    /// Firmware archive, image, directory, or HTTP(S) URL
    pub input: PathBuf,
    /// New directory to write extracted files and workspaces
    pub directory: PathBuf,
    #[cfg(feature = "payload")]
    /// Original partition images for an incremental A/B OTA
    #[arg(long)]
    pub source_dir: Option<PathBuf>,
    #[cfg(feature = "super")]
    /// Super metadata slot
    #[arg(long, default_value_t = 0)]
    pub slot: u32,
    /// Maximum workers for extraction and checksums (defaults to available CPUs)
    #[arg(long)]
    pub threads: Option<NonZeroUsize>,
    #[cfg(any(feature = "ext4", feature = "erofs", feature = "ramdisk"))]
    /// Use portable layouts for filesystem and ramdisk workspaces
    #[arg(long)]
    pub portable: bool,
}

#[derive(clap::Args)]
pub struct UnpackArgs {
    pub input: PathBuf,
    pub directory: PathBuf,
}

/// Extract a supported firmware archive into a new directory.
pub fn unpack_archive(input: &Path, output: &Path) -> Result<()> {
    #[cfg(feature = "http")]
    if let Some(url) = crate::http::url(input) {
        let remote = crate::http::Remote::open(url)?;
        let name = remote.name().to_owned();
        let size = remote.size();
        let mut reader = BufReader::new(remote);
        let format = archive::detect(&name, reader.fill_buf()?)
            .context("unrecognized firmware archive format")?;
        return archive::unpack_reader(reader, size, &name, output, format);
    }
    let mut reader = BufReader::new(files::open(input)?);
    let format = archive::detect(input, reader.fill_buf()?)
        .context("unrecognized firmware archive format")?;
    archive::unpack(input, output, format)
}

enum Kind {
    Archive(archive::Format),
    Compressed(Format),
    #[cfg(feature = "sparse")]
    Sparse,
    #[cfg(feature = "payload")]
    Payload,
    #[cfg(feature = "super")]
    Super,
    #[cfg(feature = "sdat")]
    BlockOta {
        partition: String,
        data: PathBuf,
    },
    #[cfg(feature = "boot")]
    Boot,
    #[cfg(feature = "ext4")]
    Ext4,
    #[cfg(feature = "erofs")]
    Erofs,
    #[cfg(feature = "ramdisk")]
    Ramdisk,
    #[cfg(feature = "dtb")]
    DeviceTree,
}

impl Kind {
    #[cfg(any(feature = "ext4", feature = "erofs", feature = "ramdisk"))]
    fn is_flat_workspace(&self) -> bool {
        match self {
            #[cfg(feature = "ext4")]
            Self::Ext4 => true,
            #[cfg(feature = "erofs")]
            Self::Erofs => true,
            #[cfg(feature = "ramdisk")]
            Self::Ramdisk => true,
            _ => false,
        }
    }

    fn partition_name<'a>(&'a self, input: &'a Path) -> Option<&'a str> {
        match self {
            Self::Archive(_) => None,
            #[cfg(feature = "payload")]
            Self::Payload => None,
            #[cfg(feature = "sdat")]
            Self::BlockOta { partition, .. } => Some(partition),
            _ if input.extension().is_some_and(|extension| {
                extension.eq_ignore_ascii_case("img") || extension.eq_ignore_ascii_case("simg")
            }) =>
            {
                input.file_stem()?.to_str()
            }
            _ => None,
        }
    }
}

impl Args {
    /// Create a dump with the default extraction options.
    pub fn new(input: impl Into<PathBuf>, directory: impl Into<PathBuf>) -> Self {
        Self {
            input: input.into(),
            directory: directory.into(),
            #[cfg(feature = "payload")]
            source_dir: None,
            #[cfg(feature = "super")]
            slot: 0,
            threads: None,
            #[cfg(any(feature = "ext4", feature = "erofs", feature = "ramdisk"))]
            portable: false,
        }
    }

    /// Extract the firmware into a new directory and write its file manifests.
    pub fn run(&self) -> Result<()> {
        #[cfg(feature = "http")]
        if let Some(url) = crate::http::url(&self.input) {
            return self.run_remote(url);
        }
        self.run_local(&self.input)
    }

    #[cfg(feature = "http")]
    fn run_remote(&self, url: &str) -> Result<()> {
        let remote = crate::http::Remote::open(url)?;
        let name = remote.name().to_owned();
        let size = remote.size();
        let mut reader = BufReader::new(remote);
        let bytes = reader.fill_buf()?;
        if let Some(format) = archive::detect(&name, bytes) {
            archive::unpack_reader(reader, size, &name, &self.directory, format)?;
        } else {
            #[cfg(feature = "payload")]
            if bytes.starts_with(b"CrAU") {
                let payload =
                    unpayload::Payload::from_reader(std::sync::Arc::new(reader.into_inner()))
                        .context("open remote Android OTA payload")?;
                crate::payload::extract_opened(&payload, &self.payload_options(&self.directory))?;
                return self.finish_remote_dump();
            }
            return reader.into_inner().with_local(|path| self.run_local(path));
        }
        self.finish_remote_dump()
    }

    #[cfg(feature = "http")]
    fn finish_remote_dump(&self) -> Result<()> {
        files::cleanup_directory_on_error(
            &self.directory,
            self.scan(&self.directory, 1, false)
                .and_then(|()| manifest::write(&self.directory, self.threads, None)),
        )
    }

    fn run_local(&self, input: &Path) -> Result<()> {
        progress::stage(format_args!("Identifying firmware {input:?}"));
        if input.metadata()?.is_dir() {
            let source = input.canonicalize()?;
            let parent = self
                .directory
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let output_name = self
                .directory
                .file_name()
                .context("dump output must name a new directory")?;
            let output = parent.canonicalize()?.join(output_name);
            files::directory(&self.directory, |directory| {
                copy_tree(&source, directory, &output)?;
                self.scan(directory, 0, false)
            })?;
        } else {
            #[cfg(any(feature = "sparse", feature = "super"))]
            crate::block::require_complete_sparse(input)?;
            let kind = identify(input, true)?
                .with_context(|| format!("unsupported firmware input {}", input.display()))?;
            #[cfg(any(feature = "ext4", feature = "erofs", feature = "ramdisk"))]
            let flat = kind.is_flat_workspace();
            self.expand(input, &self.directory, kind, 0)?;
            #[cfg(any(feature = "ext4", feature = "erofs", feature = "ramdisk"))]
            if flat {
                let result = (|| {
                    let (_, metadata) = crate::fs::workspace_paths(&self.directory)?;
                    manifest::write(&self.directory, self.threads, Some(&metadata))
                })();
                return files::cleanup_directory_on_error(&self.directory, result);
            }
        }
        files::cleanup_directory_on_error(
            &self.directory,
            manifest::write(&self.directory, self.threads, None),
        )
    }

    #[cfg(feature = "payload")]
    fn payload_options(&self, directory: &Path) -> unpayload::ExtractOptions {
        unpayload::ExtractOptions {
            output_dir: directory.to_owned(),
            source_dir: self.source_dir.clone(),
            threads: self.threads,
            ..Default::default()
        }
    }

    fn expand(&self, input: &Path, output: &Path, kind: Kind, layer: usize) -> Result<()> {
        ensure!(layer < MAX_LAYERS, "too many layers of nested firmware");
        progress::scope(format_args!("Dumping {input:?}"), || {
            self.expand_image(input, output, kind, layer)
        })
    }

    fn expand_image(&self, input: &Path, output: &Path, kind: Kind, layer: usize) -> Result<()> {
        let boot_parts = match &kind {
            #[cfg(feature = "boot")]
            Kind::Boot => true,
            _ => false,
        };
        match kind {
            Kind::Archive(format) => archive::unpack(input, output, format)?,
            Kind::Compressed(format) => files::directory(output, |out| {
                let mut input_file = BufReader::new(files::open(input)?);
                let file = out.join(decompressed_name(input));
                let progress = progress::count(
                    format_args!("Decompressing {input:?}"),
                    progress::Unit::Bytes,
                    Some(input_file.get_ref().metadata()?.len()),
                );
                files::write(&file, |output| {
                    compression::decompress(format, &mut progress.track(&mut input_file), output)
                })
            })?,
            #[cfg(feature = "sparse")]
            Kind::Sparse => files::directory(output, |out| {
                let name = input.file_stem().context("sparse image has no name")?;
                let mut raw = name.to_os_string();
                raw.push(".raw.img");
                crate::sparse::to_raw(input, &out.join(raw))
            })?,
            #[cfg(feature = "payload")]
            Kind::Payload => crate::payload::extract(input, &self.payload_options(output))?,
            #[cfg(feature = "super")]
            Kind::Super => crate::super_image::unpack(input, output, self.slot, &[], self.threads)?,
            #[cfg(feature = "sdat")]
            Kind::BlockOta { partition, data } => files::directory(output, |out| {
                crate::sdat::reconstruct(input, &data, &out.join(format!("{partition}.img")), None)
            })?,
            #[cfg(feature = "boot")]
            Kind::Boot => {
                crate::boot::unpack(input, output)?;
                #[cfg(feature = "dtb")]
                files::cleanup_directory_on_error(
                    output,
                    crate::dtb::kernel_entries(&output.join("kernel"), &output.join("kernel.dump")),
                )?;
            }
            #[cfg(feature = "ext4")]
            Kind::Ext4 => {
                return crate::fs::ext4::dump(input, output, self.portable);
            }
            #[cfg(feature = "erofs")]
            Kind::Erofs => {
                return crate::fs::erofs::dump(input, output, self.portable, self.threads);
            }
            #[cfg(feature = "ramdisk")]
            Kind::Ramdisk => {
                return crate::fs::ramdisk::dump(input, output, self.portable);
            }
            #[cfg(feature = "dtb")]
            Kind::DeviceTree => return crate::dtb::dump(input, output),
        }
        files::cleanup_directory_on_error(output, self.scan(output, layer + 1, boot_parts))
    }

    fn scan(&self, directory: &Path, layer: usize, boot_parts: bool) -> Result<()> {
        progress::stage(format_args!("Inspecting extracted files in {directory:?}"));
        let mut directories = vec![directory.to_owned()];
        while let Some(directory) = directories.pop() {
            // Collect the original entries before creating any nested workspaces.
            let mut entries = fs::read_dir(&directory)?.collect::<io::Result<Vec<_>>>()?;
            entries.sort_by_key(|entry| entry.file_name());
            #[cfg(any(feature = "sparse", feature = "super"))]
            let mut fragments = std::collections::BTreeMap::<String, Vec<(usize, PathBuf)>>::new();
            for entry in entries {
                let kind = entry.file_type()?;
                let path = entry.path();
                #[cfg(any(feature = "sparse", feature = "super"))]
                if !boot_parts
                    && kind.is_file()
                    && let Some((image, index)) = crate::block::sparse_fragment(&path)
                {
                    let index = index
                        .parse()
                        .context("sparse fragment index is too large")?;
                    fragments
                        .entry(image.to_owned())
                        .or_default()
                        .push((index, path));
                    continue;
                }
                if kind.is_dir() {
                    directories.push(path);
                } else if kind.is_file()
                    && (!boot_parts
                        || boot_ramdisk(&path)
                        || entry.file_name() == "dtb"
                        || entry.file_name() == "recovery_dtbo")
                    && let Some(kind) = identify(&path, false)?
                {
                    #[cfg(feature = "ramdisk")]
                    let kind =
                        if boot_parts && matches!(kind, Kind::Compressed(_)) && boot_ramdisk(&path)
                        {
                            Kind::Ramdisk
                        } else {
                            kind
                        };
                    let output =
                        workspace_path(&directory, &entry.file_name(), kind.partition_name(&path))?;
                    self.expand(&path, &output, kind, layer)
                        .with_context(|| format!("dump {}", path.display()))?;
                    progress::stage(format_args!("Inspecting extracted files in {directory:?}"));
                }
            }
            #[cfg(any(feature = "sparse", feature = "super"))]
            for (image, mut parts) in fragments {
                parts.sort_by_key(|(index, _)| *index);
                let parts: Vec<_> = parts.into_iter().map(|(_, path)| path).collect();
                let merged = tempfile::tempdir_in(&directory)?;
                let name = format!("{image}.img");
                let raw = merged.path().join(&name);
                let output = workspace_path(&directory, OsStr::new(&name), Some(&image))?;
                crate::block::sparse::merge(&parts, &raw)
                    .with_context(|| format!("merge split sparse image {name}"))?;
                if let Some(kind) = identify(&raw, false)? {
                    self.expand(&raw, &output, kind, layer)?;
                } else {
                    files::directory(&output, |output| {
                        fs::rename(&raw, output.join(name))?;
                        Ok(())
                    })?;
                }
            }
        }
        Ok(())
    }
}

fn workspace_path(
    directory: &Path,
    input_name: &OsStr,
    partition: Option<&str>,
) -> Result<PathBuf> {
    let Some(partition) = partition
        .filter(|name| !matches!(*name, "." | "..") && files::check_component(name).is_ok())
    else {
        let mut name = input_name.to_os_string();
        name.push(".dump");
        return Ok(directory.join(name));
    };

    let mut output = directory.join(partition);
    let mut suffix = 0;
    loop {
        match output.symlink_metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(output),
            Err(error) => return Err(error).with_context(|| format!("stat {}", output.display())),
            Ok(_) => {
                suffix += 1;
                output = directory.join(format!("{partition}.{suffix}"));
            }
        }
    }
}

fn identify(path: &Path, top: bool) -> Result<Option<Kind>> {
    #[cfg(feature = "sdat")]
    if !top
        && let Some(partition) = path.file_name().and_then(OsStr::to_str).and_then(|name| {
            name.strip_suffix(".new.dat.xz")
                .or_else(|| name.strip_suffix(".new.dat.br"))
        })
        && path
            .with_file_name(format!("{partition}.transfer.list"))
            .is_file()
    {
        return Ok(None);
    }
    #[cfg(feature = "sdat")]
    if let Some(partition) = path
        .file_name()
        .and_then(OsStr::to_str)
        .and_then(|name| name.strip_suffix(".transfer.list"))
        .filter(|name| !name.is_empty())
    {
        for extension in [".new.dat", ".new.dat.br", ".new.dat.xz"] {
            let data = path.with_file_name(format!("{partition}{extension}"));
            if data.symlink_metadata().is_ok_and(|meta| meta.is_file()) {
                return Ok(Some(Kind::BlockOta {
                    partition: partition.to_owned(),
                    data,
                }));
            }
        }
    }

    let mut input = BufReader::with_capacity(16 * 1024, files::open(path)?);
    let bytes = input.fill_buf()?;
    if let Some(format) = archive::detect(path, bytes) {
        // Preserve APKs, APEX packages and other ZIP-based files in a firmware tree.
        return Ok((!matches!(format, archive::Format::Zip)
            || top
            || path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("zip")))
        .then_some(Kind::Archive(format)));
    }
    #[cfg(feature = "boot")]
    if bytes.starts_with(b"ANDROID!") || bytes.starts_with(b"VNDRBOOT") {
        return Ok(Some(Kind::Boot));
    }
    #[cfg(feature = "payload")]
    if bytes.starts_with(b"CrAU") {
        return Ok(Some(Kind::Payload));
    }
    #[cfg(any(feature = "sparse", feature = "super"))]
    if bytes.starts_with(&lp_sparse::format::SPARSE_HEADER_MAGIC.to_le_bytes()) {
        #[cfg(feature = "super")]
        if crate::super_image::is_sparse_super(path)? {
            return Ok(Some(Kind::Super));
        }
        #[cfg(feature = "sparse")]
        return Ok(Some(Kind::Sparse));
        #[cfg(not(feature = "sparse"))]
        return Ok(None);
    }
    #[cfg(feature = "super")]
    if [
        liblp::get_primary_geometry_offset(),
        liblp::get_backup_geometry_offset(),
    ]
    .into_iter()
    .any(|offset| {
        bytes.get(offset as usize..).is_some_and(|bytes| {
            bytes.starts_with(&liblp::LP_METADATA_GEOMETRY_MAGIC.to_le_bytes())
        })
    }) {
        return Ok(Some(Kind::Super));
    }
    #[cfg(feature = "ext4")]
    if bytes.get(1080..1082) == Some(&[0x53, 0xef])
        && matches!(bytes.get(1048..1052), Some([0..=6, 0, 0, 0]))
    {
        return Ok(Some(Kind::Ext4));
    }
    #[cfg(feature = "erofs")]
    if bytes
        .get(fs_erofs::EROFS_SUPER_OFFSET as usize..)
        .is_some_and(|bytes| bytes.starts_with(&fs_erofs::EROFS_SUPER_MAGIC_V1.to_le_bytes()))
    {
        return Ok(Some(Kind::Erofs));
    }
    #[cfg(feature = "ramdisk")]
    if bytes.starts_with(hadris_cpio_raw::NEWC_MAGIC)
        || bytes.starts_with(hadris_cpio_raw::NEWC_CRC_MAGIC)
    {
        return Ok(Some(Kind::Ramdisk));
    }
    #[cfg(feature = "dtb")]
    if bytes.starts_with(&0xd00d_feedu32.to_be_bytes())
        || bytes.starts_with(&0xd7b7_ab1eu32.to_be_bytes())
    {
        return Ok(Some(Kind::DeviceTree));
    }
    if !top
        && bytes.starts_with(&[0x1f, 0x8b])
        && !bytes
            .get(2..10)
            .is_some_and(|header| header[0] == 8 && header[1] & 0xe0 == 0)
    {
        return Ok(None);
    }
    let format = Format::detect_file(path, &mut input)?;
    Ok((format != Format::Raw).then_some(Kind::Compressed(format)))
}

fn boot_ramdisk(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| {
            matches!(name, "ramdisk" | "vendor_ramdisk") || name.starts_with("vendor_ramdisk_")
        })
}

fn decompressed_name(path: &Path) -> OsString {
    if path.extension().and_then(OsStr::to_str).is_some_and(|ext| {
        ["gz", "lz4", "xz", "br", "zst", "zstd"]
            .iter()
            .any(|suffix| ext.eq_ignore_ascii_case(suffix))
    }) && let Some(stem) = path.file_stem()
    {
        return stem.to_os_string();
    }
    let mut name = path
        .file_name()
        .unwrap_or_else(|| OsStr::new("data"))
        .to_os_string();
    name.push(".raw");
    name
}

fn copy_tree(source: &Path, destination: &Path, output: &Path) -> Result<()> {
    let progress = progress::count(
        format_args!("Copying input directory {source:?}"),
        progress::Unit::Bytes,
        None,
    );
    let mut directories = vec![(source.to_owned(), destination.to_owned())];
    while let Some((source, destination)) = directories.pop() {
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            let source = entry.path();
            if source == output {
                continue;
            }
            let name = entry.file_name();
            files::check_component(name.to_str().context("input path must be UTF-8")?)?;
            let path = destination.join(name);
            let kind = entry.file_type()?;
            if kind.is_dir() {
                fs::create_dir(&path)?;
                directories.push((source, path));
            } else if kind.is_symlink() {
                File::create_new(&path)?
                    .write_all(fs::read_link(source)?.as_os_str().as_encoded_bytes())?;
            } else {
                progress.copy(
                    &mut files::open(&source)?,
                    &mut File::create_new(&path)?,
                    u64::MAX,
                )?;
            }
        }
    }
    Ok(())
}
