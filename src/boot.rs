use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use abootimg_oxide::{
    EitherHeader::{self, Standard, Vendor},
    Header as StandardHeader, HeaderV0Versioned, HeaderV3, OsPatch, OsVersion, OsVersionPatch,
    binrw::{BinRead, BinWrite},
};
use anyhow::{Context, Result, ensure};
use sha1::{Digest, Sha1};

#[cfg(feature = "avb")]
use crate::image::copy_at;
use crate::{
    avb::Footer,
    files,
    image::{as_u32, check_range, copy_exact, le32, put_le32},
    progress::{self, Unit},
};

const MODERN_PAGE_SIZE: u32 = 4096;
#[cfg(feature = "avb")]
const GKI_SIGNATURE_SIZE: u32 = 4096;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Create an unsigned init_boot v4 image from a ramdisk file
    CreateInitBoot {
        ramdisk: PathBuf,
        image: PathBuf,
        #[arg(long, allow_hyphen_values = true)]
        cmdline: Option<String>,
        /// Android release version, such as 16.0.0
        #[arg(long, value_name = "A[.B[.C]]")]
        os_version: Option<String>,
        /// Android security patch level as YYYY-MM (an optional day is discarded)
        #[arg(long, value_name = "YYYY-MM[-DD]")]
        os_patch_level: Option<String>,
    },
    /// Display image header and section layout
    Info { image: PathBuf },
    #[cfg(feature = "avb")]
    /// Write the embedded GKI signature of a v4 boot image
    SignGki {
        image: PathBuf,
        output: PathBuf,
        #[command(flatten)]
        signing: crate::signing::KeyArgs,
    },
    /// Extract files and a reusable header into a new directory
    Unpack { image: PathBuf, directory: PathBuf },
    /// Rebuild an image from an unpacked directory
    Repack {
        directory: PathBuf,
        image: PathBuf,
        /// Replace the kernel command line in the image header
        #[arg(long, allow_hyphen_values = true)]
        cmdline: Option<String>,
        /// Replace the product name in legacy boot or vendor_boot headers
        #[arg(long)]
        board: Option<String>,
        /// Preserve the original AVB data if the rebuilt payload is byte-for-byte identical
        #[arg(long, value_name = "ORIGINAL_IMAGE")]
        preserve_avb: Option<PathBuf>,
    },
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::CreateInitBoot {
            ramdisk,
            image,
            cmdline,
            os_version,
            os_patch_level,
        } => {
            let version = os_version
                .as_deref()
                .map(parse_os_version)
                .transpose()?
                .unwrap_or(OsVersion(0));
            let patch = os_patch_level
                .as_deref()
                .map(parse_os_patch)
                .transpose()?
                .unwrap_or(OsPatch(0));
            create_init_boot(
                &ramdisk,
                &image,
                cmdline.as_deref(),
                OsVersionPatch::new(version, patch),
            )
        }
        Command::Info { image } => info(&image),
        #[cfg(feature = "avb")]
        Command::SignGki {
            image,
            output,
            signing,
        } => {
            let key = signing
                .load(crate::signing::AVB_TEST_KEY)?
                .context("provide --key or --test-key")?;
            sign_gki(&image, &output, &key)
        }
        Command::Unpack { image, directory } => unpack(&image, &directory),
        Command::Repack {
            directory,
            image,
            cmdline,
            board,
            preserve_avb,
        } => repack(
            &directory,
            &image,
            cmdline.as_deref(),
            board.as_deref(),
            preserve_avb.as_deref(),
        ),
    }
}

struct Header {
    model: EitherHeader,
    page_size: u32,
    bytes: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Kernel,
    Ramdisk,
    Second,
    RecoveryDtbo,
    Dtb,
    BootSignature,
    VendorRamdisk,
    VendorTable,
    Bootconfig,
}

impl Section {
    fn name(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Ramdisk => "ramdisk",
            Self::Second => "second",
            Self::RecoveryDtbo => "recovery_dtbo",
            Self::Dtb => "dtb",
            Self::BootSignature => "boot_signature",
            Self::VendorRamdisk => "vendor_ramdisk",
            Self::VendorTable => "vendor_ramdisk_table",
            Self::Bootconfig => "bootconfig",
        }
    }
}

impl Header {
    fn read(input: &mut (impl Read + Seek)) -> Result<Self> {
        input.rewind()?;
        let model = EitherHeader::read(input).context("read Android boot image header")?;
        let page_size = match &model {
            Standard(StandardHeader::V0(header)) => header.page_size,
            Standard(StandardHeader::V3(_)) => MODERN_PAGE_SIZE,
            Vendor(header) => header.page_size,
        };
        ensure!(
            (512..=65536).contains(&page_size) && page_size.is_power_of_two(),
            "invalid boot image page size {page_size}"
        );
        let header_span = align(input.stream_position()?, page_size);
        let mut bytes = vec![0; header_span as usize];
        input.rewind()?;
        input
            .read_exact(&mut bytes)
            .context("read padded boot header")?;
        if matches!(model, Vendor(_)) {
            let version = le32(&bytes, 8);
            ensure!(
                matches!(version, 3 | 4),
                "unsupported vendor_boot header version {version}"
            );
        }
        Ok(Self {
            model,
            page_size,
            bytes,
        })
    }

    fn parts(model: &mut EitherHeader) -> Vec<(Section, &mut u32)> {
        match model {
            Standard(StandardHeader::V0(header)) => {
                let mut parts = vec![
                    (Section::Kernel, &mut header.kernel_size),
                    (Section::Ramdisk, &mut header.ramdisk_size),
                    (Section::Second, &mut header.second_bootloader_size),
                ];
                match &mut header.versioned {
                    HeaderV0Versioned::V0 => {}
                    HeaderV0Versioned::V1 {
                        recovery_dtbo_size, ..
                    } => {
                        parts.push((Section::RecoveryDtbo, recovery_dtbo_size));
                    }
                    HeaderV0Versioned::V2 {
                        recovery_dtbo_size,
                        dtb_size,
                        ..
                    } => {
                        parts.push((Section::RecoveryDtbo, recovery_dtbo_size));
                        parts.push((Section::Dtb, dtb_size));
                    }
                }
                parts
            }
            Standard(StandardHeader::V3(header)) => {
                let mut parts = vec![
                    (Section::Kernel, &mut header.kernel_size),
                    (Section::Ramdisk, &mut header.ramdisk_size),
                ];
                if let Some(signature) = &mut header.v4_signature_size {
                    parts.push((Section::BootSignature, signature));
                }
                parts
            }
            Vendor(header) => {
                let mut parts = vec![
                    (Section::VendorRamdisk, &mut header.vendor_ramdisk_size),
                    (Section::Dtb, &mut header.dtb_size),
                ];
                if let Some(v4) = &mut header.v4 {
                    parts.push((Section::VendorTable, &mut v4.vendor_ramdisk_table_size));
                    parts.push((Section::Bootconfig, &mut v4.bootconfig_size));
                }
                parts
            }
        }
    }

    fn vendor_table(&self) -> Result<VendorTable> {
        if let Vendor(header) = &self.model
            && let Some(v4) = &header.v4
        {
            let count = u64::from(v4.vendor_ramdisk_table_entry_num);
            let entry_size = u64::from(v4.vendor_ramdisk_table_entry_size);
            ensure!(
                (count == 0 || entry_size >= 108)
                    && count * entry_size == u64::from(v4.vendor_ramdisk_table_size),
                "invalid vendor ramdisk table dimensions"
            );
            return Ok(VendorTable { count, entry_size });
        }
        Ok(VendorTable {
            count: 0,
            entry_size: 0,
        })
    }

    fn recovery_offset(&mut self) -> Option<&mut u64> {
        let Standard(StandardHeader::V0(header)) = &mut self.model else {
            return None;
        };
        match &mut header.versioned {
            HeaderV0Versioned::V0 => None,
            HeaderV0Versioned::V1 {
                recovery_dtbo_addr, ..
            }
            | HeaderV0Versioned::V2 {
                recovery_dtbo_addr, ..
            } => Some(recovery_dtbo_addr),
        }
    }

    fn layout(&mut self, file_size: u64) -> Result<(Vec<LocatedSection>, u64)> {
        let mut offset = self.bytes.len() as u64;
        check_range(0, offset, file_size, "padded boot header")?;
        let recovery_offset = self.recovery_offset().map(|offset| *offset);
        let mut sections = Vec::new();
        for (section, size) in Self::parts(&mut self.model) {
            let size = u64::from(*size);
            if section == Section::RecoveryDtbo && size > 0 {
                let declared = recovery_offset.unwrap();
                ensure!(
                    declared == offset,
                    "recovery DTBO offset {declared:#x} differs from the expected {offset:#x}"
                );
            }
            if size > 0 {
                check_range(offset, size, file_size, section.name())?;
            }
            sections.push(LocatedSection {
                section,
                offset,
                size,
            });
            offset += align(size, self.page_size);
        }
        Ok((sections, offset.min(file_size)))
    }
}

struct LocatedSection {
    section: Section,
    offset: u64,
    size: u64,
}

struct VendorTable {
    count: u64,
    entry_size: u64,
}

#[cfg(feature = "meta")]
pub(crate) struct Metadata {
    pub(crate) android_version: Option<String>,
    pub(crate) patch_level: Option<String>,
    pub(crate) kernel: Option<(u64, u64)>,
}

#[cfg(feature = "meta")]
pub(crate) fn metadata(input: &mut (impl Read + Seek), size: u64) -> Result<Metadata> {
    let mut header = Header::read(input)?;
    let (sections, _) = header.layout(size)?;
    let (android_version, patch_level) = match &header.model {
        Standard(model) => {
            let os = model.osversionpatch();
            (
                (os.version().0 != 0).then(|| os.version().to_string()),
                (os.patch().0 != 0).then(|| os.patch().to_string()),
            )
        }
        Vendor(_) => (None, None),
    };
    Ok(Metadata {
        android_version,
        patch_level,
        kernel: sections
            .iter()
            .find(|section| section.section == Section::Kernel && section.size != 0)
            .map(|section| (section.offset, section.size)),
    })
}

fn align(value: u64, page: u32) -> u64 {
    let page = u64::from(page);
    value.div_ceil(page) * page
}

fn cstr(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes.split(|&byte| byte == 0).next().unwrap_or_default()).into_owned()
}

fn visit_fragments(
    input: &mut File,
    header: &Header,
    sections: &[LocatedSection],
    mut visit: impl FnMut(&mut File, u64, u64, u64, &[u8; 108]) -> Result<()>,
) -> Result<()> {
    let table = header.vendor_table()?;
    if table.count == 0 {
        return Ok(());
    }
    let mut entry = [0; 108];
    for index in 0..table.count {
        input.seek(SeekFrom::Start(
            sections[2].offset + index * table.entry_size,
        ))?;
        input.read_exact(&mut entry)?;
        let size = u64::from(le32(&entry, 0));
        let offset = u64::from(le32(&entry, 4));
        check_range(offset, size, sections[0].size, "vendor ramdisk fragment")?;
        visit(input, index, sections[0].offset + offset, size, &entry)?;
    }
    Ok(())
}

fn info(path: &Path) -> Result<()> {
    let mut input = files::open(path)?;
    let len = input.metadata()?.len();
    let footer = Footer::read(&mut input, len)?;
    let payload_len = footer.as_ref().map_or(len, |footer| footer.original_size);
    let mut header = Header::read(&mut input)?;
    let (sections, end) = header.layout(payload_len)?;
    match &header.model {
        Vendor(model) => {
            println!(
                "VNDRBOOT v{}, page size {}",
                model.header_version(),
                header.page_size
            );
            println!("Board: {:?}", cstr(model.board_name.as_slice()));
            println!("Command line: {:?}", cstr(model.cmdline.as_slice()));
        }
        Standard(model) => {
            println!(
                "ANDROID! v{}, page size {}",
                model.header_version(),
                header.page_size
            );
            let cmdline = match model {
                StandardHeader::V0(model) => {
                    println!("Board: {:?}", cstr(model.board_name.as_slice()));
                    let mut cmdline = cstr(&model.cmdline[..512]);
                    cmdline.push_str(&cstr(&model.cmdline[512..]));
                    cmdline
                }
                StandardHeader::V3(model) => {
                    if model.v4_signature_size.is_some()
                        && model.kernel_size == 0
                        && model.ramdisk_size != 0
                    {
                        println!("Image layout: init_boot (ramdisk-only v4)");
                    }
                    cstr(model.cmdline.as_slice())
                }
            };
            println!("Command line: {cmdline:?}");
            let os = model.osversionpatch();
            if os.version().0 != 0 {
                println!("OS version: {}", os.version());
            }
            if os.patch().0 != 0 {
                println!("OS patch level: {}", os.patch());
            }
        }
    }
    for section in &sections {
        println!(
            "{}: {} bytes at {:#x}",
            section.section.name(),
            section.size,
            section.offset
        );
    }
    visit_fragments(
        &mut input,
        &header,
        &sections,
        |_, index, offset, size, entry| {
            println!(
                "  fragment {index}: {} bytes at {offset:#x}, name {:?}, type {}",
                size,
                cstr(&entry[12..44]),
                le32(entry, 8)
            );
            Ok(())
        },
    )?;
    if payload_len > end {
        println!("Trailing data: {} bytes at {end:#x}", payload_len - end);
    }
    if let Some(footer) = footer {
        footer.print(&mut input)?;
    }
    Ok(())
}

pub fn unpack(path: &Path, directory: &Path) -> Result<()> {
    progress::stage(format_args!("Reading boot image header from {path:?}"));
    let mut input = files::open(path)?;
    let len = input.metadata()?.len();
    let footer = Footer::read(&mut input, len)?;
    let payload_len = footer.as_ref().map_or(len, |footer| footer.original_size);
    let mut header = Header::read(&mut input)?;
    let (sections, end) = header.layout(payload_len)?;
    let fragmented = header.vendor_table()?.count > 0;
    files::directory(directory, |directory| {
        std::fs::write(directory.join("header.bin"), &header.bytes)?;
        for located in &sections {
            let name = located.section.name();
            if (located.size == 0 && !matches!(located.section, Section::Kernel | Section::Ramdisk))
                || (fragmented && located.section == Section::VendorRamdisk)
            {
                continue;
            }
            extract_section(&mut input, directory, name, located.offset, located.size)?;
        }
        visit_fragments(
            &mut input,
            &header,
            &sections,
            |input, index, offset, size, _| {
                extract_section(input, directory, &fragment_name(index), offset, size)
            },
        )?;
        if payload_len > end {
            extract_section(
                &mut input,
                directory,
                "trailing.bin",
                end,
                payload_len - end,
            )?;
        }
        if let Some(footer) = footer {
            footer.extract(&mut input, directory)?;
        }
        Ok(())
    })
}

fn extract_section(
    input: &mut File,
    directory: &Path,
    name: &str,
    offset: u64,
    size: u64,
) -> Result<()> {
    let mut output = File::create_new(directory.join(name))?;
    input.seek(SeekFrom::Start(offset))?;
    copy_exact(
        input,
        &mut output,
        size,
        format_args!("Extracting boot section {name}"),
    )
}

fn fragment_name(index: u64) -> String {
    format!("vendor_ramdisk_{index:02}")
}

struct Payload {
    path: PathBuf,
    size: u64,
}

impl Payload {
    fn read(path: PathBuf, required: bool) -> Result<Self> {
        let size = match std::fs::metadata(&path) {
            Ok(meta) => {
                ensure!(meta.is_file(), "{} is not a regular file", path.display());
                meta.len()
            }
            Err(error) if !required && error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
        };
        as_u32(size, "boot section")?;
        Ok(Self { path, size })
    }

    fn open(&self) -> Result<File> {
        let file = files::open(&self.path)?;
        ensure!(
            file.metadata()?.len() == self.size,
            "{} changed size during repack",
            self.path.display()
        );
        Ok(file)
    }

    fn write(&self, output: &mut File) -> Result<()> {
        if self.size > 0 {
            copy_exact(
                &mut self.open()?,
                output,
                self.size,
                format_args!("Writing boot section {:?}", self.path),
            )?;
        }
        Ok(())
    }

    fn hash(&self, hash: &mut Sha1) -> Result<()> {
        let progress = progress::count(
            format_args!("Hashing boot section {:?}", self.path),
            Unit::Bytes,
            Some(self.size),
        );
        if self.size > 0 {
            let mut input = self.open()?;
            let mut buf = [0; 65536];
            let mut remaining = self.size;
            while remaining > 0 {
                let count = remaining.min(buf.len() as u64) as usize;
                input.read_exact(&mut buf[..count])?;
                hash.update(&buf[..count]);
                remaining -= count as u64;
                progress.advance(count as u64);
            }
        }
        hash.update((self.size as u32).to_le_bytes());
        Ok(())
    }
}

fn pad(output: &mut File, size: u64, page_size: u32) -> Result<()> {
    static ZERO: [u8; 65536] = [0; 65536];
    output.write_all(&ZERO[..(align(size, page_size) - size) as usize])?;
    Ok(())
}

fn write_vendor_table(
    table: &Payload,
    entry_size: u64,
    fragments: &[Payload],
    output: &mut File,
) -> Result<()> {
    let progress = progress::count(
        "Writing vendor ramdisk table",
        Unit::Items("entries"),
        Some(fragments.len() as u64),
    );
    let mut input = table.open()?;
    let mut offset = 0;
    let mut fields = [0; 8];
    for fragment in fragments {
        input.read_exact(&mut fields)?;
        put_le32(
            &mut fields,
            0,
            as_u32(fragment.size, "vendor ramdisk fragment")?,
        );
        put_le32(&mut fields, 4, as_u32(offset, "vendor ramdisk offset")?);
        output.write_all(&fields)?;
        let remaining = entry_size - fields.len() as u64;
        ensure!(
            io::copy(&mut (&mut input).take(remaining), output)? == remaining,
            "unexpected end of input"
        );
        offset += fragment.size;
        progress.advance(1);
    }
    Ok(())
}

fn set_string(field: &mut [u8], value: &[u8], name: &str) -> Result<()> {
    ensure!(
        value.len() < field.len() && !value.contains(&0),
        "{name} must contain at most {} bytes without NUL",
        field.len() - 1
    );
    field.fill(0);
    field[..value.len()].copy_from_slice(value);
    Ok(())
}

fn update_strings(
    header: &mut EitherHeader,
    cmdline: Option<&str>,
    board: Option<&str>,
) -> Result<()> {
    if let Some(board) = board {
        let field = match header {
            Standard(StandardHeader::V0(header)) => &mut header.board_name,
            Vendor(header) => &mut header.board_name,
            Standard(StandardHeader::V3(_)) => {
                anyhow::bail!("boot headers v3 and v4 have no board field")
            }
        };
        set_string(field, board.as_bytes(), "board")?;
    }
    if let Some(cmdline) = cmdline {
        let bytes = cmdline.as_bytes();
        match header {
            Standard(StandardHeader::V0(header)) => {
                let (first, rest) = bytes.split_at(bytes.len().min(511));
                set_string(&mut header.cmdline[..512], first, "cmdline")?;
                set_string(&mut header.cmdline[512..], rest, "legacy extra cmdline")?;
            }
            Standard(StandardHeader::V3(header)) => {
                set_string(header.cmdline.as_mut_slice(), bytes, "cmdline")?
            }
            Vendor(header) => set_string(header.cmdline.as_mut_slice(), bytes, "vendor cmdline")?,
        }
    }
    Ok(())
}

fn parse_os_version(text: &str) -> Result<OsVersion> {
    let mut parts = text.split('.');
    let major = parts.next().unwrap_or_default().parse()?;
    let minor = parts.next().map(str::parse).transpose()?.unwrap_or(0);
    let patch = parts.next().map(str::parse).transpose()?.unwrap_or(0);
    ensure!(
        parts.next().is_none(),
        "expected an Android version with one to three components"
    );
    Ok(OsVersion::new(major, minor, patch)?)
}

fn parse_os_patch(text: &str) -> Result<OsPatch> {
    let mut parts = text.split('-');
    let year = parts.next().unwrap_or_default();
    let month = parts
        .next()
        .context("expected a patch level in YYYY-MM format")?;
    ensure!(
        year.len() == 4 && month.len() == 2,
        "expected a patch level in YYYY-MM format"
    );
    if let Some(day) = parts.next() {
        ensure!(
            day.len() == 2 && (1..=31).contains(&day.parse::<u8>()?) && parts.next().is_none(),
            "invalid patch day"
        );
    }
    let year = year.parse::<u16>()?;
    let month = month.parse::<u8>()?;
    ensure!(
        (2000..=2127).contains(&year) && (1..=12).contains(&month),
        "patch level is out of range for an Android boot header"
    );
    Ok(OsPatch::new(year, month)?)
}

fn create_init_boot(
    ramdisk: &Path,
    image: &Path,
    cmdline: Option<&str>,
    osversionpatch: OsVersionPatch,
) -> Result<()> {
    let ramdisk = Payload::read(ramdisk.to_owned(), true)?;
    ensure!(ramdisk.size > 0, "init_boot requires a non-empty ramdisk");
    let mut header = Standard(StandardHeader::V3(HeaderV3 {
        kernel_size: 0,
        ramdisk_size: as_u32(ramdisk.size, "ramdisk")?,
        osversionpatch,
        cmdline: Box::new([0; 1536]),
        v4_signature_size: Some(0),
    }));
    update_strings(&mut header, cmdline, None)?;
    let mut page = vec![0; MODERN_PAGE_SIZE as usize];
    header.write(&mut io::Cursor::new(&mut page[..]))?;
    files::write(image, |output| {
        output.write_all(&page)?;
        ramdisk.write(output)?;
        pad(output, ramdisk.size, MODERN_PAGE_SIZE)
    })
}

/// Write an AOSP mkbootimg-style GKI signature into a v4 boot image.
#[cfg(feature = "avb")]
pub fn sign_gki(image: &Path, output: &Path, key: &rsa::PrivateKey) -> Result<()> {
    let mut input = files::open(image)?;
    let len = input.metadata()?.len();
    let footer = Footer::read(&mut input, len)?;
    let payload_size = footer.map_or(len, |footer| footer.original_size);
    let mut header = Header::read(&mut input)?;
    ensure!(
        matches!(&header.model, Standard(StandardHeader::V3(model))
            if model.kernel_size != 0 && model.v4_signature_size.is_some()),
        "GKI signing requires a v4 boot image with a kernel"
    );
    let (sections, _) = header.layout(payload_size)?;
    let signature = sections
        .last()
        .filter(|section| section.section == Section::BootSignature)
        .context("missing v4 boot signature section")?;
    let signature_at = signature.offset;
    ensure!(
        signature_at <= payload_size
            && payload_size <= signature_at + align(signature.size, MODERN_PAGE_SIZE),
        "unexpected bytes outside the boot image sections"
    );

    // The signature covers the final header, including its signature_size field.
    put_le32(&mut header.bytes, 1580, GKI_SIGNATURE_SIZE);
    files::write(output, |output| {
        output.write_all(&header.bytes)?;
        let data_at = header.bytes.len() as u64;
        copy_at(&mut input, output, data_at, signature_at - data_at)?;
        let certificate = crate::avb::gki_certificate(output, signature_at, key)?;
        ensure!(
            certificate.len() <= GKI_SIGNATURE_SIZE as usize,
            "certificate exceeds the GKI signature section"
        );
        output.write_all(&certificate)?;
        output.set_len(signature_at + u64::from(GKI_SIGNATURE_SIZE))?;
        Ok(())
    })
}

fn repack(
    directory: &Path,
    path: &Path,
    cmdline: Option<&str>,
    board: Option<&str>,
    preserve_avb: Option<&Path>,
) -> Result<()> {
    let mut original = preserve_avb
        .map(|path| -> Result<_> {
            let mut file = files::open(path)?;
            let len = file.metadata()?.len();
            let footer =
                Footer::read(&mut file, len)?.context("original image has no AVB footer")?;
            Ok((file, footer, len))
        })
        .transpose()?;
    let preserving = original.is_some();
    let mut header = Header::read(&mut files::open(&directory.join("header.bin"))?)?;
    update_strings(&mut header.model, cmdline, board)?;
    let table = header.vendor_table()?;
    let mut fragments = Vec::new();
    let mut vendor_size = 0;
    for index in 0..table.count {
        let fragment = Payload::read(directory.join(fragment_name(index)), true)?;
        vendor_size += fragment.size;
        as_u32(vendor_size, "vendor ramdisk")?;
        fragments.push(fragment);
    }

    let mut stripped_signature = false;
    let mut payloads = Vec::new();
    let mut offset = header.bytes.len() as u64;
    let mut data_end = offset;
    let mut recovery_offset = 0;
    for (section, field) in Header::parts(&mut header.model) {
        if section == Section::BootSignature && !preserving {
            stripped_signature = *field > 0;
            *field = 0;
            continue;
        }

        let fragmented = section == Section::VendorRamdisk && table.count > 0;
        let payload = if fragmented {
            ensure!(
                !directory.join(section.name()).exists(),
                "edit the numbered vendor ramdisk fragments in this workspace"
            );
            None
        } else {
            Some(Payload::read(directory.join(section.name()), *field > 0)?)
        };
        let size = payload.as_ref().map_or(vendor_size, |file| file.size);
        if section == Section::VendorTable {
            ensure!(
                size == u64::from(*field),
                "vendor ramdisk table size changed"
            );
        }
        if section == Section::RecoveryDtbo && size > 0 {
            recovery_offset = offset;
        }
        *field = as_u32(size, section.name())?;
        payloads.push((section, payload, size));
        if size > 0 {
            data_end = offset + size;
        }
        offset += align(size, header.page_size);
    }
    if let Some(offset) = header.recovery_offset() {
        *offset = recovery_offset;
    }

    if !preserving && let Standard(StandardHeader::V0(model)) = &mut header.model {
        // The AOSP digest includes only the size fields defined by this header version.
        let mut hash = Sha1::new();
        for (_, payload, _) in &payloads {
            payload.as_ref().unwrap().hash(&mut hash)?;
        }
        model.hash_digest.fill(0);
        model.hash_digest[..20].copy_from_slice(&hash.finalize());
    }
    header
        .model
        .write(&mut io::Cursor::new(&mut header.bytes))?;
    let trailing = Payload::read(directory.join("trailing.bin"), false)?;

    files::write(path, |output| {
        output.write_all(&header.bytes)?;
        for (section, payload, size) in &payloads {
            match payload {
                None => {
                    for fragment in &fragments {
                        fragment.write(output)?;
                    }
                }
                Some(table_file) if *section == Section::VendorTable && table.count > 0 => {
                    write_vendor_table(table_file, table.entry_size, &fragments, output)?;
                }
                Some(payload) => payload.write(output)?,
            }
            pad(output, *size, header.page_size)?;
        }
        if let Some((input, footer, len)) = &mut original {
            if offset > footer.original_size {
                ensure!(
                    trailing.size == 0 && data_end <= footer.original_size,
                    "rebuilt boot payload exceeds the original AVB image size"
                );
                output.set_len(footer.original_size)?;
            } else {
                trailing.write(output)?;
            }
            restore_avb(input, output, footer.original_size, *len)?;
        } else {
            trailing.write(output)?;
        }
        Ok(())
    })?;
    if !preserving {
        if stripped_signature {
            progress::message(format_args!("ait: omitted the original boot v4 signature"));
        }
        if directory.join("avb_footer.bin").exists() {
            progress::message(format_args!(
                "ait: omitted the original AVB footer and VBMeta"
            ));
        }
    }
    Ok(())
}

fn restore_avb(
    original: &mut File,
    output: &mut File,
    original_size: u64,
    partition_size: u64,
) -> Result<()> {
    ensure!(
        output.metadata()?.len() == original_size,
        "rebuilt boot payload size differs from the original; the AVB data cannot be preserved"
    );
    original.rewind()?;
    output.rewind()?;
    let progress = crate::progress::count(
        "Comparing boot payload and restoring AVB data",
        crate::progress::Unit::Bytes,
        Some(partition_size),
    );
    let mut left = original_size;
    let mut before = [0; 65536];
    let mut after = [0; 65536];
    while left > 0 {
        let count = left.min(before.len() as u64) as usize;
        original.read_exact(&mut before[..count])?;
        output.read_exact(&mut after[..count])?;
        ensure!(
            before[..count] == after[..count],
            "rebuilt boot payload differs from the original at or after {:#x}; the AVB data cannot be preserved",
            original_size - left
        );
        left -= count as u64;
        progress.advance(count as u64);
    }

    let mut left = partition_size - original_size;
    while left > 0 {
        let count = left.min(before.len() as u64) as usize;
        let bytes = &mut before[..count];
        original.read_exact(bytes)?;
        if bytes.iter().all(|&byte| byte == 0) {
            output.seek_relative(count as i64)?;
        } else {
            output.write_all(bytes)?;
        }
        left -= count as u64;
        progress.advance(count as u64);
    }
    output.set_len(partition_size)?;
    Ok(())
}
