use std::{
    fmt::Write as _,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use anyhow::{Context, Result, ensure};

use crate::image::{check_range, copy_at};

#[cfg(feature = "avb")]
mod command;
#[cfg(feature = "avb")]
pub use command::{Args, run};

const FOOTER_SIZE: usize = 64;
const FOOTER_MAGIC: &[u8; 4] = b"AVBf";
const VBMETA_MAGIC: &[u8; 4] = b"AVB0";
const VBMETA_HEADER_SIZE: usize = 256;
const HASH_TAG: u64 = 2;
const DESCRIPTOR_HEADER_SIZE: u64 = 16;
const HASH_FIELDS_SIZE: usize = 116;

pub struct Footer {
    version_major: u32,
    version_minor: u32,
    pub original_size: u64,
    vbmeta_offset: u64,
    vbmeta_size: u64,
    offset: u64,
    vbmeta: Vbmeta,
}

impl Footer {
    pub fn read(input: &mut File, len: u64) -> Result<Option<Self>> {
        let Some(offset) = len.checked_sub(FOOTER_SIZE as u64) else {
            return Ok(None);
        };
        let mut bytes = [0; FOOTER_SIZE];
        read_at(input, offset, &mut bytes)?;
        if &bytes[..4] != FOOTER_MAGIC {
            return Ok(None);
        }
        let version_major = be32(&bytes, 4);
        let version_minor = be32(&bytes, 8);
        ensure!(
            version_major == 1,
            "unsupported AVB footer version {version_major}.{version_minor}"
        );
        let original_size = be64(&bytes, 12);
        let vbmeta_offset = be64(&bytes, 20);
        let vbmeta_size = be64(&bytes, 28);
        ensure!(
            original_size <= vbmeta_offset,
            "AVB footer VBMeta overlaps the original image"
        );
        check_range(vbmeta_offset, vbmeta_size, offset, "AVB footer VBMeta")?;
        let vbmeta =
            Vbmeta::read(input, vbmeta_offset, vbmeta_size).context("parse AVB footer VBMeta")?;
        Ok(Some(Self {
            version_major,
            version_minor,
            original_size,
            vbmeta_offset,
            vbmeta_size,
            offset,
            vbmeta,
        }))
    }

    pub fn print(&self, input: &mut File) -> Result<()> {
        println!(
            "AVB footer: v{}.{}, at {:#x}",
            self.version_major, self.version_minor, self.offset
        );
        println!("Original image size: {} bytes", self.original_size);
        println!(
            "VBMeta: {} bytes at {:#x}",
            self.vbmeta_size, self.vbmeta_offset
        );
        self.vbmeta.print(input)
    }

    pub fn extract(&self, input: &mut File, directory: &Path) -> Result<()> {
        copy_at(
            input,
            &mut File::create_new(directory.join("vbmeta.img"))?,
            self.vbmeta_offset,
            self.vbmeta_size,
        )?;
        copy_at(
            input,
            &mut File::create_new(directory.join("avb_footer.bin"))?,
            self.offset,
            FOOTER_SIZE as u64,
        )
    }
}

struct Vbmeta {
    major: u32,
    minor: u32,
    algorithm: u32,
    rollback_index: u64,
    flags: u32,
    rollback_location: u32,
    descriptors_at: u64,
    descriptors_size: u64,
    release: String,
}

impl Vbmeta {
    fn read(input: &mut File, offset: u64, len: u64) -> Result<Self> {
        check_range(0, VBMETA_HEADER_SIZE as u64, len, "VBMeta header")?;
        let mut header = [0; VBMETA_HEADER_SIZE];
        read_at(input, offset, &mut header)?;
        ensure!(&header[..4] == VBMETA_MAGIC, "expected AVB0 VBMeta magic");
        let auth = be64(&header, 12);
        let aux = be64(&header, 20);
        ensure!(
            auth.is_multiple_of(64) && aux.is_multiple_of(64),
            "unaligned VBMeta data block sizes"
        );
        check_range(
            VBMETA_HEADER_SIZE as u64,
            auth,
            len,
            "VBMeta authentication block",
        )?;
        let aux_at = VBMETA_HEADER_SIZE as u64 + auth;
        check_range(aux_at, aux, len, "VBMeta auxiliary block")?;
        for (at, block, name) in [
            (32, auth, "VBMeta authentication hash"),
            (48, auth, "VBMeta signature"),
            (64, aux, "VBMeta public key"),
            (80, aux, "VBMeta public key metadata"),
            (96, aux, "VBMeta descriptors"),
        ] {
            check_range(be64(&header, at), be64(&header, at + 8), block, name)?;
        }
        Ok(Self {
            major: be32(&header, 4),
            minor: be32(&header, 8),
            algorithm: be32(&header, 28),
            rollback_index: be64(&header, 112),
            flags: be32(&header, 120),
            rollback_location: be32(&header, 124),
            descriptors_at: offset + aux_at + be64(&header, 96),
            descriptors_size: be64(&header, 104),
            release: String::from_utf8_lossy(cstr(&header[128..176])).into_owned(),
        })
    }

    fn print(&self, input: &mut File) -> Result<()> {
        let name = match self.algorithm {
            0 => "NONE",
            1 => "SHA256_RSA2048",
            2 => "SHA256_RSA4096",
            3 => "SHA256_RSA8192",
            4 => "SHA512_RSA2048",
            5 => "SHA512_RSA4096",
            6 => "SHA512_RSA8192",
            7 => "MLDSA65",
            8 => "MLDSA87",
            _ => "UNKNOWN",
        };
        println!("Minimum libavb version: {}.{}", self.major, self.minor);
        println!("VBMeta algorithm: {name} ({})", self.algorithm);
        println!(
            "Rollback index: {}, location {}",
            self.rollback_index, self.rollback_location
        );
        println!("VBMeta flags: {:#x}", self.flags);
        println!("VBMeta release: {:?}", self.release);
        let mut offset = 0;
        while offset < self.descriptors_size {
            check_range(
                offset,
                DESCRIPTOR_HEADER_SIZE,
                self.descriptors_size,
                "AVB descriptor header",
            )?;
            let mut header = [0; DESCRIPTOR_HEADER_SIZE as usize];
            read_at(input, self.descriptors_at + offset, &mut header)?;
            let tag = be64(&header, 0);
            let size = be64(&header, 8);
            ensure!(size.is_multiple_of(8), "unaligned AVB descriptor");
            offset += DESCRIPTOR_HEADER_SIZE;
            check_range(offset, size, self.descriptors_size, "AVB descriptor")?;
            match tag {
                HASH_TAG => print_hash(input, size)?,
                0 => println!("Property descriptor: {size} bytes"),
                1 => println!("Hashtree descriptor: {size} bytes"),
                3 => println!("Kernel command line descriptor: {size} bytes"),
                4 => println!("Chain partition descriptor: {size} bytes"),
                _ => println!("Descriptor tag {tag}: {size} bytes"),
            }
            offset += size;
        }
        Ok(())
    }
}

fn print_hash(input: &mut File, size: u64) -> Result<()> {
    let mut fields = [0; HASH_FIELDS_SIZE];
    check_range(0, fields.len() as u64, size, "AVB hash descriptor header")?;
    input.read_exact(&mut fields)?;
    let name_len = u64::from(be32(&fields, 40));
    let salt_len = u64::from(be32(&fields, 44));
    let digest_len = u64::from(be32(&fields, 48));
    let data_len = name_len + salt_len + digest_len;
    check_range(
        fields.len() as u64,
        data_len,
        size,
        "AVB hash descriptor fields",
    )?;
    // A valid AVB bootloader permits at most 64 KiB for the entire VBMeta blob.
    ensure!(
        data_len <= 64 * 1024,
        "AVB hash descriptor fields exceed 64 KiB"
    );
    let mut data = vec![0; data_len as usize];
    input.read_exact(&mut data)?;
    let (name, data) = data.split_at(name_len as usize);
    let (salt, digest) = data.split_at(salt_len as usize);
    let algorithm = String::from_utf8_lossy(cstr(&fields[8..40]));
    println!(
        "Hash descriptor: partition {:?}, {} bytes, {algorithm}, flags {:#x}",
        String::from_utf8_lossy(name),
        be64(&fields, 0),
        be32(&fields, 52)
    );
    println!("  Salt: {}", hex(salt));
    if digest.is_empty() {
        println!("  Digest: persistent");
    } else {
        println!("  Digest: {}", hex(digest));
    }
    Ok(())
}

fn cstr(bytes: &[u8]) -> &[u8] {
    bytes.split(|&byte| byte == 0).next().unwrap_or_default()
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

fn read_at(input: &mut File, offset: u64, bytes: &mut [u8]) -> Result<()> {
    input.seek(SeekFrom::Start(offset))?;
    input.read_exact(bytes)?;
    Ok(())
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn be64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
}
