use std::{
    fmt::Write as _,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use anyhow::{Context, Result, ensure};

use crate::image::{check_range, copy_at};

use super::footer::{self, FOOTER_SIZE, VBMETA_HEADER_SIZE, VBMETA_MAGIC};

pub(super) const MAX_VBMETA: u64 = 64 * 1024;
pub(super) const HASH_TAG: u64 = 2;
pub(super) const HASHTREE_TAG: u64 = 1;
pub(super) const DESCRIPTOR_HEADER_SIZE: u64 = 16;
pub(super) const HASH_FIELDS_SIZE: usize = 116;
pub(super) const HASHTREE_FIELDS_SIZE: usize = 164;
pub(super) const FLAGS_OFFSET: usize = 120;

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
        let Some(header) = footer::Header::read(input, len)? else {
            return Ok(None);
        };
        let (version_major, version_minor) = header.version();
        let (vbmeta_offset, vbmeta_size) = header.vbmeta();
        let vbmeta =
            Vbmeta::read(input, vbmeta_offset, vbmeta_size).context("parse AVB footer VBMeta")?;
        Ok(Some(Self {
            version_major,
            version_minor,
            original_size: header.original_size(),
            vbmeta_offset,
            vbmeta_size,
            offset: len - FOOTER_SIZE as u64,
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

pub(super) struct Vbmeta {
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
    pub(super) fn read(input: &mut File, offset: u64, len: u64) -> Result<Self> {
        check_range(0, VBMETA_HEADER_SIZE as u64, len, "VBMeta header")?;
        let mut header = [0; VBMETA_HEADER_SIZE];
        read_at(input, offset, &mut header)?;
        Self::from_header(&header, offset, len)
    }

    pub(super) fn from_header(
        header: &[u8; VBMETA_HEADER_SIZE],
        offset: u64,
        len: u64,
    ) -> Result<Self> {
        ensure!(&header[..4] == VBMETA_MAGIC, "expected AVB0 VBMeta magic");
        let auth = be64(header, 12);
        let aux = be64(header, 20);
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
            check_range(be64(header, at), be64(header, at + 8), block, name)?;
        }
        Ok(Self {
            major: be32(header, 4),
            minor: be32(header, 8),
            algorithm: be32(header, 28),
            rollback_index: be64(header, 112),
            flags: be32(header, FLAGS_OFFSET),
            rollback_location: be32(header, 124),
            descriptors_at: offset + aux_at + be64(header, 96),
            descriptors_size: be64(header, 104),
            release: String::from_utf8_lossy(cstr(&header[128..176])).into_owned(),
        })
    }

    pub(super) fn descriptors(&self, input: &mut File) -> Result<Vec<u8>> {
        ensure!(
            self.descriptors_size <= MAX_VBMETA,
            "AVB descriptors exceed 64 KiB"
        );
        let mut bytes = vec![0; self.descriptors_size as usize];
        read_at(input, self.descriptors_at, &mut bytes)?;
        Ok(bytes)
    }

    pub(super) fn print(&self, input: &mut File) -> Result<()> {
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
        for descriptor in super::descriptor::parse(&self.descriptors(input)?)? {
            descriptor.print();
        }
        Ok(())
    }
}

pub(super) fn cstr(bytes: &[u8]) -> &[u8] {
    bytes.split(|&byte| byte == 0).next().unwrap_or_default()
}

pub(super) fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

pub(super) fn read_at(input: &mut File, offset: u64, bytes: &mut [u8]) -> Result<()> {
    input.seek(SeekFrom::Start(offset))?;
    input.read_exact(bytes)?;
    Ok(())
}

pub(super) fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

pub(super) fn be64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
}

#[cfg(feature = "avb")]
pub(super) fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

#[cfg(feature = "avb")]
pub(super) fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
}
