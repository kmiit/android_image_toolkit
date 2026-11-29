use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

use anyhow::{Result, ensure};

pub const FOOTER_SIZE: usize = 64;
pub const FOOTER_MAGIC: &[u8; 4] = b"AVBf";
pub const VBMETA_MAGIC: &[u8; 4] = b"AVB0";
pub const VBMETA_HEADER_SIZE: usize = 256;

pub struct Header([u8; FOOTER_SIZE]);

impl Header {
    pub fn read(input: &mut File, len: u64) -> Result<Option<Self>> {
        let Some(offset) = len.checked_sub(FOOTER_SIZE as u64) else {
            return Ok(None);
        };
        let mut bytes = [0; FOOTER_SIZE];
        input.seek(SeekFrom::Start(offset))?;
        input.read_exact(&mut bytes)?;
        if &bytes[..4] != FOOTER_MAGIC {
            return Ok(None);
        }

        let footer = Self(bytes);
        let (major, minor) = footer.version();
        ensure!(major == 1, "unsupported AVB footer version {major}.{minor}");
        let (vbmeta_offset, vbmeta_size) = footer.vbmeta();
        ensure!(
            footer.original_size() <= vbmeta_offset,
            "AVB footer VBMeta overlaps the original image"
        );
        ensure!(
            vbmeta_offset
                .checked_add(vbmeta_size)
                .is_some_and(|end| end <= offset),
            "AVB footer VBMeta extends beyond the input"
        );
        ensure!(
            vbmeta_size >= VBMETA_HEADER_SIZE as u64,
            "truncated AVB footer VBMeta header"
        );
        let mut magic = [0; 4];
        input.seek(SeekFrom::Start(vbmeta_offset))?;
        input.read_exact(&mut magic)?;
        ensure!(&magic == VBMETA_MAGIC, "expected AVB0 VBMeta magic");
        Ok(Some(footer))
    }

    pub fn version(&self) -> (u32, u32) {
        (
            u32::from_be_bytes(self.0[4..8].try_into().unwrap()),
            u32::from_be_bytes(self.0[8..12].try_into().unwrap()),
        )
    }

    pub fn original_size(&self) -> u64 {
        u64::from_be_bytes(self.0[12..20].try_into().unwrap())
    }

    pub fn vbmeta(&self) -> (u64, u64) {
        (
            u64::from_be_bytes(self.0[20..28].try_into().unwrap()),
            u64::from_be_bytes(self.0[28..36].try_into().unwrap()),
        )
    }
}
