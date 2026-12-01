use std::{
    fmt::Display,
    io::{self, Read, Seek, Write},
};

use anyhow::{Result, ensure};

#[cfg(feature = "boot")]
pub fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

#[cfg(feature = "boot")]
pub fn put_le32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(any(feature = "boot", feature = "dtb"))]
pub fn as_u32(size: u64, name: &str) -> Result<u32> {
    u32::try_from(size).map_err(|_| anyhow::anyhow!("{name} exceeds the format's 32-bit limit"))
}

pub fn check_range(offset: u64, size: u64, len: u64, name: &str) -> Result<()> {
    ensure!(
        offset <= len && size <= len - offset,
        "{name} extends beyond the input"
    );
    Ok(())
}

pub fn copy_exact(
    input: &mut impl Read,
    output: &mut impl Write,
    len: u64,
    description: impl Display,
) -> Result<()> {
    let progress = crate::progress::count(description, crate::progress::Unit::Bytes, Some(len));
    ensure!(
        progress.copy(input, output, len)? == len,
        "unexpected end of input"
    );
    Ok(())
}

pub fn copy_at(
    input: &mut (impl Read + Seek),
    output: &mut impl Write,
    offset: u64,
    len: u64,
) -> Result<()> {
    input.seek(io::SeekFrom::Start(offset))?;
    copy_exact(input, output, len, "Copying image data")
}
