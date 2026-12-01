use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

use anyhow::{Result, ensure};
use flate2::read::{MultiGzDecoder, ZlibDecoder};
use lz4_flex::frame::FrameDecoder;

use crate::{
    files,
    image::{as_u32, check_range, copy_at},
    progress::{self, Unit},
};

pub(super) const MAGIC: u32 = 0xd7b7ab1e;

fn be32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap())
}

struct Table {
    total: u64,
    count: u32,
    entry_at: u64,
    entry_size: u64,
    page: u32,
    version: u32,
}

impl Table {
    fn read(input: &mut File) -> Result<Self> {
        let mut bytes = [0; 32];
        input.read_exact(&mut bytes)?;
        ensure!(
            be32(&bytes, 0) == MAGIC,
            "expected an Android DTB/DTBO table"
        );
        let total = u64::from(be32(&bytes, 4));
        let header_size = u64::from(be32(&bytes, 8));
        let entry_size = u64::from(be32(&bytes, 12));
        let count = be32(&bytes, 16);
        let entry_at = u64::from(be32(&bytes, 20));
        let page = be32(&bytes, 24);
        let version = be32(&bytes, 28);
        let base_entry_size = match version {
            0 | 1 => 32,
            2 => 64,
            _ => anyhow::bail!("unsupported DT table version {version}"),
        };
        ensure!(
            header_size >= 32 && entry_size >= base_entry_size && entry_at >= header_size,
            "invalid DT table dimensions"
        );
        check_range(entry_at, u64::from(count) * entry_size, total, "DT table")?;
        Ok(Self {
            total,
            count,
            entry_at,
            entry_size,
            page,
            version,
        })
    }

    fn table_end(&self) -> u64 {
        self.entry_at + u64::from(self.count) * self.entry_size
    }

    fn padded_size(&self, size: u64) -> u64 {
        let page = u64::from(self.page.max(1));
        size.div_ceil(page) * page
    }
}

fn filename(index: u32) -> String {
    format!("dtbo.{index}")
}

pub(super) fn info(input: File) -> Result<()> {
    inspect(input, None)
}

pub(super) fn unpack(input: File, directory: &Path) -> Result<()> {
    files::directory(directory, |dir| inspect(input, Some(dir)))
}

fn inspect(mut input: File, directory: Option<&Path>) -> Result<()> {
    let len = input.metadata()?.len();
    let table = Table::read(&mut input)?;
    check_range(0, table.total, len, "DT image")?;
    if let Some(dir) = directory {
        copy_at(
            &mut input,
            &mut File::create_new(dir.join("header.bin"))?,
            0,
            table.table_end(),
        )?;
    } else {
        println!(
            "DT table v{}, page size {}, {} entries, {} bytes",
            table.version, table.page, table.count, table.total
        );
        if len > table.padded_size(table.total) {
            println!("Trailing data: {} bytes", len - table.total);
        }
    }
    let entry_prefix = if table.version == 2 { 64 } else { 32 };
    let progress = progress::count(
        if directory.is_some() {
            "Unpacking Android device tree table"
        } else {
            "Reading Android device tree table"
        },
        Unit::Items("entries"),
        Some(u64::from(table.count)),
    );
    for index in 0..table.count {
        let entry = Entry::read(&mut input, &table, index)?;
        let Entry {
            offset,
            size,
            fields,
            ..
        } = entry;
        if let Some(dir) = directory {
            input.seek(SeekFrom::Start(offset))?;
            let mut output = File::create_new(dir.join(filename(index)))?;
            ensure!(
                io::copy(&mut (&mut input).take(size), &mut output)? == size,
                "unexpected end of input"
            );
        } else {
            let custom: Vec<_> = fields[16..entry_prefix]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|field| format!("{:#x}", u32::from_be_bytes(*field)))
                .collect();
            let values = if table.version == 0 {
                "custom"
            } else {
                "flags/custom"
            };
            println!(
                "{index}: {size} bytes at {offset:#x}, id {:#x}, rev {:#x}, {values} {}",
                be32(&fields, 8),
                be32(&fields, 12),
                custom.join(" ")
            );
        }
        progress.advance(1);
    }
    Ok(())
}

struct Entry {
    offset: u64,
    size: u64,
    flags: u32,
    fields: [u8; 64],
}

impl Entry {
    fn read(input: &mut File, table: &Table, index: u32) -> Result<Self> {
        ensure!(
            index < table.count,
            "DT entry {index} out of range ({} entries)",
            table.count
        );
        let mut fields = [0; 64];
        let prefix = if table.version == 2 { 64 } else { 32 };
        input.seek(SeekFrom::Start(
            table.entry_at + u64::from(index) * table.entry_size,
        ))?;
        input.read_exact(&mut fields[..prefix])?;
        let size = u64::from(be32(&fields, 0));
        let offset = u64::from(be32(&fields, 4));
        ensure!(
            size == 0 || offset >= table.table_end(),
            "DT entry {index} overlaps the table"
        );
        check_range(offset, size, table.total, "DT payload")?;
        let flags = if table.version > 0 {
            be32(&fields, 16)
        } else {
            0
        };
        Ok(Self {
            offset,
            size,
            flags,
            fields,
        })
    }
}

pub(super) fn extract(
    mut input: File,
    index: Option<u32>,
    output: &mut impl Write,
    raw: bool,
) -> Result<()> {
    let table = Table::read(&mut input)?;
    check_range(0, table.total, input.metadata()?.len(), "DT image")?;
    let index = match index {
        Some(index) => index,
        None if table.count == 1 => 0,
        None => anyhow::bail!("DT table has {} entries, select an entry", table.count),
    };
    let Entry {
        offset,
        size,
        flags,
        ..
    } = Entry::read(&mut input, &table, index)?;
    let compression = flags & 0xf;
    if raw || compression == 0 {
        return copy_at(&mut input, output, offset, size);
    }
    input.seek(SeekFrom::Start(offset))?;
    let progress = progress::count(
        format_args!("Decompressing device tree entry {index}"),
        Unit::Bytes,
        Some(size),
    );
    let input = progress.track(input.take(size));
    match compression {
        1 => io::copy(&mut ZlibDecoder::new(input), output)?,
        2 => io::copy(&mut MultiGzDecoder::new(input), output)?,
        3 => io::copy(&mut FrameDecoder::new(input), output)?,
        _ => anyhow::bail!("unsupported DT entry compression {compression}"),
    };
    Ok(())
}

pub(super) fn repack(directory: &Path, path: &Path) -> Result<()> {
    let mut header = files::open(&directory.join("header.bin"))?;
    let table = Table::read(&mut header)?;
    let mut offset = table.table_end();
    ensure!(
        header.metadata()?.len() == offset,
        "DT workspace header has an incorrect length"
    );
    files::write(path, |output| {
        copy_at(&mut header, output, 0, table.table_end())?;
        let progress = progress::count(
            format_args!("Repacking Android device tree table {path:?}"),
            Unit::Bytes,
            None,
        );
        for index in 0..table.count {
            let mut payload = files::open(&directory.join(filename(index)))?;
            let size = payload.metadata()?.len();
            let entry = table.entry_at + u64::from(index) * table.entry_size;
            output.seek(SeekFrom::Start(entry))?;
            output.write_all(&as_u32(size, "DT payload")?.to_be_bytes())?;
            output.write_all(&as_u32(offset, "DT payload offset")?.to_be_bytes())?;
            output.seek(SeekFrom::Start(offset))?;
            offset += size;
            as_u32(offset, "DT image size")?;
            ensure!(
                progress.copy(&mut payload, output, size)? == size,
                "unexpected end of input"
            );
        }
        output.seek(SeekFrom::Start(4))?;
        output.write_all(&as_u32(offset, "DT image size")?.to_be_bytes())?;
        output.set_len(table.padded_size(offset))?;
        Ok(())
    })
}
