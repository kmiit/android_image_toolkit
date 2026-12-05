use std::io::{self, Read, Seek};

use anyhow::{Context, Result, ensure};
use liblp::{LP_METADATA_GEOMETRY_MAGIC, LP_TARGET_TYPE_LINEAR, LP_TARGET_TYPE_ZERO, LpMetadata};

use crate::{
    fs::contents::{Device, ReadAt},
    progress,
};

use super::{
    extents, full_metadata, linear_start, metadata_only, sector_bytes, selected_partitions,
};

pub(crate) fn is_super(header: &[u8]) -> bool {
    [
        0,
        liblp::get_primary_geometry_offset(),
        liblp::get_backup_geometry_offset(),
    ]
    .into_iter()
    .any(|offset| {
        header
            .get(offset as usize..)
            .is_some_and(|bytes| bytes.starts_with(&LP_METADATA_GEOMETRY_MAGIC.to_le_bytes()))
    })
}

pub(crate) struct Super {
    metadata: LpMetadata,
    input: Device,
}

impl Super {
    pub(crate) fn open(
        mut input: impl Read + Seek + Send + 'static,
        size: u64,
        slot: u32,
    ) -> Result<Self> {
        progress::stage("Reading super image metadata");
        ensure!(
            !metadata_only(&mut input)?,
            "metadata-only super image has no partition data"
        );
        let metadata = full_metadata(&mut input, slot, size)?;
        Ok(Self {
            metadata,
            input: Device::reader(input, size),
        })
    }

    pub(crate) fn visit(
        self,
        selection: &[String],
        mut visit: impl FnMut(&str, Device) -> Result<()>,
    ) -> Result<()> {
        for part in selected_partitions(&self.metadata, selection)? {
            progress::stage(format_args!("Opening super partition {}", part.name));
            let mut size = 0u64;
            let mut ranges = Vec::new();
            for extent in extents(&self.metadata, part) {
                let source = match extent.target_type {
                    LP_TARGET_TYPE_LINEAR => {
                        Some(linear_start(extent, &self.metadata, self.input.size())?)
                    }
                    LP_TARGET_TYPE_ZERO => None,
                    other => anyhow::bail!("unsupported logical extent type {other}"),
                };
                let bytes = sector_bytes(extent.num_sectors)?;
                if bytes == 0 {
                    continue;
                }
                let end = size
                    .checked_add(bytes)
                    .context("logical partition size overflow")?;
                ranges.push(Extent {
                    start: size,
                    end,
                    source,
                });
                size = end;
            }
            visit(
                &part.name,
                Device::new(Partition {
                    input: self.input.clone(),
                    size,
                    ranges,
                }),
            )
            .with_context(|| format!("read files in super partition {}", part.name))?;
        }
        Ok(())
    }
}

struct Extent {
    start: u64,
    end: u64,
    source: Option<u64>,
}

struct Partition {
    input: Device,
    size: u64,
    ranges: Vec<Extent>,
}

impl ReadAt for Partition {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, mut offset: u64, mut output: &mut [u8]) -> io::Result<()> {
        let first = self.ranges.partition_point(|extent| extent.end <= offset);
        for extent in &self.ranges[first..] {
            let len = output
                .len()
                .min((extent.end - offset).try_into().unwrap_or(usize::MAX));
            let (part, rest) = output.split_at_mut(len);
            if let Some(source) = extent.source {
                self.input.read_at(source + (offset - extent.start), part)?;
            } else {
                part.fill(0);
            }
            output = rest;
            if output.is_empty() {
                return Ok(());
            }
            offset += len as u64;
        }
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

#[cfg(test)]
mod tests {
    use super::{Device, Extent, Partition};
    use std::io::Cursor;

    #[test]
    fn partition_reads_across_linear_and_zero_extents() {
        let input = Device::reader(Cursor::new(b"xyz...abc"), 9);
        let partition = Device::new(Partition {
            input,
            size: 8,
            ranges: vec![
                Extent {
                    start: 0,
                    end: 3,
                    source: Some(6),
                },
                Extent {
                    start: 3,
                    end: 5,
                    source: None,
                },
                Extent {
                    start: 5,
                    end: 8,
                    source: Some(0),
                },
            ],
        });
        let mut result = [0xff; 6];
        partition.read_at(1, &mut result).unwrap();
        assert_eq!(&result, b"bc\0\0xy");
        assert!(partition.read_at(3, &mut result).is_err());
    }
}
