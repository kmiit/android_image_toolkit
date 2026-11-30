use anyhow::{Context, Result, ensure};

use super::vbmeta::{
    DESCRIPTOR_HEADER_SIZE, HASH_FIELDS_SIZE, HASH_TAG, HASHTREE_FIELDS_SIZE, HASHTREE_TAG, be32,
    be64, cstr, hex,
};

pub(super) struct Hash<'a> {
    pub image_size: u64,
    pub partition: &'a str,
    pub algorithm: &'a str,
    pub salt: &'a [u8],
    pub digest: &'a [u8],
    pub flags: u32,
}

pub(super) struct Hashtree<'a> {
    pub hash: Hash<'a>,
    pub version: u32,
    pub tree_offset: u64,
    pub tree_size: u64,
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub fec_roots: u32,
    pub fec_offset: u64,
    pub fec_size: u64,
}

pub(super) enum Descriptor<'a> {
    Property {
        key: &'a [u8],
        value: &'a [u8],
    },
    Hash(Hash<'a>),
    Hashtree(Hashtree<'a>),
    KernelCmdline {
        flags: u32,
        command_line: &'a [u8],
    },
    Chain {
        rollback_location: u32,
        partition: &'a str,
        key: &'a [u8],
        flags: u32,
    },
    Unknown {
        tag: u64,
        size: usize,
    },
}

pub(super) fn parse(mut bytes: &[u8]) -> Result<Vec<Descriptor<'_>>> {
    let mut descriptors = Vec::new();
    while !bytes.is_empty() {
        descriptors.push(read_next(&mut bytes)?);
    }
    Ok(descriptors)
}

pub(super) fn read_next<'a>(bytes: &mut &'a [u8]) -> Result<Descriptor<'a>> {
    let header = take(bytes, DESCRIPTOR_HEADER_SIZE)?;
    let tag = be64(header, 0);
    let size = be64(header, 8);
    ensure!(size.is_multiple_of(8), "unaligned AVB descriptor");
    let body = take(bytes, size)?;
    Descriptor::read(tag, body).with_context(|| format!("parse AVB descriptor {tag}"))
}

impl<'a> Descriptor<'a> {
    fn read(tag: u64, mut body: &'a [u8]) -> Result<Self> {
        match tag {
            0 => {
                let fixed = take(&mut body, 16)?;
                let key = take_terminated(&mut body, be64(fixed, 0))?;
                let value = take_terminated(&mut body, be64(fixed, 8))?;
                Ok(Self::Property { key, value })
            }
            HASHTREE_TAG => {
                let fixed = take(&mut body, HASHTREE_FIELDS_SIZE as u64)?;
                let hash = read_hash(
                    body,
                    be64(fixed, 4),
                    &fixed[56..88],
                    be32(fixed, 100),
                    [be32(fixed, 88), be32(fixed, 92), be32(fixed, 96)],
                )?;
                Ok(Self::Hashtree(Hashtree {
                    hash,
                    version: be32(fixed, 0),
                    tree_offset: be64(fixed, 12),
                    tree_size: be64(fixed, 20),
                    data_block_size: be32(fixed, 28),
                    hash_block_size: be32(fixed, 32),
                    fec_roots: be32(fixed, 36),
                    fec_offset: be64(fixed, 40),
                    fec_size: be64(fixed, 48),
                }))
            }
            HASH_TAG => {
                let fixed = take(&mut body, HASH_FIELDS_SIZE as u64)?;
                Ok(Self::Hash(read_hash(
                    body,
                    be64(fixed, 0),
                    &fixed[8..40],
                    be32(fixed, 52),
                    [be32(fixed, 40), be32(fixed, 44), be32(fixed, 48)],
                )?))
            }
            3 => {
                let fixed = take(&mut body, 8)?;
                let command_line = take(&mut body, u64::from(be32(fixed, 4)))?;
                Ok(Self::KernelCmdline {
                    flags: be32(fixed, 0),
                    command_line,
                })
            }
            4 => {
                let fixed = take(&mut body, 76)?;
                let partition = take(&mut body, u64::from(be32(fixed, 4)))?;
                let key = take(&mut body, u64::from(be32(fixed, 8)))?;
                Ok(Self::Chain {
                    rollback_location: be32(fixed, 0),
                    partition: std::str::from_utf8(partition)?,
                    key,
                    flags: be32(fixed, 12),
                })
            }
            _ => Ok(Self::Unknown {
                tag,
                size: body.len(),
            }),
        }
    }

    pub fn print(&self) {
        match self {
            Self::Property { key, value } => println!(
                "Property descriptor: {:?} = {:?}",
                String::from_utf8_lossy(key),
                String::from_utf8_lossy(value)
            ),
            Self::Hash(hash) => hash.print("Hash", "Digest"),
            Self::Hashtree(tree) => {
                tree.hash.print("Hashtree", "Root digest");
                println!("  dm-verity version: {}", tree.version);
                println!(
                    "  Tree: {} bytes at {:#x}",
                    tree.tree_size, tree.tree_offset
                );
                println!(
                    "  Data block: {} bytes, hash block: {} bytes",
                    tree.data_block_size, tree.hash_block_size
                );
                println!(
                    "  FEC: {} roots, {} bytes at {:#x}",
                    tree.fec_roots, tree.fec_size, tree.fec_offset
                );
            }
            Self::KernelCmdline {
                flags,
                command_line,
            } => println!(
                "Kernel command line descriptor: {:?}, flags {flags:#x}",
                String::from_utf8_lossy(command_line)
            ),
            Self::Chain {
                rollback_location,
                partition,
                key,
                flags,
            } => {
                println!(
                    "Chain partition descriptor: {partition:?}, rollback index location {rollback_location}, flags {flags:#x}"
                );
                println!("  Public key: {} bytes", key.len());
            }
            Self::Unknown { tag, size } => println!("Descriptor tag {tag}: {size} bytes"),
        }
    }
}

impl Hash<'_> {
    fn print(&self, kind: &str, digest_name: &str) {
        println!(
            "{kind} descriptor: partition {:?}, {} bytes, {}, flags {:#x}",
            self.partition, self.image_size, self.algorithm, self.flags
        );
        println!("  Salt: {}", hex(self.salt));
        if self.digest.is_empty() {
            println!("  {digest_name}: persistent");
        } else {
            println!("  {digest_name}: {}", hex(self.digest));
        }
    }
}

fn read_hash<'a>(
    mut data: &'a [u8],
    image_size: u64,
    algorithm: &'a [u8],
    flags: u32,
    [name, salt, digest]: [u32; 3],
) -> Result<Hash<'a>> {
    Ok(Hash {
        image_size,
        partition: std::str::from_utf8(take(&mut data, u64::from(name))?)?,
        algorithm: std::str::from_utf8(cstr(algorithm))?,
        salt: take(&mut data, u64::from(salt))?,
        digest: take(&mut data, u64::from(digest))?,
        flags,
    })
}

fn take<'a>(bytes: &mut &'a [u8], size: u64) -> Result<&'a [u8]> {
    let (data, remaining) = bytes
        .split_at_checked(usize::try_from(size)?)
        .context("AVB descriptor exceeds its data block")?;
    *bytes = remaining;
    Ok(data)
}

fn take_terminated<'a>(bytes: &mut &'a [u8], size: u64) -> Result<&'a [u8]> {
    let data = take(bytes, size)?;
    ensure!(take(bytes, 1)? == [0], "missing AVB property terminator");
    Ok(data)
}
