use std::io::{self, Read};

use anyhow::{Context, Result, bail};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

pub(super) struct Layout {
    pub size: u64,
    // Each pair is the relative offset and length of a level, from leaves to root.
    pub levels: Vec<(u64, u64)>,
}

impl Layout {
    pub fn new(data_size: u64, data_block: u64, hash_block: u64, stride: usize) -> Result<Self> {
        let mut levels = Vec::new();
        let mut total = 0u64;
        let mut blocks = data_size.div_ceil(data_block);
        let hashes_per_block = hash_block / stride as u64;
        while blocks > 1 {
            blocks = blocks.div_ceil(hashes_per_block);
            let size = blocks
                .checked_mul(hash_block)
                .context("dm-verity level size overflow")?;
            total = total
                .checked_add(size)
                .context("dm-verity tree size overflow")?;
            levels.push((0, size));
        }
        let mut offset = total;
        for (start, size) in &mut levels {
            offset -= *size;
            *start = offset;
        }
        Ok(Self {
            size: total,
            levels,
        })
    }
}

pub(super) enum DigestState {
    Sha1(Sha1),
    Sha256(Sha256),
    Sha512(Sha512),
}

impl DigestState {
    pub fn new(name: &str, salt: &[u8]) -> Result<Self> {
        Ok(match name {
            "sha1" => Self::Sha1(Sha1::new().chain_update(salt)),
            "sha256" => Self::Sha256(Sha256::new().chain_update(salt)),
            "sha512" => Self::Sha512(Sha512::new().chain_update(salt)),
            _ => bail!("unsupported AVB digest algorithm {name:?}"),
        })
    }

    pub fn size(&self) -> usize {
        match self {
            Self::Sha1(_) => 20,
            Self::Sha256(_) => 32,
            Self::Sha512(_) => 64,
        }
    }

    pub fn stride(&self) -> usize {
        self.size().next_power_of_two()
    }

    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(hash) => hash.update(bytes),
            Self::Sha256(hash) => hash.update(bytes),
            Self::Sha512(hash) => hash.update(bytes),
        }
    }

    pub fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha1(hash) => hash.finalize().to_vec(),
            Self::Sha256(hash) => hash.finalize().to_vec(),
            Self::Sha512(hash) => hash.finalize().to_vec(),
        }
    }

    pub fn hash_block(&self, block: &[u8], digest: &mut [u8]) {
        match self {
            Self::Sha1(hash) => {
                digest.copy_from_slice(&hash.clone().chain_update(block).finalize())
            }
            Self::Sha256(hash) => {
                digest.copy_from_slice(&hash.clone().chain_update(block).finalize())
            }
            Self::Sha512(hash) => {
                digest.copy_from_slice(&hash.clone().chain_update(block).finalize())
            }
        }
    }

    pub fn build_block(
        &self,
        input: &mut impl Read,
        remaining: &mut u64,
        source: &mut [u8],
        target: &mut [u8],
    ) -> io::Result<()> {
        let size = self.size();
        target.fill(0);
        for slot in target.chunks_exact_mut(self.stride()) {
            if *remaining == 0 {
                break;
            }
            input.read_exact(source)?;
            self.hash_block(source, &mut slot[..size]);
            *remaining -= source.len() as u64;
        }
        Ok(())
    }
}
