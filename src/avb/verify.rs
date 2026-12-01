use std::{
    collections::HashSet,
    io::{BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

use crate::{files, image::check_range};
use anyhow::{Context, Result, ensure};

use super::{
    auth::{Image, expected_key},
    descriptor::{Descriptor, Hash, Hashtree, parse},
    verity::{DigestState, Layout},
};

pub(super) fn verify(
    image: &Path,
    key: Option<&Path>,
    test_key: bool,
    partitions: Option<&Path>,
) -> Result<()> {
    let expected = if test_key {
        Some(super::auth::test_public_key()?)
    } else {
        key.map(expected_key).transpose()?
    };
    let directory = partitions.unwrap_or_else(|| image.parent().unwrap_or(Path::new(".")));
    verify_image(
        image,
        directory,
        None,
        expected.as_deref(),
        &mut HashSet::new(),
    )?;
    Ok(())
}

fn verify_image(
    path: &Path,
    directory: &Path,
    name: Option<&str>,
    expected: Option<&[u8]>,
    active: &mut HashSet<PathBuf>,
) -> Result<()> {
    let current = path.canonicalize()?;
    ensure!(
        active.len() < 32 && active.insert(current.clone()),
        "cyclic or excessively nested AVB chain"
    );
    let image =
        Image::open(path).with_context(|| format!("read AVB metadata in {}", path.display()))?;
    image
        .verify_signature(expected)
        .with_context(|| format!("verify VBMeta in {}", path.display()))?;
    let descriptors = parse(image.descriptors())?;
    let data_descriptors = descriptors
        .iter()
        .filter(|desc| matches!(desc, Descriptor::Hash(_) | Descriptor::Hashtree(_)))
        .count();
    let partition_path = |partition: &str| -> Result<PathBuf> {
        if name == Some(partition)
            || path.file_stem().is_some_and(|stem| stem == partition)
            || (image.footer.is_some() && data_descriptors == 1)
        {
            Ok(path.to_owned())
        } else {
            sibling(directory, partition)
        }
    };
    for descriptor in descriptors {
        match descriptor {
            Descriptor::Hash(hash) => {
                verify_hash(&partition_path(hash.partition)?, &hash)
                    .with_context(|| format!("verify hash for {}", hash.partition))?;
                println!("Verified hash for {}", hash.partition);
            }
            Descriptor::Hashtree(tree) => {
                verify_tree(&partition_path(tree.hash.partition)?, &tree)
                    .with_context(|| format!("verify hashtree for {}", tree.hash.partition))?;
                println!("Verified hashtree for {}", tree.hash.partition);
            }
            Descriptor::Chain { partition, key, .. } => {
                ensure!(!key.is_empty(), "missing AVB public key for {partition}");
                verify_image(
                    &sibling(directory, partition)?,
                    directory,
                    Some(partition),
                    Some(key),
                    active,
                )?;
            }
            Descriptor::Unknown { tag, .. } => {
                anyhow::bail!("unsupported AVB descriptor {tag} for verification")
            }
            _ => {}
        }
    }
    let authentication = if expected.is_some() {
        "expected key"
    } else if image.signed() {
        "embedded key"
    } else {
        "unsigned VBMeta"
    };
    println!("Verified {} ({authentication})", path.display());
    active.remove(&current);
    Ok(())
}

fn sibling(directory: &Path, name: &str) -> Result<PathBuf> {
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "invalid AVB partition name {name:?}"
    );
    Ok(directory.join(format!("{name}.img")))
}

fn verify_hash(path: &Path, descriptor: &Hash<'_>) -> Result<()> {
    ensure!(
        !descriptor.digest.is_empty(),
        "persistent digest is stored on the device"
    );
    let mut file = files::open(path)?;
    check_range(
        0,
        descriptor.image_size,
        file.metadata()?.len(),
        "AVB image data",
    )?;
    let mut hash = DigestState::new(descriptor.algorithm, descriptor.salt)?;
    let mut remaining = descriptor.image_size;
    let progress = crate::progress::count(
        format_args!("Verifying AVB hash for {:?}", descriptor.partition),
        crate::progress::Unit::Bytes,
        Some(remaining),
    );
    let mut block = vec![0; 128 * 1024];
    while remaining != 0 {
        let count = remaining.min(block.len() as u64) as usize;
        file.read_exact(&mut block[..count])?;
        hash.update(&block[..count]);
        remaining -= count as u64;
        progress.advance(count as u64);
    }
    ensure!(
        hash.finalize() == descriptor.digest,
        "partition digest mismatch"
    );
    Ok(())
}

fn verify_tree(path: &Path, descriptor: &Hashtree<'_>) -> Result<()> {
    let hash = &descriptor.hash;
    ensure!(
        descriptor.version == 1,
        "unsupported dm-verity version {}",
        descriptor.version
    );
    let data_block = u64::from(descriptor.data_block_size);
    let hash_block = u64::from(descriptor.hash_block_size);
    let digest = DigestState::new(hash.algorithm, hash.salt)?;
    ensure!(
        hash.digest.len() == digest.size(),
        "invalid or persistent root digest"
    );
    ensure!(
        data_block.is_power_of_two()
            && (512..=65536).contains(&data_block)
            && hash_block.is_power_of_two()
            && (512..=65536).contains(&hash_block)
            && hash.image_size != 0
            && hash.image_size.is_multiple_of(data_block),
        "invalid dm-verity block dimensions"
    );
    let file = files::open(path)?;
    let len = file.metadata()?.len();
    check_range(0, hash.image_size, len, "dm-verity image data")?;
    if descriptor.tree_size != 0 {
        ensure!(
            descriptor.tree_offset >= hash.image_size,
            "dm-verity tree overlaps image data"
        );
        check_range(
            descriptor.tree_offset,
            descriptor.tree_size,
            len,
            "dm-verity tree",
        )?;
    }
    if descriptor.fec_size != 0 {
        check_range(
            descriptor.fec_offset,
            descriptor.fec_size,
            len,
            "dm-verity FEC",
        )?;
    }

    let layout = Layout::new(hash.image_size, data_block, hash_block, digest.stride())?;
    ensure!(
        layout.size == descriptor.tree_size,
        "dm-verity tree size mismatch"
    );

    let progress = crate::progress::count(
        format_args!("Verifying AVB hash tree for {:?}", hash.partition),
        crate::progress::Unit::Bytes,
        hash.image_size.checked_add(layout.size),
    );
    let mut source = progress.track(BufReader::with_capacity(128 * 1024, file));
    let mut stored = BufReader::with_capacity(128 * 1024, files::open(path)?);
    let mut source_at = 0;
    let mut source_size = hash.image_size;
    let mut block = vec![0; data_block as usize];
    let mut expected = vec![0; hash_block as usize];
    let mut actual = vec![0; hash_block as usize];

    for (offset, size) in layout.levels {
        let level_at = descriptor.tree_offset + offset;
        source.seek(SeekFrom::Start(source_at))?;
        stored.seek(SeekFrom::Start(level_at))?;
        let mut remaining = source_size;
        for _ in 0..size / hash_block {
            digest.build_block(&mut source, &mut remaining, &mut block, &mut expected)?;
            stored.read_exact(&mut actual)?;
            ensure!(actual == expected, "dm-verity tree block mismatch");
        }
        source_at = level_at;
        source_size = size;
        block.resize(hash_block as usize, 0);
    }
    source.seek(SeekFrom::Start(source_at))?;
    source.read_exact(&mut block)?;
    let calculated = &mut expected[..digest.size()];
    digest.hash_block(&block, calculated);
    ensure!(calculated == hash.digest, "dm-verity root digest mismatch");
    Ok(())
}
