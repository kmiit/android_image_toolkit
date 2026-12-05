#[cfg(feature = "sdat")]
/// Unpack and pack full block-based OTA data.
pub mod sdat;
#[cfg(any(feature = "sparse", all(feature = "dump", feature = "super")))]
/// Convert between raw and Android sparse images.
pub mod sparse;

#[cfg(any(feature = "sparse", feature = "super"))]
pub fn sparse_fragment(path: &std::path::Path) -> Option<(&str, &str)> {
    let name = path.file_name()?.to_str()?;
    let (image, index) = name
        .rsplit_once(".img_sparsechunk.")
        .or_else(|| name.rsplit_once(".img.sparsechunk."))?;
    (!image.is_empty() && !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
        .then_some((image, index))
}

#[cfg(any(feature = "sparse", feature = "super"))]
pub fn require_complete_sparse(path: &std::path::Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        sparse_fragment(path).is_none(),
        "{} is a split sparse fragment; merge all fragments first",
        path.display()
    );
    Ok(())
}

#[cfg(any(
    feature = "super",
    all(feature = "sparse", any(feature = "erofs", feature = "ext4"))
))]
use {
    anyhow::{Result, ensure},
    lp_sparse::{CHUNK_HEADER_SIZE, SparseChunk, SparseReader, read_sparse_header},
    std::{fs::File, io::BufReader},
};

#[cfg(any(
    feature = "super",
    all(feature = "sparse", any(feature = "erofs", feature = "ext4"))
))]
pub fn open_sparse(
    mut input: BufReader<File>,
    file_size: u64,
) -> Result<SparseReader<BufReader<File>>> {
    let header = read_sparse_header(&mut input)?;
    ensure!(
        u64::from(header.total_chunks.get()) <= file_size / CHUNK_HEADER_SIZE as u64,
        "sparse chunk table exceeds input size"
    );
    let mut sparse = SparseReader::open(input)?;
    ensure!(
        sparse.chunks().iter().all(|chunk| match chunk {
            SparseChunk::Raw {
                data_offset,
                byte_len,
                ..
            } => data_offset
                .checked_add(*byte_len)
                .is_some_and(|end| end <= file_size),
            _ => true,
        }),
        "truncated sparse raw chunk"
    );
    let expected = sparse.header_checksum();
    if expected != 0 {
        let actual = sparse.compute_crc32()?;
        ensure!(
            actual == expected,
            "sparse header CRC32 mismatch: expected {expected:08x}, got {actual:08x}"
        );
    }
    Ok(sparse)
}
