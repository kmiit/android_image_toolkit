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
