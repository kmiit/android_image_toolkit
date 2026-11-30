#[cfg(feature = "sdat")]
/// Unpack and pack full block-based OTA data.
pub mod sdat;
#[cfg(feature = "sparse")]
/// Convert between raw and Android sparse images.
pub mod sparse;
