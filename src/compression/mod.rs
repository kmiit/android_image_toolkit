pub(crate) mod brotli;
#[cfg(feature = "compression")]
mod formats;

#[cfg(feature = "dump")]
pub(crate) use formats::ZSTD_MAGIC;
#[cfg(feature = "compression")]
pub use formats::{Command, Format, compress, decompress, run};
