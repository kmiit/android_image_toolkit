pub(crate) mod brotli;
#[cfg(feature = "compression")]
mod formats;

#[cfg(feature = "compression")]
pub use formats::{Command, Format, compress, decompress, run};
