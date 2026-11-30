#[cfg(feature = "avb")]
mod command;
mod footer;
#[cfg(any(feature = "avb", feature = "boot"))]
mod vbmeta;

#[cfg(feature = "avb")]
pub use command::{Algorithm, Command, run};
#[cfg(feature = "dtb")]
pub use footer::Header as FooterHeader;
#[cfg(any(feature = "avb", feature = "boot"))]
pub use vbmeta::Footer;
