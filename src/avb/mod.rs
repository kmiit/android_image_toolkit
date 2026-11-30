#[cfg(feature = "avb")]
mod command;
#[cfg(any(feature = "avb", feature = "boot"))]
mod descriptor;
mod footer;
#[cfg(any(feature = "avb", feature = "boot"))]
mod vbmeta;
#[cfg(feature = "avb")]
mod verify;

#[cfg(feature = "avb")]
pub use command::{Algorithm, Command, run};
#[cfg(feature = "dtb")]
pub use footer::Header as FooterHeader;
#[cfg(any(feature = "avb", feature = "boot"))]
pub use vbmeta::Footer;
#[cfg(feature = "avb")]
mod auth;
