#[cfg(feature = "avb")]
mod command;
#[cfg(feature = "avb")]
/// Query and edit Android Verified Boot flags.
pub mod ctl;
#[cfg(any(feature = "avb", feature = "boot"))]
mod descriptor;
mod footer;
#[cfg(feature = "avb")]
mod generate;
#[cfg(any(feature = "avb", feature = "boot"))]
mod vbmeta;
#[cfg(feature = "avb")]
mod verify;
#[cfg(feature = "avb")]
mod verity;

#[cfg(feature = "avb")]
pub use crate::signing::KeyArgs;
#[cfg(feature = "avb")]
pub use command::{Algorithm, Command, run};
#[cfg(feature = "dtb")]
pub use footer::Header as FooterHeader;
#[cfg(all(feature = "avb", feature = "boot"))]
pub(crate) use generate::gki_certificate;
#[cfg(feature = "avb")]
pub use generate::{add_hash_footer, add_hashtree_footer, make_vbmeta_image};
#[cfg(any(feature = "avb", feature = "boot"))]
pub use vbmeta::Footer;
#[cfg(feature = "avb")]
mod auth;
