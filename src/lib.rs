//! Feature-selectable tools for Android firmware and images.
//!
//! Each tool exposes typed operations and shares its Cargo feature with the CLI.
//! Command handlers return errors to the caller. Inspection and listing commands
//! write their reports to standard output.

#[cfg(any(feature = "avb", feature = "boot", feature = "dtb"))]
/// Inspect and modify Android Verified Boot metadata.
pub mod avb;
#[cfg(any(feature = "sdat", feature = "sparse", feature = "super"))]
mod block;
#[cfg(feature = "boot")]
/// Unpack and repack Android boot images.
pub mod boot;
#[cfg(feature = "compression")]
/// Detect, encode, and decode image compression formats.
pub mod compression;
#[cfg(all(feature = "sdat", not(feature = "compression")))]
mod compression;
#[cfg(feature = "dtb")]
/// Work with device trees and Android DT tables.
pub mod dtb;
#[cfg(feature = "dump")]
/// Extract nested firmware images and write file manifests.
pub mod dump;
#[cfg(any(
    feature = "avb",
    feature = "boot",
    feature = "compression",
    feature = "dtb",
    feature = "dump",
    feature = "sparse",
    feature = "erofs",
    feature = "ext4",
    feature = "meta",
    feature = "payload",
    feature = "sdat",
    feature = "super"
))]
mod files;
#[cfg(any(feature = "erofs", feature = "ext4", feature = "ramdisk"))]
/// Unpack and pack Android ramdisks and filesystem images.
pub mod fs;
#[cfg(all(
    feature = "http",
    any(
        feature = "dump",
        feature = "erofs",
        feature = "ext4",
        feature = "meta",
        feature = "payload",
        feature = "super"
    )
))]
mod http;
#[cfg(any(feature = "avb", feature = "boot", feature = "dtb"))]
mod image;
#[cfg(any(feature = "erofs", feature = "ext4", feature = "meta"))]
mod input;
#[cfg(feature = "meta")]
/// Read ROM build information from OTA packages and images.
pub mod meta;
#[cfg(any(feature = "payload-pack", feature = "meta"))]
mod ota_metadata;
#[cfg(feature = "payload")]
/// Extract and build Android OTA payloads.
pub mod payload;
#[doc(hidden)]
pub mod progress;
#[cfg(any(feature = "avb", feature = "payload-sign"))]
mod signing;
#[cfg(feature = "sdat")]
pub use block::sdat;
#[cfg(feature = "sparse")]
pub use block::sparse;
#[cfg(feature = "super")]
/// Inspect, extract, and pack Android dynamic partitions.
pub mod super_image;
