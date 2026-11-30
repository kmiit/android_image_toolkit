//! Feature-selectable tools for Android firmware and images.
//!
//! Each tool exposes typed operations and shares its Cargo feature with the CLI.
//! Command handlers return errors to the caller. Inspection and listing commands
//! write their reports to standard output.

#[cfg(any(feature = "avb", feature = "boot", feature = "dtb"))]
/// Inspect and modify Android Verified Boot metadata.
pub mod avb;
#[cfg(feature = "boot")]
/// Unpack and repack Android boot images.
pub mod boot;
#[cfg(any(feature = "compression", feature = "sdat"))]
mod brotli;
#[cfg(feature = "compression")]
/// Detect, encode, and decode image compression formats.
pub mod compression;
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
    feature = "payload",
    feature = "sdat",
    feature = "super"
))]
mod files;
#[cfg(any(feature = "erofs", feature = "ext4", feature = "ramdisk"))]
/// Unpack and pack Android ramdisks and filesystem images.
pub mod fs;
#[cfg(any(feature = "avb", feature = "boot", feature = "dtb"))]
mod image;
#[cfg(feature = "payload")]
/// Extract and build Android OTA payloads.
pub mod payload;
#[cfg(feature = "sdat")]
/// Unpack and pack full block-based OTA data.
pub mod sdat;
#[cfg(feature = "sparse")]
/// Convert between raw and Android sparse images.
pub mod sparse;
#[cfg(feature = "super")]
/// Inspect, extract, and pack Android dynamic partitions.
pub mod super_image;
