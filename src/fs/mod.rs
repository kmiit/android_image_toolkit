#[cfg(feature = "erofs")]
/// Unpack and pack EROFS filesystem images.
pub mod erofs;
#[cfg(feature = "ext4")]
/// Unpack and pack ext4 filesystem images.
pub mod ext4;
#[cfg(feature = "ramdisk")]
/// Unpack and pack CPIO ramdisk archives.
pub mod ramdisk;

#[cfg(any(feature = "erofs", feature = "ext4"))]
/// List and selectively extract files from filesystem images and partition containers.
pub mod contents;
mod metadata_policy;
#[cfg(any(feature = "erofs", feature = "ext4"))]
mod workspace;
mod workspace_host;

pub use metadata_policy::{ExportOptions, MetadataOptions};
#[cfg(any(feature = "erofs", feature = "ext4"))]
pub use workspace::PackMetadata;
#[cfg(feature = "dump")]
pub(crate) use workspace_host::read_paths as workspace_paths;
