#[cfg(feature = "erofs")]
pub(crate) mod erofs;
#[cfg(feature = "ext4")]
pub(crate) mod ext4;
#[cfg(feature = "ramdisk")]
pub(crate) mod ramdisk;

mod metadata_policy;
#[cfg(any(feature = "erofs", feature = "ext4"))]
mod workspace;
mod workspace_host;
