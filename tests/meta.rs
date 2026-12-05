#![cfg(feature = "meta")]

use std::{fs::File, io::Write, path::Path, process::Command};

use serde_json::Value;
use zip::{ZipWriter, write::SimpleFileOptions};

fn metadata(root: &Path, name: &str) -> Value {
    let result = Command::new(env!("CARGO_BIN_EXE_ait"))
        .current_dir(root)
        .args(["meta", name, "--no-progress"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn reads_ota_metadata_without_extracting_partitions() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let mut zip = ZipWriter::new(File::create(root.join("update.zip")).unwrap());
    zip.start_file(
        "META-INF/com/android/metadata",
        SimpleFileOptions::default(),
    )
    .unwrap();
    write!(
        zip,
        "post-build=test/test/model:16/AP4A.250205.002/123:user/release-keys\n\
         post-build-incremental=123\npost-timestamp=1709164800\n\
         post-security-patch-level=2025-02-05\npre-device=model\n"
    )
    .unwrap();
    zip.finish().unwrap();
    let result = metadata(root, "update.zip");
    assert_eq!(result["rom_version"], "123");
    assert_eq!(result["build_date"], "2024-02-29T00:00:00Z");
    assert_eq!(result["security_patch"], "2025-02-05");
    assert_eq!(result["android_version"], "16");
    assert_eq!(result["device"], "model");
}

#[cfg(all(feature = "boot", feature = "compression"))]
#[test]
fn reads_kernel_release_from_compressed_boot() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(b"image\0Linux version 6.6.42-android16-test (builder@host)\n")
        .unwrap();
    let kernel = gzip.finish().unwrap();
    let mut boot = vec![0; 4096];
    boot[..8].copy_from_slice(b"ANDROID!");
    boot[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
    boot[20..24].copy_from_slice(&1580u32.to_le_bytes());
    boot[40..44].copy_from_slice(&3u32.to_le_bytes());
    boot.extend_from_slice(&kernel);
    boot.resize(boot.len().next_multiple_of(4096), 0);
    std::fs::write(root.join("boot.img"), boot).unwrap();
    let result = metadata(root, "boot.img");
    assert_eq!(result["kernel_version"], "6.6.42-android16-test");
}
