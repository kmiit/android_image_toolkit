#![cfg(any(feature = "boot", feature = "sparse", feature = "ramdisk"))]

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn ait(directory: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ait"))
        .current_dir(directory)
        .args(args)
        .output()
        .unwrap()
}

fn succeeds(directory: &Path, args: &[&str]) {
    let result = ait(directory, args);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[cfg(feature = "boot")]
#[test]
fn resized_vendor_ramdisk_fragment_moves_the_next_fragment() {
    const PAGE: usize = 4096;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut image = vec![0; PAGE * 3];
    image[..8].copy_from_slice(b"VNDRBOOT");
    for (offset, value) in [
        (8, 4u32),
        (12, PAGE as u32),
        (24, 7),
        (2096, 2128),
        (2112, 216),
        (2116, 2),
        (2120, 108),
        (2 * PAGE, 3),
        (2 * PAGE + 108, 4),
        (2 * PAGE + 112, 3),
    ] {
        image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    image[PAGE..PAGE + 7].copy_from_slice(b"abcDEFG");
    fs::write(dir.join("vendor.img"), image).unwrap();

    succeeds(dir, &["boot", "unpack", "vendor.img", "work"]);
    let replacement = vec![b'x'; PAGE + 10];
    fs::write(dir.join("work/vendor_ramdisk_00"), &replacement).unwrap();
    succeeds(dir, &["boot", "repack", "work", "updated.img"]);
    let updated = fs::read(dir.join("updated.img")).unwrap();
    assert_eq!(&updated[PAGE..PAGE + replacement.len()], replacement);
    assert_eq!(&updated[(PAGE + replacement.len())..][..4], b"DEFG");
    let table = &updated[3 * PAGE..];
    assert_eq!(&table[112..116], &(replacement.len() as u32).to_le_bytes());
}

#[cfg(feature = "sparse")]
#[test]
fn malformed_sparse_checksum_does_not_publish_output() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let raw: Vec<u8> = (0..4096).map(|index| (index % 151) as u8).collect();
    fs::write(dir.join("input.raw"), &raw).unwrap();
    succeeds(
        dir,
        &["sparse", "from-raw", "input.raw", "valid.simg", "--crc"],
    );
    succeeds(dir, &["sparse", "to-raw", "valid.simg", "valid.raw"]);
    assert_eq!(fs::read(dir.join("valid.raw")).unwrap(), raw);

    let mut image = fs::read(dir.join("valid.simg")).unwrap();
    *image.last_mut().unwrap() ^= 1;
    fs::write(dir.join("invalid.simg"), image).unwrap();
    assert!(
        !ait(dir, &["sparse", "to-raw", "invalid.simg", "invalid.raw"])
            .status
            .success()
    );
    assert!(!dir.join("invalid.raw").exists());
}

#[cfg(all(feature = "ramdisk", unix))]
fn cpio_record(archive: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) {
    use hadris_cpio_raw::{NEWC_HEADER_LEN, NewcFields, NewcHeader};

    let fields = NewcFields {
        mode,
        nlink: 1,
        namesize: (name.len() + 1) as u32,
        filesize: data.len() as u32,
        ..Default::default()
    };
    archive.extend_from_slice(&NewcHeader::new(&fields).0);
    archive.extend_from_slice(name.as_bytes());
    let header = NEWC_HEADER_LEN + name.len() + 1;
    archive.extend_from_slice(&[0; 4][..1 + (4 - header % 4) % 4]);
    archive.extend_from_slice(data);
    archive.extend_from_slice(&[0; 3][..(4 - data.len() % 4) % 4]);
}

#[cfg(all(feature = "ramdisk", unix))]
#[test]
fn ramdisk_rejects_paths_beneath_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut archive = Vec::new();
    cpio_record(&mut archive, "link", 0o120777, b"../..");
    cpio_record(&mut archive, "link/escaped", 0o100644, b"contents");
    cpio_record(&mut archive, "TRAILER!!!", 0, b"");
    fs::write(dir.join("input.cpio"), archive).unwrap();

    assert!(
        !ait(dir, &["ramdisk", "unpack", "input.cpio", "output"])
            .status
            .success()
    );
    assert!(!dir.join("escaped").exists());
    assert!(!dir.join("output").exists());
}

#[cfg(all(feature = "ramdisk", unix))]
#[test]
fn ramdisk_coalesces_repeated_directories_and_rejects_type_conflicts() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut archive = Vec::new();
    cpio_record(&mut archive, ".", 0o40750, b"");
    cpio_record(&mut archive, "dev", 0o40700, b"");
    cpio_record(&mut archive, "dev/file", 0o100600, b"contents");
    cpio_record(&mut archive, "./dev", 0o40755, b"");
    let mut conflict = archive.clone();
    cpio_record(&mut archive, "TRAILER!!!", 0, b"");
    cpio_record(&mut conflict, "dev", 0o100600, b"conflict");
    cpio_record(&mut conflict, "TRAILER!!!", 0, b"");
    fs::write(dir.join("input.cpio"), archive).unwrap();
    fs::write(dir.join("conflict.cpio"), conflict).unwrap();

    succeeds(dir, &["ramdisk", "unpack", "input.cpio", "work"]);
    succeeds(dir, &["ramdisk", "pack", "work", "rebuilt.cpio"]);
    succeeds(dir, &["ramdisk", "unpack", "rebuilt.cpio", "verify"]);
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("verify/metadata.json")).unwrap()).unwrap();
    let entries = manifest["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["path"], ".");
    assert_eq!(entries[0]["mode"], 0o40000);
    assert_eq!(entries[1]["path"], "dev");
    assert_eq!(entries[1]["mode"], 0o40000);
    assert_eq!(
        fs::read_to_string(dir.join("verify/fs_config")).unwrap(),
        " 0 0 0750\ndev 0 0 0755\ndev/file 0 0 0600\n"
    );
    assert_eq!(
        fs::read(dir.join("verify/root/dev/file")).unwrap(),
        b"contents"
    );
    assert!(
        !ait(dir, &["ramdisk", "unpack", "conflict.cpio", "conflict"])
            .status
            .success()
    );
    assert!(!dir.join("conflict").exists());
}

#[cfg(feature = "ramdisk")]
#[test]
fn ramdisk_applies_canned_ownership_and_manual_permissions() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::create_dir_all(dir.join("tree/bin")).unwrap();
    fs::write(dir.join("tree/bin/task"), b"script").unwrap();
    fs::write(dir.join("fs_config"), "bin/task 123 456 0770\n").unwrap();
    fs::write(
        dir.join("override.json"),
        r#"{"bin/task":{"mode":"0750","gid":789}}"#,
    )
    .unwrap();
    succeeds(
        dir,
        &[
            "ramdisk",
            "pack",
            "tree",
            "ramdisk",
            "--tree",
            "--fs-config",
            "fs_config",
            "--metadata-overrides",
            "override.json",
        ],
    );
    succeeds(dir, &["ramdisk", "unpack", "ramdisk", "out", "--portable"]);
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("out/metadata.json")).unwrap()).unwrap();
    let file = manifest["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["path"] == "bin/task")
        .unwrap();
    assert_eq!(file["mode"], 0o100000);
    assert!(file.get("uid").is_none());
    let config = fs::read_to_string(dir.join("out/fs_config")).unwrap();
    assert!(config.contains("bin/task 123 789 0750\n"));

    let edited = config.replace("bin/task 123 789 0750", "bin/task 456 789 0710");
    fs::write(dir.join("out/fs_config"), &edited).unwrap();
    succeeds(
        dir,
        &["ramdisk", "pack", "out", "edited.cpio", "--format", "raw"],
    );
    succeeds(dir, &["ramdisk", "unpack", "edited.cpio", "edited"]);
    assert_eq!(
        fs::read_to_string(dir.join("edited/fs_config")).unwrap(),
        edited
    );

    fs::create_dir_all(dir.join("legacy/root")).unwrap();
    fs::write(dir.join("legacy/root/file"), b"legacy").unwrap();
    fs::write(dir.join("legacy/metadata.json"), r#"{"format":"raw","entries":[{"path":"file","mode":33152,"uid":321,"gid":654,"mtime":17,"rdev_major":0,"rdev_minor":0}]}"#).unwrap();
    succeeds(dir, &["ramdisk", "pack", "legacy", "legacy.cpio"]);
    succeeds(dir, &["ramdisk", "unpack", "legacy.cpio", "converted"]);
    assert_eq!(
        fs::read_to_string(dir.join("converted/fs_config")).unwrap(),
        "file 321 654 0600\n"
    );
}

#[cfg(feature = "boot")]
#[test]
fn init_boot_builds_a_v4_ramdisk_only_image_and_round_trips() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let ramdisk = vec![0xa5; 4_109];
    fs::write(dir.join("ramdisk"), &ramdisk).unwrap();
    succeeds(
        dir,
        &[
            "boot",
            "create-init-boot",
            "ramdisk",
            "init_boot.img",
            "--os-version",
            "16.2",
            "--os-patch-level",
            "2026-11-05",
        ],
    );
    let image = fs::read(dir.join("init_boot.img")).unwrap();
    assert_eq!(image.len(), 3 * 4096);
    assert_eq!(&image[8..12], &[0; 4]);
    assert_eq!(&image[40..44], &4u32.to_le_bytes());
    assert_eq!(&image[4096..4096 + ramdisk.len()], &ramdisk);
    let info = ait(dir, &["boot", "info", "init_boot.img"]);
    assert!(String::from_utf8_lossy(&info.stdout).contains("init_boot (ramdisk-only v4)"));
    succeeds(dir, &["boot", "unpack", "init_boot.img", "unpacked"]);
    succeeds(dir, &["boot", "repack", "unpacked", "rebuilt.img"]);
    assert_eq!(fs::read(dir.join("rebuilt.img")).unwrap(), image);

    let invalid = ait(
        dir,
        &[
            "boot",
            "create-init-boot",
            "ramdisk",
            "invalid.img",
            "--os-patch-level",
            "2128-01",
        ],
    );
    assert!(!invalid.status.success());
    assert!(!dir.join("invalid.img").exists());
}

#[cfg(feature = "boot")]
#[test]
fn boot_repack_preserves_trailing_data_but_omits_the_v4_signature() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let tail = b"vendor trailing data";
    let mut unsigned = vec![0; 8192];
    unsigned[..8].copy_from_slice(b"ANDROID!");
    unsigned[12..16].copy_from_slice(&4u32.to_le_bytes());
    unsigned[20..24].copy_from_slice(&1584u32.to_le_bytes());
    unsigned[40..44].copy_from_slice(&4u32.to_le_bytes());
    unsigned[4096..4100].copy_from_slice(b"test");

    let mut signed = unsigned.clone();
    signed[1580..1584].copy_from_slice(&4u32.to_le_bytes());
    signed.extend_from_slice(b"sign");
    signed.resize(12288, 0);
    signed.extend_from_slice(tail);
    unsigned.extend_from_slice(tail);

    for (name, image) in [
        ("signed", signed.as_slice()),
        ("unsigned", unsigned.as_slice()),
    ] {
        fs::write(dir.join(format!("{name}.img")), image).unwrap();
        succeeds(dir, &["boot", "unpack", &format!("{name}.img"), name]);
        assert_eq!(fs::read(dir.join(name).join("trailing.bin")).unwrap(), tail);
        let output = format!("{name}-rebuilt.img");
        succeeds(dir, &["boot", "repack", name, &output]);
        assert_eq!(fs::read(dir.join(output)).unwrap(), unsigned);
    }
}
