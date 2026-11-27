#![cfg(feature = "avb")]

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

fn succeeds(directory: &Path, args: &[&str]) -> String {
    let result = ait(directory, args);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn add_hash_footer_round_trips_unaligned_payload_and_checks_ranges() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let payload = b"unaligned boot payload";
    fs::write(dir.join("payload.img"), payload).unwrap();
    succeeds(
        dir,
        &[
            "avb",
            "add-hash-footer",
            "payload.img",
            "partition.img",
            "--partition-name",
            "boot",
            "--partition-size",
            "131072",
            "--hash-algorithm",
            "sha512",
            "--salt",
            "cafe",
        ],
    );
    let mut partition = fs::read(dir.join("partition.img")).unwrap();
    assert_eq!(partition.len(), 131072);
    let footer_at = partition.len() - 64;
    assert_eq!(&partition[footer_at..footer_at + 4], b"AVBf");

    let info = succeeds(dir, &["avb", "info", "partition.img"]);
    assert!(info.contains("VBMeta algorithm: NONE (0)"));
    assert!(info.contains("Hash descriptor: partition \"boot\", 22 bytes, sha512"));
    assert!(info.contains("Salt: cafe"));
    succeeds(dir, &["avb", "extract", "partition.img", "extracted"]);
    let vbmeta = succeeds(dir, &["avb", "info", "extracted/vbmeta.img"]);
    assert!(vbmeta.contains("partition \"boot\""));
    succeeds(dir, &["avb", "strip", "partition.img", "stripped.img"]);
    assert_eq!(fs::read(dir.join("stripped.img")).unwrap(), payload);

    partition[footer_at + 20..footer_at + 28].copy_from_slice(&u64::MAX.to_be_bytes());
    fs::write(dir.join("bad.img"), &partition).unwrap();
    let bad = ait(dir, &["avb", "extract", "bad.img", "bad"]);
    assert!(!bad.status.success());
    assert!(!dir.join("bad").exists());
}

#[cfg(feature = "boot")]
#[test]
fn preserve_avb_copies_original_only_when_rebuilt_boot_payload_matches() {
    const PAGE: usize = 4096;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();

    let signature = b"test boot signature";
    let mut image = vec![0; PAGE * 2];
    image[..8].copy_from_slice(b"ANDROID!");
    for (offset, value) in [
        (12, 4u32),
        (20, 1584),
        (40, 4),
        (1580, signature.len() as u32),
    ] {
        image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    image[PAGE..PAGE + 4].copy_from_slice(b"test");
    image.extend_from_slice(signature);
    fs::write(dir.join("raw.img"), image).unwrap();

    succeeds(
        dir,
        &[
            "avb",
            "add-hash-footer",
            "raw.img",
            "original.img",
            "--partition-name",
            "boot",
            "--salt",
            "00",
        ],
    );
    succeeds(dir, &["boot", "unpack", "original.img", "work"]);
    assert!(!dir.join("work/trailing.bin").exists());
    assert_eq!(
        fs::read(dir.join("work/boot_signature")).unwrap(),
        signature
    );
    assert_eq!(
        fs::metadata(dir.join("work/avb_footer.bin")).unwrap().len(),
        64
    );
    succeeds(
        dir,
        &[
            "boot",
            "repack",
            "work",
            "copied.img",
            "--preserve-avb",
            "original.img",
        ],
    );
    assert_eq!(
        fs::read(dir.join("copied.img")).unwrap(),
        fs::read(dir.join("original.img")).unwrap()
    );

    fs::write(dir.join("work/ramdisk"), b"edit").unwrap();
    let error = ait(
        dir,
        &[
            "boot",
            "repack",
            "work",
            "bad.img",
            "--preserve-avb",
            "original.img",
        ],
    );
    assert!(!error.status.success());
    assert!(String::from_utf8_lossy(&error.stderr).contains("differs from the original"));
    assert!(!dir.join("bad.img").exists());
    succeeds(dir, &["boot", "repack", "work", "edited.img"]);
    let edited = succeeds(dir, &["boot", "info", "edited.img"]);
    assert!(edited.contains("boot_signature: 0 bytes"));
    assert!(!edited.contains("AVB footer"));
}
