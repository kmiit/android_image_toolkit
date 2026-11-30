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
fn avbctl_edits_both_flags_in_vbmeta_files_and_preserves_other_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut original = [0; 4096];
    original[..4].copy_from_slice(b"AVB0");
    original[4..8].copy_from_slice(&1u32.to_be_bytes());
    original[120..124].copy_from_slice(&0x80u32.to_be_bytes());
    original[4095] = 0x1f;
    for image in ["vbmeta.img", "vbmeta_system.img", "vbmeta_vendor.img"] {
        fs::write(dir.join(image), original).unwrap();
        let output = format!("disabled-{image}");
        let state = succeeds(
            dir,
            &[
                "avbctl",
                "--image",
                image,
                "set",
                "--verity",
                "disabled",
                "--verification",
                "disabled",
                "--output",
                &output,
            ],
        );
        assert!(state.contains("verity is disabled"));
        assert!(state.contains("verification is disabled"));
        let mut expected = original;
        expected[123] = 0x83;
        assert_eq!(fs::read(dir.join(&output)).unwrap(), expected);
        assert_eq!(fs::read(dir.join(image)).unwrap(), original);

        let restored = format!("restored-{image}");
        let state = succeeds(
            dir,
            &[
                "avbctl",
                "enable-verification",
                "--image",
                &output,
                "--output",
                &restored,
            ],
        );
        assert_eq!(state.trim(), "verification is enabled");
        assert_eq!(
            succeeds(dir, &["avbctl", "get-verity", "--image", &restored]).trim(),
            "verity is disabled"
        );
        assert!(
            succeeds(dir, &["avbctl", "status", "--image", &restored])
                .contains("VBMeta flags: 0x81")
        );
        let invalid = ait(
            dir,
            &[
                "avbctl",
                "enable-verity",
                "--image",
                &restored,
                "--output",
                image,
            ],
        );
        assert!(!invalid.status.success(), "{invalid:?}");
        assert_eq!(fs::read(dir.join(image)).unwrap(), original);
    }
    let invalid = ait(
        dir,
        &[
            "avbctl",
            "set",
            "--image",
            "vbmeta.img",
            "--output",
            "invalid.img",
        ],
    );
    assert!(!invalid.status.success(), "{invalid:?}");
    assert!(!dir.join("invalid.img").exists());
}

#[test]
fn built_in_avb_key_signs_hash_and_hashtree_images_and_flag_edits() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::write(dir.join("raw.img"), [0x5b; 8192]).unwrap();
    for (command, name) in [
        ("add-hash-footer", "boot"),
        ("add-hashtree-footer", "system"),
    ] {
        let image = format!("{name}.img");
        succeeds(
            dir,
            &[
                "avb",
                command,
                "raw.img",
                &image,
                "--partition-name",
                name,
                "--test-key",
                "--salt",
                "01",
            ],
        );
        assert!(succeeds(dir, &["avb", "info", &image]).contains("SHA256_RSA4096"));
        succeeds(dir, &["avb", "verify", &image, "--test-key"]);
    }
    succeeds(
        dir,
        &[
            "avb",
            "make-vbmeta-image",
            "vbmeta.img",
            "-i",
            "boot.img",
            "-i",
            "system.img",
        ],
    );
    succeeds(
        dir,
        &[
            "avbctl",
            "disable-verity",
            "--image",
            "vbmeta.img",
            "--output",
            "edited.img",
            "--test-key",
        ],
    );
    assert!(succeeds(dir, &["avb", "info", "edited.img"]).contains("VBMeta flags: 0x1"));
    succeeds(dir, &["avb", "verify", "edited.img", "--test-key"]);
}

#[cfg(feature = "boot")]
#[test]
fn signs_the_embedded_gki_certificate_of_a_v4_boot_image() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let cert_at = 3 * 4096;
    let mut raw = vec![0; cert_at];
    raw[..8].copy_from_slice(b"ANDROID!");
    for (offset, value) in [(8, 512u32), (12, 64), (20, 1584), (40, 4)] {
        raw[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    raw[4096..4096 + 512].fill(0x23);
    raw[8192..8192 + 64].fill(0x24);
    fs::write(dir.join("unsigned.img"), &raw).unwrap();
    succeeds(
        dir,
        &["boot", "sign-gki", "unsigned.img", "boot.img", "--test-key"],
    );
    let boot = fs::read(dir.join("boot.img")).unwrap();
    assert_eq!(boot.len(), cert_at + 4096);
    raw[1580..1584].copy_from_slice(&4096u32.to_le_bytes());
    assert_eq!(&boot[..cert_at], &raw);
    fs::write(dir.join("certificate.img"), &boot[cert_at..]).unwrap();
    succeeds(dir, &["avb", "verify", "certificate.img", "--test-key"]);
    succeeds(
        dir,
        &["boot", "sign-gki", "boot.img", "resigned.img", "--test-key"],
    );
    assert_eq!(fs::read(dir.join("resigned.img")).unwrap(), boot);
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

#[test]
fn signs_footer_and_standalone_vbmeta_and_rejects_changed_bytes() {
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let private = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let pem = private.to_pkcs8_pem(LineEnding::LF).unwrap();
    fs::write(dir.join("key.pem"), pem.as_bytes()).unwrap();
    fs::write(
        dir.join("public.pem"),
        private
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap(),
    )
    .unwrap();
    let bytes = b"example partition image";
    fs::write(dir.join("input.img"), bytes).unwrap();
    succeeds(
        dir,
        &[
            "avb",
            "add-hash-footer",
            "input.img",
            "unsigned.img",
            "--partition-name",
            "boot",
            "--salt",
            "00",
        ],
    );
    succeeds(
        dir,
        &[
            "avb",
            "sign",
            "unsigned.img",
            "boot.img",
            "--key",
            "key.pem",
            "--hash-algorithm",
            "sha512",
        ],
    );
    assert!(
        succeeds(dir, &["avb", "verify", "boot.img", "--key", "public.pem"])
            .contains("Verified hash for boot")
    );
    succeeds(
        dir,
        &[
            "avbctl",
            "disable-verity",
            "--image",
            "boot.img",
            "--output",
            "edited.img",
        ],
    );
    let original = fs::read(dir.join("boot.img")).unwrap();
    let mut expected = original.clone();
    expected[4096 + 123] = 1;
    assert_eq!(fs::read(dir.join("edited.img")).unwrap(), expected);
    assert!(
        !ait(dir, &["avb", "verify", "edited.img", "--key", "public.pem"])
            .status
            .success()
    );
    succeeds(
        dir,
        &[
            "avbctl",
            "enable-verity",
            "--image",
            "edited.img",
            "--output",
            "restored.img",
        ],
    );
    assert_eq!(fs::read(dir.join("restored.img")).unwrap(), original);
    succeeds(
        dir,
        &["avb", "verify", "restored.img", "--key", "public.pem"],
    );
    assert!(succeeds(dir, &["avb", "info", "boot.img"]).contains("SHA512_RSA2048"));
    succeeds(dir, &["avb", "extract", "unsigned.img", "metadata"]);
    succeeds(
        dir,
        &[
            "avb",
            "sign",
            "metadata/vbmeta.img",
            "vbmeta.img",
            "--key",
            "key.pem",
        ],
    );
    succeeds(dir, &["avb", "verify", "vbmeta.img", "--key", "public.pem"]);

    let mut signed = fs::read(dir.join("boot.img")).unwrap();
    signed[0] ^= 1;
    fs::write(dir.join("changed.img"), signed).unwrap();
    assert!(
        !ait(
            dir,
            &["avb", "verify", "changed.img", "--key", "public.pem"]
        )
        .status
        .success()
    );
    let mut signed = fs::read(dir.join("vbmeta.img")).unwrap();
    signed[256 + 32] ^= 1;
    fs::write(dir.join("changed-vbmeta.img"), signed).unwrap();
    assert!(
        !ait(
            dir,
            &["avb", "verify", "changed-vbmeta.img", "--key", "public.pem"]
        )
        .status
        .success()
    );
    assert!(
        !ait(
            dir,
            &["avb", "verify", "unsigned.img", "--key", "public.pem"]
        )
        .status
        .success()
    );
}

#[test]
fn verifies_hashtree_data_and_rejects_changed_tree_blocks() {
    use sha2::{Digest, Sha256};

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut image = vec![17; 8192];
    image[4096..].fill(19);
    let salt = [0xca, 0xfe];
    let hash = |bytes: &[u8]| {
        Sha256::new()
            .chain_update(salt)
            .chain_update(bytes)
            .finalize()
    };
    let mut tree = vec![0; 4096];
    tree[..32].copy_from_slice(&hash(&image[..4096]));
    tree[32..64].copy_from_slice(&hash(&image[4096..]));
    image.extend_from_slice(&tree);
    let mut descriptor = [0u8; 224];
    for (at, value) in [(0, 1u64), (8, 208), (20, 8192), (28, 8192), (36, 4096)] {
        descriptor[at..at + 8].copy_from_slice(&value.to_be_bytes());
    }
    for (at, value) in [
        (16, 1u32),
        (44, 4096),
        (48, 4096),
        (104, 6),
        (108, 2),
        (112, 32),
    ] {
        descriptor[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }
    descriptor[72..78].copy_from_slice(b"sha256");
    descriptor[180..186].copy_from_slice(b"system");
    descriptor[186..188].copy_from_slice(&salt);
    descriptor[188..220].copy_from_slice(&hash(&tree));
    let mut vbmeta = vec![0; 512];
    vbmeta[..4].copy_from_slice(b"AVB0");
    vbmeta[4..8].copy_from_slice(&1u32.to_be_bytes());
    vbmeta[20..28].copy_from_slice(&256u64.to_be_bytes());
    vbmeta[104..112].copy_from_slice(&224u64.to_be_bytes());
    vbmeta[256..480].copy_from_slice(&descriptor);
    fs::write(dir.join("vbmeta.img"), vbmeta).unwrap();
    fs::write(dir.join("system.img"), &image).unwrap();
    let info = succeeds(dir, &["avb", "info", "vbmeta.img"]);
    assert!(info.contains("Root digest:") && info.contains("4096 bytes at 0x2000"));
    assert!(
        succeeds(dir, &["avb", "verify", "vbmeta.img"]).contains("Verified hashtree for system")
    );
    image[8192] ^= 1;
    fs::write(dir.join("system.img"), &image).unwrap();
    assert!(!ait(dir, &["avb", "verify", "vbmeta.img"]).status.success());
}

#[test]
fn generates_hashtree_footers_for_one_block_and_multiple_levels() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let payload = vec![0x82; 513 * 1024 + 19];
    fs::write(dir.join("raw.img"), &payload).unwrap();
    succeeds(
        dir,
        &[
            "avb",
            "add-hashtree-footer",
            "raw.img",
            "system.img",
            "--partition-name",
            "system",
            "--hash-algorithm",
            "sha512",
            "--salt",
            "cafe",
        ],
    );
    assert!(succeeds(dir, &["avb", "info", "system.img"]).contains("16384 bytes at 0x81000"));
    assert!(
        succeeds(dir, &["avb", "verify", "system.img"]).contains("Verified hashtree for system")
    );
    succeeds(dir, &["avb", "strip", "system.img", "stripped.img"]);
    assert_eq!(fs::read(dir.join("stripped.img")).unwrap(), payload);

    let mut corrupted = fs::read(dir.join("system.img")).unwrap();
    corrupted[0x81000] ^= 1;
    fs::write(dir.join("corrupted.img"), corrupted).unwrap();
    let invalid = ait(dir, &["avb", "verify", "corrupted.img"]);
    assert!(!invalid.status.success(), "{invalid:?}");
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("dm-verity tree block mismatch"));

    fs::write(dir.join("small.img"), [0x25; 2048]).unwrap();
    succeeds(
        dir,
        &[
            "avb",
            "add-hashtree-footer",
            "small.img",
            "vendor.img",
            "--partition-name",
            "vendor",
            "--block-size",
            "16384",
            "--salt",
            "",
        ],
    );
    assert!(succeeds(dir, &["avb", "info", "vendor.img"]).contains("Tree: 0 bytes at 0x4000"));
    succeeds(dir, &["avb", "verify", "vendor.img"]);
    let too_small = ait(
        dir,
        &[
            "avb",
            "add-hashtree-footer",
            "raw.img",
            "too-small.img",
            "--partition-name",
            "system",
            "--partition-size",
            "4096",
        ],
    );
    assert!(!too_small.status.success(), "{too_small:?}");
    assert!(!dir.join("too-small.img").exists());
}

#[test]
fn composes_standalone_vbmeta_and_keeps_the_last_partition_descriptor() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    for (input, output, data) in [
        ("old.raw", "old-boot.img", &b"old boot"[..]),
        ("boot.raw", "boot.img", &b"new boot image"[..]),
    ] {
        fs::write(dir.join(input), data).unwrap();
        succeeds(
            dir,
            &[
                "avb",
                "add-hash-footer",
                input,
                output,
                "--partition-name",
                "boot",
                "--salt",
                "ab",
            ],
        );
    }
    fs::write(dir.join("system.raw"), [0x83; 12288]).unwrap();
    succeeds(
        dir,
        &[
            "avb",
            "add-hashtree-footer",
            "system.raw",
            "system.img",
            "--partition-name",
            "system",
            "--salt",
            "bc",
        ],
    );
    succeeds(
        dir,
        &[
            "avb",
            "make-vbmeta-image",
            "first.img",
            "-i",
            "old-boot.img",
            "--rollback-index-location",
            "3",
        ],
    );
    succeeds(
        dir,
        &[
            "avb",
            "make-vbmeta-image",
            "vbmeta.img",
            "-i",
            "first.img",
            "--include-descriptors-from-image",
            "boot.img",
            "-i",
            "system.img",
            "--rollback-index",
            "123",
        ],
    );
    let info = succeeds(dir, &["avb", "info", "vbmeta.img"]);
    assert!(info.contains("Minimum libavb version: 1.2"));
    assert!(info.contains("Rollback index: 123, location 0"));
    assert_eq!(
        info.matches("Hash descriptor: partition \"boot\"").count(),
        1
    );
    assert!(info.contains("Hash descriptor: partition \"boot\", 14 bytes"));
    assert!(info.contains("Hashtree descriptor: partition \"system\""));
    let verification = succeeds(dir, &["avb", "verify", "vbmeta.img"]);
    assert!(verification.contains("Verified hash for boot"));
    assert!(verification.contains("Verified hashtree for system"));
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
