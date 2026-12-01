#![cfg(feature = "payload-pack")]

use std::{fs, process::Command};

#[cfg(feature = "payload-sign")]
#[test]
fn signs_payload_and_metadata_and_reports_ota_streaming_ranges() {
    use std::io::Read;

    use base64::{Engine, engine::general_purpose::STANDARD};
    use prost::Message;
    use rsa::{PrivateKey, pkcs8::DecodePrivateKey};
    use sha2::{Digest, Sha256};
    use unpayload::metadata::DeltaArchiveManifest;

    #[derive(Message)]
    struct Signatures {
        #[prost(message, repeated, tag = "1")]
        signatures: Vec<Signature>,
    }
    #[derive(Message)]
    struct Signature {
        #[prost(bytes, tag = "2")]
        data: Vec<u8>,
        #[prost(fixed32, tag = "3")]
        size: u32,
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let run = |args: &[&str]| {
        let result = Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(root)
            .arg("payload")
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{args:?}: {result:?}");
    };
    let key = PrivateKey::from_pkcs8_der(include_bytes!("../src/signing/aosp-ota-testkey.pk8"))
        .unwrap()
        .to_public_key();
    let verify = |payload: &[u8]| {
        let manifest_size = u64::from_be_bytes(payload[12..20].try_into().unwrap()) as usize;
        let metadata_size = 24 + manifest_size;
        let metadata_signature_size =
            u32::from_be_bytes(payload[20..24].try_into().unwrap()) as usize;
        let data_at = metadata_size + metadata_signature_size;
        let manifest = DeltaArchiveManifest::decode(&payload[24..metadata_size]).unwrap();
        let signature_at = data_at + manifest.signatures_offset.unwrap() as usize;
        assert_eq!(
            signature_at + manifest.signatures_size.unwrap() as usize,
            payload.len()
        );
        for (wire, digest) in [
            (
                &payload[metadata_size..data_at],
                Sha256::digest(&payload[..metadata_size]),
            ),
            (
                &payload[signature_at..],
                Sha256::new_with_prefix(&payload[..metadata_size])
                    .chain_update(&payload[data_at..signature_at])
                    .finalize(),
            ),
        ] {
            let signatures = Signatures::decode(wire).unwrap().signatures;
            assert_eq!(signatures.len(), 1);
            let signature = &signatures[0];
            assert_eq!(signature.size as usize, signature.data.len());
            key.pkcs1v15_verify_prehash::<Sha256>(&digest, &signature.data)
                .unwrap();
        }
        (metadata_size, data_at)
    };

    fs::write(root.join("system.img"), [b'x'; 8192]).unwrap();
    run(&["pack", "unsigned.bin", "-p", "system=system.img"]);
    let mut original = fs::read(root.join("unsigned.bin")).unwrap();
    let manifest_size = u64::from_be_bytes(original[12..20].try_into().unwrap());
    // Field 100 is unknown to the current payload library.
    let unknown = [0xa0, 0x06, 0x15];
    original.splice(
        24 + manifest_size as usize..24 + manifest_size as usize,
        unknown,
    );
    original[12..20].copy_from_slice(&(manifest_size + unknown.len() as u64).to_be_bytes());
    fs::write(root.join("unsigned.bin"), original).unwrap();
    run(&["sign", "unsigned.bin", "signed.bin", "--test-key"]);
    let signed = fs::read(root.join("signed.bin")).unwrap();
    let (metadata_size, _) = verify(&signed);
    assert!(
        signed[24..metadata_size]
            .windows(unknown.len())
            .any(|bytes| bytes == unknown)
    );
    run(&["sign", "signed.bin", "resigned.bin", "--test-key"]);
    assert_eq!(fs::read(root.join("resigned.bin")).unwrap(), signed);
    run(&["extract", "signed.bin", "out"]);
    assert_eq!(fs::read(root.join("out/system.img")).unwrap(), [b'x'; 8192]);

    fs::write(root.join("ota.txt"), "ota-type=AB\npre-device=test\npost-build=test/target\npost-build-incremental=2\npost-timestamp=1795840000\n").unwrap();
    run(&[
        "pack",
        "signed.zip",
        "-p",
        "system=system.img",
        "--ota-metadata",
        "ota.txt",
        "--test-key",
    ]);
    let mut archive =
        zip::ZipArchive::new(fs::File::open(root.join("signed.zip")).unwrap()).unwrap();
    let mut payload = Vec::new();
    let mut entry = archive.by_name("payload.bin").unwrap();
    let offset = entry.data_start().unwrap();
    entry.read_to_end(&mut payload).unwrap();
    drop(entry);
    let (metadata_size, data_at) = verify(&payload);
    let mut properties = String::new();
    archive
        .by_name("payload_properties.txt")
        .unwrap()
        .read_to_string(&mut properties)
        .unwrap();
    for field in [
        format!("METADATA_SIZE={metadata_size}"),
        format!(
            "METADATA_HASH={}",
            STANDARD.encode(Sha256::digest(&payload[..metadata_size]))
        ),
        format!("FILE_HASH={}", STANDARD.encode(Sha256::digest(&payload))),
        format!("FILE_SIZE={}", payload.len()),
    ] {
        assert!(properties.lines().any(|line| field == line));
    }
    let mut metadata = String::new();
    archive
        .by_name("META-INF/com/android/metadata")
        .unwrap()
        .read_to_string(&mut metadata)
        .unwrap();
    assert!(metadata.contains(&format!("payload_metadata.bin:{offset}:{data_at},")));
}

#[cfg(feature = "payload-sign")]
#[test]
fn signs_and_resigns_ota_zip_without_moving_streaming_entries() {
    use std::io::Read;

    use cms::{content_info::ContentInfo, signed_data::SignedData};
    use rsa::{PrivateKey, pkcs8::DecodePrivateKey};
    use sha1::{Digest, Sha1};
    use x509_cert::der::Decode;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let run = |args: &[&str]| {
        let result = Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(root)
            .arg("payload")
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{args:?}: {result:?}");
    };
    fs::write(root.join("system.img"), [0x71; 8192]).unwrap();
    fs::write(root.join("metadata"), "ota-type=AB\npre-device=test\npost-build=test/target\npost-build-incremental=2\npost-timestamp=1795840000\n").unwrap();
    run(&[
        "pack",
        "signed.zip",
        "-p",
        "system=system.img",
        "--ota-metadata",
        "metadata",
        "--test-key",
    ]);
    run(&["sign-ota", "signed.zip", "resigned.zip", "--test-key"]);

    let key = PrivateKey::from_pkcs8_der(include_bytes!("../src/signing/aosp-ota-testkey.pk8"))
        .unwrap()
        .to_public_key();
    let check = |name: &str| {
        let data = fs::read(root.join(name)).unwrap();
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&data)).unwrap();
        let comment = archive.comment();
        let footer = &comment[comment.len() - 6..];
        assert_eq!(footer[2..4], [0xff; 2]);
        assert_eq!(
            u16::from_le_bytes(footer[4..6].try_into().unwrap()) as usize,
            comment.len()
        );
        let distance = u16::from_le_bytes(footer[..2].try_into().unwrap()) as usize;
        let signature =
            ContentInfo::from_der(&data[data.len() - distance..data.len() - 6]).unwrap();
        let signed = signature.content.decode_as::<SignedData>().unwrap();
        let signer = signed.signer_infos.0.get(0).unwrap();
        assert!(signer.signed_attrs.is_none());
        let signed_len = data.len() - comment.len() - 2;
        key.pkcs1v15_verify_prehash::<Sha1>(
            &Sha1::digest(&data[..signed_len]),
            signer.signature.as_bytes(),
        )
        .unwrap();
        let mut cert = Vec::new();
        archive
            .by_name("META-INF/com/android/otacert")
            .unwrap()
            .read_to_end(&mut cert)
            .unwrap();
        assert_eq!(
            cert,
            include_bytes!("../src/signing/aosp-ota-testkey.x509.pem")
        );
        let mut entry = archive.by_name("payload.bin").unwrap();
        let offset = entry.data_start().unwrap();
        let mut payload = Vec::new();
        entry.read_to_end(&mut payload).unwrap();
        (offset, payload)
    };
    assert_eq!(check("signed.zip"), check("resigned.zip"));
    run(&["extract", "resigned.zip", "out"]);
    assert_eq!(fs::read(root.join("out/system.img")).unwrap(), [0x71; 8192]);
}

#[test]
fn pack_extracts_only_selected_partitions_and_rejects_data_corruption() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(root)
            .arg("payload")
            .args(args)
            .output()
            .unwrap()
    };
    let boot = vec![0x69; 2 * 1024 * 1024 + 4096];
    let vendor = vec![0x2d; 4096];
    fs::write(root.join("boot.img"), &boot).unwrap();
    fs::write(root.join("vendor.img"), &vendor).unwrap();

    let packed = run(&[
        "pack",
        "payload.bin",
        "-p",
        "boot=boot.img",
        "-p",
        "vendor=vendor.img",
    ]);
    assert!(
        packed.status.success(),
        "{}",
        String::from_utf8_lossy(&packed.stderr)
    );
    let progress = String::from_utf8_lossy(&packed.stderr);
    for partition in ["boot", "vendor"] {
        assert!(progress.contains(&format!("Preparing OTA partition \"{partition}\" finished")));
        assert!(progress.contains(&format!("Writing payload data for {partition} finished")));
    }
    let extracted = run(&["extract", "payload.bin", "unpacked", "-p", "boot"]);
    assert!(
        extracted.status.success(),
        "{}",
        String::from_utf8_lossy(&extracted.stderr)
    );
    let progress = String::from_utf8_lossy(&extracted.stderr);
    let writing = progress
        .find("Writing OTA partition boot finished")
        .unwrap();
    let verifying = progress
        .find("Verifying OTA partition boot finished")
        .unwrap();
    let partition = progress
        .find("Extracting OTA partition boot finished")
        .unwrap();
    assert!(writing < verifying && verifying < partition);
    assert!(progress.contains("Extracting OTA partitions finished  1 / 1 (100%) partitions"));
    assert!(!progress.contains("OTA partition vendor"));
    assert_eq!(fs::read(root.join("unpacked/boot.img")).unwrap(), boot);
    assert!(!root.join("unpacked/vendor.img").exists());

    let mut corrupted = fs::read(root.join("payload.bin")).unwrap();
    *corrupted.last_mut().unwrap() ^= 1;
    fs::write(root.join("broken.bin"), &corrupted).unwrap();
    let broken = run(&["extract", "broken.bin", "broken", "-p", "vendor"]);
    assert!(!broken.status.success());
    let progress = String::from_utf8_lossy(&broken.stderr);
    assert!(progress.contains("Writing OTA partition vendor failed"));
    assert!(progress.contains("Extracting OTA partition vendor failed"));
    assert!(progress.contains("Extracting OTA partitions failed"));
    assert!(!root.join("broken").exists());
}

#[test]
fn incremental_ota_zip_uses_source_blocks_and_describes_streaming_ranges() {
    use prost::Message;
    use std::io::{Read, Seek, SeekFrom};
    use unpayload::metadata::{DeltaArchiveManifest, OperationType};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(root)
            .arg("payload")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {:?}", output);
    };
    fs::create_dir(root.join("old")).unwrap();
    fs::write(
        root.join("old/system.img"),
        [vec![1; 4096], vec![2; 4096]].concat(),
    )
    .unwrap();
    let new = [vec![1; 4096], vec![0; 4096], vec![4; 4096]].concat();
    fs::write(root.join("system.img"), &new).unwrap();
    fs::write(
        root.join("ota.txt"),
        "ota-type=AB\npre-device=test\npre-build=test/source\npre-build-incremental=1\npost-build=test/target\npost-build-incremental=2\npost-timestamp=1795840000\n",
    ).unwrap();
    fs::write(
        root.join("dynamic_partitions_info.txt"),
        "dynamic_partition_list=system\nsuper_partition_groups=main\nsuper_main_group_size=65536\nsuper_main_partition_list=system\nvirtual_ab=true\n",
    ).unwrap();
    run(&[
        "pack",
        "delta.zip",
        "-p",
        "system=system.img",
        "--source-dir",
        "old",
        "--minor-version",
        "4",
        "--ota-metadata",
        "ota.txt",
        "--dynamic-partitions",
        "dynamic_partitions_info.txt",
    ]);
    run(&["extract", "delta.zip", "out", "--source-dir", "old"]);
    assert_eq!(fs::read(root.join("out/system.img")).unwrap(), new);

    let mut raw = fs::File::open(root.join("delta.zip")).unwrap();
    let mut zip = zip::ZipArchive::new(raw.try_clone().unwrap()).unwrap();
    let mut metadata = String::new();
    zip.by_name("META-INF/com/android/metadata")
        .unwrap()
        .read_to_string(&mut metadata)
        .unwrap();
    let locations = metadata
        .lines()
        .find_map(|line| line.strip_prefix("ota-property-files="))
        .unwrap();
    for token in locations.split(',') {
        let fields: Vec<_> = token.split(':').collect();
        let size: usize = fields[2].parse().unwrap();
        raw.seek(SeekFrom::Start(fields[1].parse().unwrap()))
            .unwrap();
        let mut bytes = vec![0; size];
        raw.read_exact(&mut bytes).unwrap();
        if fields[0] == "payload_metadata.bin" {
            assert_eq!(&bytes[..4], b"CrAU");
            let manifest = DeltaArchiveManifest::decode(&bytes[24..]).unwrap();
            assert_eq!(manifest.minor_version, Some(4));
            let ops = &manifest.partitions[0].operations;
            assert_eq!(
                ops.iter().map(|op| op.r#type()).collect::<Vec<_>>(),
                [
                    OperationType::SourceCopy,
                    OperationType::Zero,
                    OperationType::ReplaceXz
                ]
            );
            let data_size = ops.iter().filter_map(|op| op.data_length).sum::<u64>();
            assert!(data_size < 4096);
            assert_eq!(
                zip.by_name("payload.bin").unwrap().size(),
                size as u64 + data_size
            );
            let dynamic = manifest.dynamic_partition_metadata.unwrap();
            assert_eq!(dynamic.snapshot_enabled, Some(true));
            assert_eq!(dynamic.groups[0].name, "main");
            assert_eq!(dynamic.groups[0].size, Some(65536));
            assert_eq!(dynamic.groups[0].partition_names, ["system"]);
            assert_eq!(
                manifest.partitions[0].operations[0].r#type(),
                OperationType::SourceCopy
            );
        } else {
            let name = if fields[0].starts_with("metadata") {
                format!("META-INF/com/android/{}", fields[0])
            } else {
                fields[0].to_owned()
            };
            let mut entry = Vec::new();
            zip.by_name(&name).unwrap().read_to_end(&mut entry).unwrap();
            assert_eq!(bytes, entry);
        }
    }
}

#[test]
fn full_payload_uses_xz_for_zero_blocks_with_minor_version_zero() {
    use prost::Message;
    use unpayload::metadata::{DeltaArchiveManifest, OperationType};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let zeros = vec![0; 8192];
    fs::write(root.join("system.img"), &zeros).unwrap();
    for args in [
        &["pack", "payload.bin", "-p", "system=system.img"][..],
        &["extract", "payload.bin", "out"][..],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(root)
            .arg("payload")
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
    }
    let bytes = fs::read(root.join("payload.bin")).unwrap();
    let length = u64::from_be_bytes(bytes[12..20].try_into().unwrap()) as usize;
    let manifest = DeltaArchiveManifest::decode(&bytes[24..24 + length]).unwrap();
    assert_eq!(manifest.minor_version, Some(0));
    assert_eq!(
        manifest.partitions[0].operations[0].r#type(),
        OperationType::ReplaceXz
    );
    assert!(bytes.len() < 4096);
    assert_eq!(fs::read(root.join("out/system.img")).unwrap(), zeros);
}
