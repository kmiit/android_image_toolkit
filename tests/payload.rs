#![cfg(feature = "payload-pack")]

use std::{fs, process::Command};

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
    let extracted = run(&["extract", "payload.bin", "unpacked", "-p", "boot"]);
    assert!(
        extracted.status.success(),
        "{}",
        String::from_utf8_lossy(&extracted.stderr)
    );
    assert_eq!(fs::read(root.join("unpacked/boot.img")).unwrap(), boot);
    assert!(!root.join("unpacked/vendor.img").exists());

    let mut corrupted = fs::read(root.join("payload.bin")).unwrap();
    *corrupted.last_mut().unwrap() ^= 1;
    fs::write(root.join("broken.bin"), &corrupted).unwrap();
    assert!(
        !run(&["extract", "broken.bin", "broken", "-p", "vendor"])
            .status
            .success()
    );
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
