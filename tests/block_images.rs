#![cfg(any(feature = "sdat", feature = "super"))]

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

#[cfg(feature = "super")]
#[test]
fn super_extract_uses_backup_metadata_and_parallelizes_sparse_extents() {
    use std::{
        collections::HashMap,
        io::{Seek, SeekFrom, Write},
    };

    use liblp::{
        BlockDeviceInfo, LP_PARTITION_ATTR_READONLY, MetadataBuilder, get_primary_metadata_offset,
        write_to_image_file,
    };

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let contents: Vec<_> = (0..8192).map(|byte| (byte % 251) as u8).collect();
    let source = root.join("source.img");
    fs::write(&source, &contents).unwrap();
    let filled = [0x41, 0x42, 0x43, 0x44].repeat(1024);
    let mut vendor = filled;
    vendor.extend_from_slice(&[0; 4096]);
    let vendor_source = root.join("vendor.img");
    fs::write(&vendor_source, &vendor).unwrap();

    let device = BlockDeviceInfo::new("super", 4 * 1024 * 1024, 1024 * 1024, 0, 4096);
    let mut builder = MetadataBuilder::new(&[device], "super", 65536, 2).unwrap();
    for (name, bytes) in [("system_a", &contents), ("vendor_a", &vendor)] {
        builder
            .add_partition(name, "default", LP_PARTITION_ATTR_READONLY)
            .unwrap();
        builder.resize_partition(name, bytes.len() as u64).unwrap();
    }
    let metadata = builder.export().unwrap();
    let images = HashMap::from([
        ("system_a".to_string(), source),
        ("vendor_a".to_string(), vendor_source),
    ]);

    for sparse in [false, true] {
        let image = if sparse { "super.simg" } else { "super.img" };
        let path = root.join(image);
        write_to_image_file(&path, &metadata, 4096, &images, sparse).unwrap();
        if !sparse {
            let mut raw = fs::OpenOptions::new().write(true).open(path).unwrap();
            raw.seek(SeekFrom::Start(get_primary_metadata_offset(
                &metadata.geometry,
                1,
            )))
            .unwrap();
            raw.write_all(&[0; 4]).unwrap();
        }
        for workers in ["1", "2"] {
            let output = format!("{image}-parts-{workers}");
            let result = ait(
                root,
                &[
                    "super",
                    "extract",
                    image,
                    &output,
                    "--slot",
                    "1",
                    "--threads",
                    workers,
                ],
            );
            assert!(result.status.success(), "{result:?}");
            for (name, bytes) in [("system_a.img", &contents), ("vendor_a.img", &vendor)] {
                assert_eq!(fs::read(root.join(&output).join(name)).unwrap(), *bytes);
            }
        }
        #[cfg(all(feature = "dump", feature = "sparse"))]
        {
            let output = format!("{image}-dump");
            let result = ait(
                root,
                &["dump", image, &output, "--slot", "1", "--threads", "2"],
            );
            assert!(result.status.success(), "{result:?}");
            let mut parts = root.join(&output);
            if sparse {
                parts.push("super.raw.img.dump");
            }
            assert_eq!(fs::read(parts.join("system_a.img")).unwrap(), contents);
            assert_eq!(fs::read(parts.join("vendor_a.img")).unwrap(), vendor);
        }
    }

    let end_of_first_extent =
        (metadata.extents[0].target_data + metadata.extents[0].num_sectors) * liblp::LP_SECTOR_SIZE;
    fs::OpenOptions::new()
        .write(true)
        .open(root.join("super.img"))
        .unwrap()
        .set_len(end_of_first_extent)
        .unwrap();
    let result = ait(
        root,
        &["super", "extract", "super.img", "partial", "--threads", "2"],
    );
    assert!(!result.status.success(), "{result:?}");
    assert!(!root.join("partial").exists());
}

#[cfg(feature = "sdat")]
#[test]
fn sdat_applies_ranges_and_rejects_trailing_brotli_data() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(
        root.join("system.transfer.list"),
        "4\n2\n0\n0\nnew 2,1,2\nzero 2,3,4\nerase 2,4,5\n",
    )
    .unwrap();
    // Brotli encoding of a 4096-byte block of 'x'.
    let mut compressed = b"\x1f\xff\x0f\xf8\x25\xf0\xe2\xb1\x40\x20\xf7\x00\x00".to_vec();
    let data = root.join("system.new.dat.br");
    fs::write(&data, &compressed).unwrap();
    let run = |output: &str| {
        ait(
            root,
            &[
                "sdat",
                "unpack",
                "system.transfer.list",
                "system.new.dat.br",
                output,
            ],
        )
    };
    let result = run("system.img");
    assert!(result.status.success(), "{:?}", result);
    let mut expected = vec![0; 5 * 4096];
    expected[4096..8192].fill(b'x');
    assert_eq!(fs::read(root.join("system.img")).unwrap(), expected);

    #[cfg(feature = "dump")]
    {
        fs::create_dir(root.join("inputs")).unwrap();
        for name in ["system.transfer.list", "system.new.dat.br"] {
            fs::copy(root.join(name), root.join("inputs").join(name)).unwrap();
        }
        let result = ait(root, &["dump", "inputs", "out"]);
        assert!(result.status.success(), "{result:?}");
        assert_eq!(
            fs::read(root.join("out/system.transfer.list.dump/system.img")).unwrap(),
            expected
        );
        let invalid = ait(root, &["dump", "inputs", "inputs/out"]);
        assert!(!invalid.status.success(), "{invalid:?}");
        assert!(!root.join("inputs/out").exists());
    }

    compressed.push(0);
    fs::write(data, compressed).unwrap();
    assert!(!run("invalid.img").status.success());
    assert!(!root.join("invalid.img").exists());
}
