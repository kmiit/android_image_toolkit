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
fn super_extract_uses_backup_metadata_and_reads_sparse_extents() {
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

    let device = BlockDeviceInfo::new("super", 4 * 1024 * 1024, 1024 * 1024, 0, 4096);
    let mut builder = MetadataBuilder::new(&[device], "super", 65536, 2).unwrap();
    builder
        .add_partition("system_a", "default", LP_PARTITION_ATTR_READONLY)
        .unwrap();
    builder
        .resize_partition("system_a", contents.len() as u64)
        .unwrap();
    let metadata = builder.export().unwrap();
    let images = HashMap::from([("system_a".to_string(), source)]);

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
        let output = format!("{image}-parts");
        let result = ait(
            root,
            &[
                "super", "extract", image, &output, "--slot", "1", "-p", "system_a",
            ],
        );
        assert!(result.status.success(), "{:?}", result);
        assert_eq!(
            fs::read(root.join(output).join("system_a.img")).unwrap(),
            contents
        );
    }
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

    compressed.push(0);
    fs::write(data, compressed).unwrap();
    assert!(!run("invalid.img").status.success());
    assert!(!root.join("invalid.img").exists());
}
