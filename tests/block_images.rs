#![cfg(any(feature = "compression", feature = "sdat", feature = "super"))]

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

#[cfg(all(feature = "super", feature = "dump"))]
#[test]
fn dump_merges_sparse_super_fragments_and_rejects_incomplete_sets() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let vendor = [0x96; 8192];
    fs::write(root.join("vendor.img"), vendor).unwrap();
    let packed = ait(
        root,
        &[
            "super",
            "pack",
            "super.img",
            "--device-size",
            "4194304",
            "-p",
            "vendor=vendor.img",
        ],
    );
    assert!(packed.status.success(), "{packed:?}");
    let mut raw = fs::read(root.join("super.img")).unwrap();
    raw.resize(4194304, 0);
    let split = 1024 * 1024;
    assert!(
        raw[split..]
            .windows(vendor.len())
            .any(|window| window == vendor)
    );
    fs::create_dir(root.join("fragments")).unwrap();
    let first = "fragments/super.img_sparsechunk.0";
    let second = "fragments/super.img_sparsechunk.1";
    for (path, offset, bytes) in [(first, 0, &raw[..split]), (second, split, &raw[split..])] {
        let mut sparse = lp_sparse::SparseBuilder::new(4096, raw.len() as u64).unwrap();
        sparse
            .add_data((offset / 4096) as u64, bytes.to_vec())
            .unwrap();
        sparse
            .write_sparse(&mut fs::File::create(root.join(path)).unwrap(), true)
            .unwrap();
    }

    let direct = ait(root, &["super", "extract", first, "partial"]);
    assert!(!direct.status.success(), "{direct:?}");
    assert!(!root.join("partial").exists());
    let dumped = ait(root, &["dump", "fragments", "out"]);
    assert!(dumped.status.success(), "{dumped:?}");
    assert_eq!(fs::read(root.join("out/super/vendor.img")).unwrap(), vendor);
    assert!(root.join("out/super.img_sparsechunk.0").is_file());
    assert!(root.join("out/super.img_sparsechunk.1").is_file());
    fs::copy(root.join("super.img"), root.join("fragments/super.img")).unwrap();
    let both = ait(root, &["dump", "fragments", "both"]);
    assert!(both.status.success(), "{both:?}");
    for directory in ["super", "super.1"] {
        assert_eq!(
            fs::read(root.join("both").join(directory).join("vendor.img")).unwrap(),
            vendor
        );
    }
    #[cfg(feature = "sparse")]
    {
        let merged = ait(root, &["sparse", "merge", "joined.img", first, second]);
        assert!(merged.status.success(), "{merged:?}");
        assert_eq!(fs::read(root.join("joined.img")).unwrap(), raw);
        let reversed = ait(root, &["sparse", "merge", "wrong.img", second, first]);
        assert!(!reversed.status.success(), "{reversed:?}");
        assert!(!root.join("wrong.img").exists());
        let sparse = lp_sparse::SparseBuilder::new(4096, 8192).unwrap();
        sparse
            .write_sparse(
                &mut fs::File::create(root.join("different.simg")).unwrap(),
                false,
            )
            .unwrap();
        fs::copy(root.join(first), root.join("first.simg")).unwrap();
        let different = ait(
            root,
            &["sparse", "merge", "bad.img", "first.simg", "different.simg"],
        );
        assert!(!different.status.success(), "{different:?}");
        assert!(!root.join("bad.img").exists());
    }
    fs::rename(
        root.join(second),
        root.join("fragments/super.img_sparsechunk.2"),
    )
    .unwrap();
    let incomplete = ait(root, &["dump", "fragments", "incomplete"]);
    assert!(!incomplete.status.success(), "{incomplete:?}");
    assert!(!root.join("incomplete").exists());
}

#[cfg(feature = "super")]
#[test]
fn super_packs_raw_and_sparse_with_group_limits_and_three_metadata_slots() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let system: Vec<u8> = (0..8192).map(|offset| (offset % 251) as u8).collect();
    let vendor = [0x12, 0x34, 0x56, 0x78].repeat(1024);
    fs::write(root.join("system.img"), &system).unwrap();
    let mut sparse = lp_sparse::SparseBuilder::new(4096, 4096).unwrap();
    sparse.add_fill(0, 0x7856_3412, 4096).unwrap();
    sparse
        .write_sparse(
            &mut fs::File::create(root.join("vendor.simg")).unwrap(),
            false,
        )
        .unwrap();

    let args = [
        "--device-size",
        "4194304",
        "--metadata-slots",
        "3",
        "--virtual-ab",
        "--group",
        "dynamic_a:12288",
        "--partition",
        "system_a:dynamic_a=system.img",
        "--partition",
        "vendor_a:dynamic_a=vendor.simg",
        "--partition",
        "system_b",
    ];
    for (name, options) in [("super.img", &[][..]), ("super.simg", &["--sparse"][..])] {
        let mut pack_args = vec!["super", "pack", name];
        pack_args.extend(args);
        pack_args.extend(options);
        let packed = ait(root, &pack_args);
        assert!(packed.status.success(), "{packed:?}");
        let out = format!("{name}-partitions");
        let extracted = ait(root, &["super", "extract", name, &out, "--slot", "2"]);
        assert!(extracted.status.success(), "{extracted:?}");
        let out = root.join(out);
        assert_eq!(fs::read(out.join("system_a.img")).unwrap(), system);
        assert_eq!(fs::read(out.join("vendor_a.img")).unwrap(), vendor);
        assert_eq!(fs::metadata(out.join("system_b.img")).unwrap().len(), 0);
        assert!(!ait(root, &pack_args).status.success());
    }

    let mut invalid_args = vec!["super", "pack", "over-limit.img"];
    invalid_args.extend(args.map(|arg| {
        if arg == "dynamic_a:12288" {
            "dynamic_a:8192"
        } else {
            arg
        }
    }));
    let invalid = ait(root, &invalid_args);
    assert!(!invalid.status.success(), "{invalid:?}");
    assert!(!root.join("over-limit.img").exists());
}

#[cfg(feature = "compression")]
#[test]
fn compresses_a_standalone_brotli_stream_and_rejects_trailing_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let data = b"Android image data\0".repeat(4096);
    fs::write(root.join("source.img"), &data).unwrap();
    let compressed = ait(
        root,
        &[
            "compression",
            "compress",
            "source.img",
            "source.img.br",
            "--format",
            "br",
        ],
    );
    assert!(compressed.status.success(), "{compressed:?}");
    assert!(compressed.stdout.is_empty());
    let progress = String::from_utf8_lossy(&compressed.stderr);
    assert!(!progress.contains('\x1b'));
    assert!(progress.contains("compression compress finished"));
    assert!(progress.lines().any(|line| {
        line.contains("Compressing \"source.img\" finished") && line.ends_with("(100%)")
    }));
    let decoded = ait(
        root,
        &[
            "compression",
            "decompress",
            "source.img.br",
            "decoded.img",
            "--no-progress",
        ],
    );
    assert!(decoded.status.success(), "{decoded:?}");
    assert!(decoded.stderr.is_empty(), "{decoded:?}");
    assert_eq!(fs::read(root.join("decoded.img")).unwrap(), data);

    use std::io::Write as _;
    let mut corrupted = fs::OpenOptions::new()
        .append(true)
        .open(root.join("source.img.br"))
        .unwrap();
    corrupted.write_all(&[0]).unwrap();
    drop(corrupted);
    let invalid = ait(
        root,
        &["compression", "decompress", "source.img.br", "invalid.img"],
    );
    assert!(!invalid.status.success(), "{invalid:?}");
    let progress = String::from_utf8_lossy(&invalid.stderr);
    assert!(progress.contains("Decompressing \"source.img.br\" failed"));
    assert!(progress.contains("compression decompress failed"));
    assert!(!root.join("invalid.img").exists());
}

#[cfg(feature = "super")]
#[test]
fn super_repack_uses_stock_geometry_and_reuses_missing_partition_data() {
    use liblp::{BlockDeviceInfo, MetadataBuilder, read_metadata, write_empty_image_file};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("system.img"), [1; 4096]).unwrap();
    fs::write(root.join("vendor.img"), [2; 4096]).unwrap();
    fs::write(root.join("edited.img"), [3; 8192]).unwrap();
    let packed = ait(
        root,
        &[
            "super",
            "pack",
            "stock.simg",
            "--device-size",
            "4194304",
            "--metadata-size",
            "8192",
            "--metadata-slots",
            "3",
            "--alignment",
            "8192",
            "--virtual-ab",
            "--sparse",
            "--group",
            "dynamic_a:16384",
            "-p",
            "system_a:dynamic_a=system.img",
            "-p",
            "vendor_a:dynamic_a=vendor.img",
            "-p",
            "vendor_b",
        ],
    );
    assert!(packed.status.success(), "{packed:?}");
    let repacked = ait(
        root,
        &[
            "super",
            "repack",
            "stock.simg",
            "rebuilt.img",
            "--slot",
            "2",
            "-p",
            "system_a=edited.img",
        ],
    );
    assert!(repacked.status.success(), "{repacked:?}");
    let rebuild = read_metadata(&root.join("rebuilt.img"), 1).unwrap();
    let stock = read_metadata(&root.join("stock.simg"), 1).unwrap();
    assert_eq!(rebuild.geometry, stock.geometry);
    assert_eq!(rebuild.header.flags, stock.header.flags);
    assert_eq!(rebuild.block_devices, stock.block_devices);
    assert_eq!(rebuild.groups, stock.groups);
    let extracted = ait(root, &["super", "extract", "rebuilt.img", "parts"]);
    assert!(extracted.status.success(), "{extracted:?}");
    assert_eq!(
        fs::read(root.join("parts/system_a.img")).unwrap(),
        [3; 8192]
    );
    assert_eq!(
        fs::read(root.join("parts/vendor_a.img")).unwrap(),
        [2; 4096]
    );
    assert_eq!(
        fs::metadata(root.join("parts/vendor_b.img")).unwrap().len(),
        0
    );

    let device = BlockDeviceInfo::new("super", 4194304, 8192, 0, 4096);
    let mut builder = MetadataBuilder::new(&[device], "super", 8192, 2).unwrap();
    builder.add_partition("system", "default", 0).unwrap();
    builder.add_partition("vendor", "default", 0).unwrap();
    write_empty_image_file(&root.join("super_empty.img"), &builder.export().unwrap()).unwrap();
    let packed = ait(
        root,
        &[
            "super",
            "repack",
            "super_empty.img",
            "populated.img",
            "--images-dir",
            ".",
        ],
    );
    assert!(packed.status.success(), "{packed:?}");
    let extracted = ait(root, &["super", "extract", "populated.img", "populated"]);
    assert!(extracted.status.success(), "{extracted:?}");
    assert_eq!(
        fs::read(root.join("populated/system.img")).unwrap(),
        [1; 4096]
    );
    assert_eq!(
        fs::read(root.join("populated/vendor.img")).unwrap(),
        [2; 4096]
    );
    let unknown = ait(
        root,
        &[
            "super",
            "repack",
            "stock.simg",
            "invalid.img",
            "-p",
            "typo=edited.img",
        ],
    );
    assert!(!unknown.status.success() && !root.join("invalid.img").exists());
}

#[cfg(feature = "sdat")]
#[test]
fn sdat_pack_writes_a_full_transfer_list_for_all_formats() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut data = b"z".repeat(4096);
    data.extend_from_slice(&[0; 4096]);
    fs::write(root.join("system.img"), &data).unwrap();
    for (format, suffix) in [("raw", ""), ("brotli", ".br"), ("xz", ".xz")] {
        let packed = ait(
            root,
            &["sdat", "pack", "system.img", format, "--format", format],
        );
        assert!(packed.status.success(), "{packed:?}");
        let list = format!("{format}/system.transfer.list");
        assert_eq!(
            fs::read_to_string(root.join(&list)).unwrap(),
            "4\n2\n0\n0\nnew 2,0,2\n"
        );
        assert_eq!(
            fs::metadata(root.join(format!("{format}/system.patch.dat")))
                .unwrap()
                .len(),
            0
        );
        let output = format!("{format}.img");
        let unpacked = ait(
            root,
            &[
                "sdat",
                "unpack",
                &list,
                &format!("{format}/system.new.dat{suffix}"),
                &output,
            ],
        );
        assert!(unpacked.status.success(), "{unpacked:?}");
        assert_eq!(fs::read(root.join(output)).unwrap(), data);
    }
    fs::write(root.join("unaligned.img"), b"test").unwrap();
    let invalid = ait(root, &["sdat", "pack", "unaligned.img", "invalid"]);
    assert!(!invalid.status.success(), "{invalid:?}");
    assert!(!root.join("invalid").exists());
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
            let progress = String::from_utf8_lossy(&result.stderr);
            for name in ["system_a", "vendor_a"] {
                let label = format!("Extracting super partition {name} finished");
                assert!(
                    progress
                        .lines()
                        .any(|line| line.contains(&label) && line.ends_with("(100%)"))
                );
            }
            assert!(progress.contains("finished  2 / 2 (100%) partitions"));
            for (name, bytes) in [("system_a.img", &contents), ("vendor_a.img", &vendor)] {
                assert_eq!(fs::read(root.join(&output).join(name)).unwrap(), *bytes);
            }
        }
        #[cfg(feature = "dump")]
        {
            let output = format!("{image}-dump");
            let result = ait(
                root,
                &["dump", image, &output, "--slot", "1", "--threads", "2"],
            );
            assert!(result.status.success(), "{result:?}");
            let parts = root.join(&output);
            assert!(!parts.join("super.raw.img").exists());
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

    let mut builder = lp_sparse::SparseBuilder::new(4096, 8192).unwrap();
    builder.add_fill(0, 0x1234_5678, 8192).unwrap();
    let mut encoded = Vec::new();
    builder.write_sparse(&mut encoded, true).unwrap();
    let checksum = &encoded[encoded.len() - 4..];
    assert_ne!(checksum, [0; 4]);
    // Use a valid CRC chunk with a conflicting checksum in the image header.
    let mut wrong = checksum.to_vec();
    wrong[0] ^= 1;
    encoded[24..28].copy_from_slice(&wrong);
    fs::write(root.join("bad-crc.simg"), encoded).unwrap();
    let result = ait(root, &["super", "extract", "bad-crc.simg", "bad-crc"]);
    assert!(!result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("sparse header CRC32 mismatch"));
    assert!(!root.join("bad-crc").exists());
    #[cfg(feature = "dump")]
    {
        let result = ait(root, &["dump", "bad-crc.simg", "bad-crc-dump"]);
        assert!(!result.status.success(), "{result:?}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("sparse header CRC32 mismatch"));
        assert!(!root.join("bad-crc-dump").exists());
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

    #[cfg(feature = "dump")]
    {
        fs::create_dir(root.join("inputs")).unwrap();
        for name in ["system.transfer.list", "system.new.dat.br"] {
            fs::copy(root.join(name), root.join("inputs").join(name)).unwrap();
        }
        let result = ait(root, &["dump", "inputs", "out"]);
        assert!(result.status.success(), "{result:?}");
        assert_eq!(
            fs::read(root.join("out/system/system.img")).unwrap(),
            expected
        );
        let nested = ait(root, &["dump", "inputs", "inputs/out"]);
        assert!(nested.status.success(), "{nested:?}");
        assert!(!root.join("inputs/out/out").exists());
        assert_eq!(
            fs::read(root.join("inputs/out/system/system.img")).unwrap(),
            expected
        );
    }

    compressed.push(0);
    fs::write(data, compressed).unwrap();
    assert!(!run("invalid.img").status.success());
    assert!(!root.join("invalid.img").exists());
}
