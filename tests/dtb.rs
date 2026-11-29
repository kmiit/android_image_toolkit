#![cfg(feature = "dtb")]

use std::{fs, process::Command};

#[test]
fn dtb_round_trips_includes_symbols_and_memory_reservations() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    fs::create_dir(path.join("inc")).unwrap();
    fs::write(
        path.join("inc/peripheral.dtsi"),
        "labelled: dev { value = <0xabcd>; };",
    )
    .unwrap();
    fs::write(
        path.join("board.dts"),
        r#"/dts-v1/;
/memreserve/ 0x10000 0x100;
/ {
    label-reference = <&labelled>;
    /include/ "peripheral.dtsi"
};"#,
    )
    .unwrap();

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(path)
            .arg("dtb")
            .args(args)
            .output()
            .unwrap()
    };
    let compile = [
        "compile",
        "board.dts",
        "board.dtb",
        "--symbols",
        "--boot-cpu",
        "7",
        "--include",
        "inc",
        "--sort",
    ];
    let decompile = ["decompile", "board.dtb", "roundtrip.dts", "--sort"];
    let recompile = [
        "compile",
        "roundtrip.dts",
        "roundtrip.dtb",
        "--boot-cpu",
        "7",
        "--sort",
    ];
    for args in [
        compile.as_slice(),
        decompile.as_slice(),
        recompile.as_slice(),
    ] {
        let output = run(args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let blob = fs::read(path.join("board.dtb")).unwrap();
    assert_eq!(u32::from_be_bytes(blob[28..32].try_into().unwrap()), 7);
    assert_eq!(blob, fs::read(path.join("roundtrip.dtb")).unwrap());

    fs::write(path.join("invalid.dts"), "/dts-v1/; / { malformed = };").unwrap();
    assert!(
        !run(&["compile", "invalid.dts", "invalid.dtb"])
            .status
            .success()
    );
    assert!(!path.join("invalid.dtb").exists());
}

#[test]
fn dtb_round_trips_concatenated_entries_with_padding() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(dir)
            .arg("dtb")
            .args(args)
            .output()
            .unwrap()
    };
    for (dts, dtb, property) in [
        ("first.dts", "first.dtb", r#"model = "First Board/Rev A""#),
        (
            "last.dts",
            "last.dtb",
            r#"compatible = "vendor,last", "vendor,base""#,
        ),
    ] {
        fs::write(dir.join(dts), format!("/dts-v1/; / {{ {property}; }};")).unwrap();
        let result = run(&["compile", dts, dtb]);
        assert!(result.status.success(), "{result:?}");
    }
    let first = fs::read(dir.join("first.dtb")).unwrap();
    let last = fs::read(dir.join("last.dtb")).unwrap();
    let image = [first.as_slice(), &[0; 8], last.as_slice(), &[0; 4]].concat();
    fs::write(dir.join("bundle.dtb"), &image).unwrap();
    assert!(
        !run(&["decompile", "bundle.dtb", "ambiguous.dts"])
            .status
            .success()
    );
    assert!(!dir.join("ambiguous.dts").exists());
    for args in [
        &["unpack", "bundle.dtb", "parts"][..],
        &["repack", "parts", "rebuilt.dtb"],
        &["extract", "bundle.dtb", "1", "last-extracted.dtb"],
        &[
            "decompile",
            "bundle.dtb",
            "last-decoded.dts",
            "--entry",
            "1",
        ],
    ] {
        let result = run(args);
        assert!(result.status.success(), "{result:?}");
    }
    assert_eq!(fs::read(dir.join("rebuilt.dtb")).unwrap(), image);
    assert_eq!(fs::read(dir.join("last-extracted.dtb")).unwrap(), last);
    assert!(
        fs::read_to_string(dir.join("last-decoded.dts"))
            .unwrap()
            .contains("\"vendor,last\"")
    );

    #[cfg(feature = "dump")]
    {
        let result = Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(dir)
            .args(["dump", "bundle.dtb", "dump"])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let output = dir.join("dump");
        let list = fs::read_to_string(output.join("all_files.txt")).unwrap();
        let hashes = fs::read_to_string(output.join("all_files.sha256")).unwrap();
        for (stem, binary, model) in [
            ("01_dtbdump_First_Board_Rev_A", &first, "First Board/Rev A"),
            ("02_dtbdump_vendor,last", &last, "vendor,last"),
        ] {
            let dtb = format!("dtb/{stem}.dtb");
            let dts = format!("dts/{stem}.dts");
            assert_eq!(&fs::read(output.join(&dtb)).unwrap(), binary);
            assert!(
                fs::read_to_string(output.join(&dts))
                    .unwrap()
                    .contains(model)
            );
            for path in [dtb, dts] {
                assert!(list.lines().any(|line| line == path));
                assert!(
                    hashes
                        .lines()
                        .any(|line| line.ends_with(&format!("  {path}")))
                );
            }
        }
        let result = run(&["repack", "dump", "dump-repacked.dtb"]);
        assert!(result.status.success(), "{result:?}");
        assert_eq!(fs::read(dir.join("dump-repacked.dtb")).unwrap(), image);
    }
}

#[test]
fn dtb_uses_avb_original_size_for_padded_images() {
    const BLOCK: usize = 4096;
    const FOOTER_SIZE: usize = 64;
    const VBMETA_SIZE: usize = 256;

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let ait = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    let run = |args: &[&str]| {
        let result = ait(args);
        assert!(result.status.success(), "{args:?}: {result:?}");
        String::from_utf8(result.stdout).unwrap()
    };
    fs::write(
        dir.join("board.dts"),
        r#"/dts-v1/; / { model = "signed board"; };"#,
    )
    .unwrap();
    run(&["dtb", "compile", "board.dts", "board.dtb"]);
    let blob = fs::read(dir.join("board.dtb")).unwrap();
    let mut original = blob.clone();
    original.resize(BLOCK, 0);
    original.extend_from_slice(&blob);
    original.resize(2 * BLOCK, 0);

    let vbmeta_at = 3 * BLOCK;
    let mut image = original.clone();
    image.resize(5 * BLOCK, 0);
    image[vbmeta_at..vbmeta_at + 8].copy_from_slice(b"AVB0\0\0\0\x01");
    let footer_at = image.len() - FOOTER_SIZE;
    let footer = &mut image[footer_at..];
    footer[..8].copy_from_slice(b"AVBf\0\0\0\x01");
    footer[12..20].copy_from_slice(&(original.len() as u64).to_be_bytes());
    footer[20..28].copy_from_slice(&(vbmeta_at as u64).to_be_bytes());
    footer[28..36].copy_from_slice(&(VBMETA_SIZE as u64).to_be_bytes());
    fs::write(dir.join("partition.img"), &image).unwrap();

    assert!(run(&["dtb", "info", "partition.img"]).contains("2 entries"));
    run(&["dtb", "extract", "partition.img", "1", "last.dtb"]);
    assert_eq!(fs::read(dir.join("last.dtb")).unwrap(), blob);
    run(&["dtb", "unpack", "partition.img", "parts"]);
    run(&["dtb", "repack", "parts", "rebuilt.dtb"]);
    assert_eq!(fs::read(dir.join("rebuilt.dtb")).unwrap(), original);

    #[cfg(feature = "dump")]
    {
        run(&["dump", "partition.img", "dump"]);
        let dtb = "dtb/02_dtbdump_signed_board.dtb";
        let dts = "dts/02_dtbdump_signed_board.dts";
        assert_eq!(fs::read(dir.join("dump").join(dtb)).unwrap(), blob);
        assert!(
            fs::read_to_string(dir.join("dump").join(dts))
                .unwrap()
                .contains("signed board")
        );
        let hashes = fs::read_to_string(dir.join("dump/all_files.sha256")).unwrap();
        for path in [dtb, dts] {
            assert!(
                hashes
                    .lines()
                    .any(|line| line.ends_with(&format!("  {path}")))
            );
        }
    }

    image[footer_at + 20..footer_at + 28].copy_from_slice(&u64::MAX.to_be_bytes());
    fs::write(dir.join("invalid.img"), image).unwrap();
    let invalid = ait(&["dtb", "unpack", "invalid.img", "invalid"]);
    assert!(!invalid.status.success());
    assert!(!dir.join("invalid").exists());
}

#[test]
fn dtb_applies_symbol_fixups_and_preserves_the_base_header() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    fs::write(
        path.join("base.dts"),
        r#"/dts-v1/;
/memreserve/ 0x10000 0x100;
/ {
    device: peripheral {
        status = "disabled";
        existing-ref = <&existing>;
        existing: existing { marker = <0x1234>; };
    };
};"#,
    )
    .unwrap();
    fs::write(
        path.join("overlay.dts"),
        r#"/dts-v1/;
/plugin/;
&device {
    status = "okay";
    child-ref = <&child>;
    overlay-existing-ref = <&overlay_existing>;
    overlay_existing: existing { marker = <0x4321>; };
    child: child {
        marker = <0xabcd>;
    };
};"#,
    )
    .unwrap();
    fs::write(
        path.join("second.dts"),
        r#"/dts-v1/;
/plugin/;
&child {
    marker = <0xf00d>;
};"#,
    )
    .unwrap();

    for args in [
        &[
            "compile",
            "base.dts",
            "base.dtb",
            "--symbols",
            "--boot-cpu",
            "7",
        ][..],
        &["compile", "overlay.dts", "overlay.dtbo", "--symbols"],
        &["compile", "second.dts", "second.dtbo", "--symbols"],
        &[
            "apply",
            "base.dtb",
            "merged.dtb",
            "overlay.dtbo",
            "second.dtbo",
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(path)
            .arg("dtb")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    use dtoolkit::{Node, Property, fdt::Fdt};
    let blob = fs::read(path.join("merged.dtb")).unwrap();
    let tree = Fdt::new(&blob).unwrap();
    assert_eq!(tree.boot_cpuid_phys(), 7);
    assert_eq!(tree.memory_reservations().count(), 1);
    let device = tree.find_node("/peripheral").unwrap();
    assert_eq!(
        device
            .property("status")
            .unwrap()
            .value_as::<&str>()
            .unwrap(),
        "okay"
    );
    let child = tree.find_node("/peripheral/child").unwrap();
    let marker = child.property("marker").unwrap().value_as::<u32>().unwrap();
    let phandle = child
        .property("phandle")
        .unwrap()
        .value_as::<u32>()
        .unwrap();
    assert_eq!(marker, 0xf00d);
    let original_base = fs::read(path.join("base.dtb")).unwrap();
    let original_tree = Fdt::new(&original_base).unwrap();
    let original_handle = original_tree
        .find_node("/peripheral/existing")
        .unwrap()
        .property("phandle")
        .unwrap()
        .value_as::<u32>()
        .unwrap();
    let existing = tree.find_node("/peripheral/existing").unwrap();
    assert_eq!(
        existing
            .property("marker")
            .unwrap()
            .value_as::<u32>()
            .unwrap(),
        0x4321
    );
    assert_eq!(
        existing
            .property("phandle")
            .unwrap()
            .value_as::<u32>()
            .unwrap(),
        original_handle
    );
    for prop in ["existing-ref", "overlay-existing-ref"] {
        assert_eq!(
            device.property(prop).unwrap().value_as::<u32>().unwrap(),
            original_handle
        );
    }
    assert_eq!(
        device
            .property("child-ref")
            .unwrap()
            .value_as::<u32>()
            .unwrap(),
        phandle
    );

    #[cfg(feature = "dtbo")]
    {
        use std::io::Write;

        let base = fs::read(path.join("base.dtb")).unwrap();
        let mut bases = base.clone();
        bases[28..32].copy_from_slice(&1u32.to_be_bytes());
        bases.extend_from_slice(&base);
        fs::write(path.join("bases.dtb"), bases).unwrap();

        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib.write_all(&fs::read(path.join("overlay.dtbo")).unwrap())
            .unwrap();
        let compressed = zlib.finish().unwrap();
        let second = fs::read(path.join("second.dtbo")).unwrap();
        let mut table = Vec::new();
        for word in [
            0xd7b7ab1e,
            (96 + second.len() + compressed.len()) as u32,
            32,
            32,
            2,
            32,
            2048,
            1,
            second.len() as u32,
            96,
            0,
            0,
            0,
            0,
            0,
            0,
            compressed.len() as u32,
            (96 + second.len()) as u32,
            0,
            0,
            1,
            0,
            0,
            0,
        ] {
            table.extend_from_slice(&word.to_be_bytes());
        }
        table.extend_from_slice(&second);
        table.extend_from_slice(&compressed);
        fs::write(path.join("overlays.img"), table).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(path)
            .args([
                "dtb",
                "merge",
                "bases.dtb",
                "merged-table.dtb",
                "overlays.img#1",
                "overlays.img#0",
                "--base-entry",
                "1",
            ])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        assert_eq!(fs::read(path.join("merged-table.dtb")).unwrap(), blob);
    }
}

#[cfg(feature = "dtbo")]
#[test]
fn dtb_dispatches_android_tables_and_decompiles_compressed_entries() {
    use std::io::Write;

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    fs::write(
        dir.join("sample.dts"),
        r#"/dts-v1/; / { model = "fixture"; };"#,
    )
    .unwrap();
    assert!(
        run(&["dtb", "compile", "sample.dts", "sample.dtb"])
            .status
            .success()
    );
    let plain = fs::read(dir.join("sample.dtb")).unwrap();
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    zlib.write_all(&plain).unwrap();
    let stored = zlib.finish().unwrap();
    let mut table = Vec::new();
    for word in [
        0xd7b7ab1e,
        64 + stored.len() as u32,
        32,
        32,
        1,
        32,
        2048,
        1,
        stored.len() as u32,
        64,
        1,
        0,
        1,
        0,
        0,
        0,
    ] {
        table.extend_from_slice(&word.to_be_bytes());
    }
    table.extend_from_slice(&stored);
    fs::write(dir.join("table.img"), table).unwrap();

    let info = run(&["dtb", "info", "sample.dtb"]);
    assert!(String::from_utf8_lossy(&info.stdout).contains("FDT v17"));
    for command in ["dtb", "dtbo"] {
        let info = run(&[command, "info", "table.img"]);
        assert!(String::from_utf8_lossy(&info.stdout).contains("1 entries"));
    }
    let out = run(&[
        "dtb",
        "decompile",
        "table.img",
        "decoded.dts",
        "--entry",
        "0",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        fs::read_to_string(dir.join("decoded.dts"))
            .unwrap()
            .contains("\"fixture\"")
    );
    assert!(
        run(&["dtb", "extract", "table.img", "0", "extracted.dtb"])
            .status
            .success()
    );
    assert_eq!(fs::read(dir.join("extracted.dtb")).unwrap(), plain);
    assert!(
        run(&["dtb", "extract", "table.img", "0", "raw.bin", "--raw"])
            .status
            .success()
    );
    assert_eq!(fs::read(dir.join("raw.bin")).unwrap(), stored);

    #[cfg(feature = "dump")]
    {
        let result = run(&["dump", "table.img", "dump"]);
        assert!(result.status.success(), "{result:?}");
        let output = dir.join("dump");
        assert_eq!(fs::read(output.join("dtbo.0")).unwrap(), stored);
        assert_eq!(
            fs::read(output.join("dtb/01_dtbdump_fixture.dtb")).unwrap(),
            plain
        );
        assert!(
            fs::read_to_string(output.join("dts/01_dtbdump_fixture.dts"))
                .unwrap()
                .contains("\"fixture\"")
        );
        assert!(
            fs::read_to_string(output.join("all_files.sha256"))
                .unwrap()
                .contains("  dts/01_dtbdump_fixture.dts\n")
        );
    }

    assert!(
        !run(&["dtb", "extract", "table.img", "1", "outside.dtb"])
            .status
            .success()
    );
    assert!(!dir.join("outside.dtb").exists());
}
