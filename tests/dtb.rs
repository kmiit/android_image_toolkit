#![cfg(all(feature = "dtb", unix))]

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
fn dtb_applies_symbol_fixups_and_preserves_the_base_header() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    fs::write(
        path.join("base.dts"),
        r#"/dts-v1/;
/memreserve/ 0x10000 0x100;
/ {
    device: peripheral { status = "disabled"; };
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
    assert_eq!(
        device
            .property("child-ref")
            .unwrap()
            .value_as::<u32>()
            .unwrap(),
        phandle
    );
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
    assert!(
        !run(&["dtb", "extract", "table.img", "1", "outside.dtb"])
            .status
            .success()
    );
    assert!(!dir.join("outside.dtb").exists());
}
