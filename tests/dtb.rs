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
