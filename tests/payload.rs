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
