#![cfg(all(any(feature = "erofs", feature = "ext4"), unix))]

use std::{fs, os::unix::fs::symlink, process::Command};

use serde_json::{Value, json};

#[test]
#[cfg(feature = "erofs")]
fn erofs_round_trips_selinux_bytes_on_root_files_and_symlinks() {
    round_trip("erofs", &["--lz4hc"]);
}

#[test]
#[cfg(feature = "ext4")]
fn ext4_round_trips_selinux_bytes_on_root_files_and_symlinks() {
    round_trip("ext4", &[]);
}

fn round_trip(tool: &str, pack_args: &[&str]) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    fs::create_dir_all(path.join("work/root")).unwrap();
    let mut data = vec![b'A'; 300_000];
    data.resize(500_000, 0);
    fs::write(path.join("work/root/app"), &data).unwrap();
    fs::hard_link(path.join("work/root/app"), path.join("work/root/hard")).unwrap();
    symlink("app", path.join("work/root/alias")).unwrap();

    let entry = |mode, label| {
        json!({
            "mode": mode, "uid": 1000, "gid": 1000, "mtime": 0, "mtime_nsec": 0,
            "xattrs": {"security.selinux": label}
        })
    };
    let manifest = json!({
        "volume": {"block_size": 4096, "image_size": 16777216, "uuid": vec![0; 16], "name": "fixture"},
        "entries": {
            "": entry(0o40755, "u:object_r:rootfs:s0"),
            "app": entry(0o100755, "u:object_r:system_file:s0\0"),
            "hard": entry(0o100755, "u:object_r:system_file:s0\0"),
            "alias": entry(0o120777, "u:object_r:system_link:s0")
        }
    });
    fs::write(
        path.join("work/metadata.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(path)
            .arg(tool)
            .args(args)
            .output()
            .unwrap()
    };
    let pack = [&["pack", "work", "built.img"], pack_args].concat();
    for args in [pack.as_slice(), &["unpack", "built.img", "result"]] {
        let output = run(args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let result: Value =
        serde_json::from_slice(&fs::read(path.join("result/metadata.json")).unwrap()).unwrap();
    assert_eq!(result["entries"], manifest["entries"]);
    if tool == "ext4" {
        let image = fs::read(path.join("built.img")).unwrap();
        let compat = u32::from_le_bytes(image[0x45c..0x460].try_into().unwrap());
        assert_ne!(compat & 0x8, 0, "ext4 did not advertise the xattr feature");
    }
    assert_eq!(fs::read(path.join("result/root/hard")).unwrap(), data);
    assert_eq!(result["volume"]["name"], manifest["volume"]["name"]);

    fs::write(path.join("work/root/unlabelled"), b"missing metadata").unwrap();
    assert!(
        !run(&["pack", "work", "must-not-exist.img"])
            .status
            .success()
    );
    assert!(!path.join("must-not-exist.img").exists());
}
