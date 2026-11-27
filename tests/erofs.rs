#![cfg(all(feature = "erofs", unix))]

use std::{fs, os::unix::fs::symlink, process::Command};

use serde_json::{Value, json};

#[test]
fn erofs_round_trips_selinux_bytes_on_root_files_and_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    fs::create_dir_all(path.join("work/root")).unwrap();
    fs::write(path.join("work/root/app"), vec![b'A'; 80_000]).unwrap();
    fs::hard_link(path.join("work/root/app"), path.join("work/root/hard")).unwrap();
    symlink("app", path.join("work/root/alias")).unwrap();

    let entry = |mode, label| {
        json!({
            "mode": mode, "uid": 1000, "gid": 1000, "mtime": 0, "mtime_nsec": 0,
            "xattrs": {"security.selinux": label}
        })
    };
    let manifest = json!({
        "volume": {"block_size": 4096, "image_size": 0, "uuid": vec![0; 16], "name": "fixture"},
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
            .arg("erofs")
            .args(args)
            .output()
            .unwrap()
    };
    for args in [
        ["pack", "work", "built.img", "--lz4hc"].as_slice(),
        ["unpack", "built.img", "result"].as_slice(),
    ] {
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
    assert_eq!(result["volume"]["name"], manifest["volume"]["name"]);

    fs::write(path.join("work/root/unlabelled"), b"missing metadata").unwrap();
    assert!(
        !run(&["pack", "work", "must-not-exist.img"])
            .status
            .success()
    );
    assert!(!path.join("must-not-exist.img").exists());
}
