#![cfg(any(feature = "erofs", feature = "ext4"))]

#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::{fs, process::Command};

use serde_json::{Value, json};

#[test]
#[cfg(all(feature = "erofs", unix))]
fn erofs_round_trips_selinux_bytes_on_root_files_and_symlinks() {
    round_trip("erofs", &["--lz4hc"]);
}

#[test]
#[cfg(all(feature = "ext4", unix))]
fn ext4_round_trips_selinux_bytes_on_root_files_and_symlinks() {
    round_trip("ext4", &[]);
}

#[cfg(unix)]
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

    fs::write(path.join("work/root/inherit"), b"inherited label").unwrap();
    fs::create_dir(path.join("work/root/bin")).unwrap();
    for name in ["automatic", "manual", "clear", "pcre9"] {
        fs::write(path.join("work/root/bin").join(name), b"new data").unwrap();
    }
    fs::write(
        path.join("fs_config"),
        "vendor/bin/* 0 2000 755\nvendor/bin/automatic 1000 1001 0750 capabilities=0x2\n",
    )
    .unwrap();
    fs::write(
        path.join("file_contexts"),
        "/vendor/bin/automatic -- u:object_r:exact_exec:s0\n/vendor/bin(/.*)? u:object_r:bin_file:s0\n/vendor/bin/pcre[0-9:[a-f]+ u:object_r:pcre_exec:s0\n",
    ).unwrap();
    fs::write(
        path.join("overrides.json"),
        r#"{"bin/manual":{"mode":"0710","uid":123,"gid":456,"selabel":"u:object_r:manual_exec:s0"},"bin/clear":{"selabel":""}}"#,
    ).unwrap();
    let pack = run(&[
        "pack",
        "work",
        "with-new.img",
        "--mount-point",
        "/vendor",
        "--file-contexts",
        "file_contexts",
        "--fs-config",
        "fs_config",
        "--metadata-overrides",
        "overrides.json",
    ]);
    assert!(pack.status.success(), "{pack:?}");
    let unpack = run(&["unpack", "with-new.img", "with-new"]);
    assert!(unpack.status.success(), "{unpack:?}");
    let metadata: Value =
        serde_json::from_slice(&fs::read(path.join("with-new/metadata.json")).unwrap()).unwrap();
    let entries = &metadata["entries"];
    assert_eq!(entries["app"], manifest["entries"]["app"]);
    assert_eq!(
        entries["inherit"]["xattrs"]["security.selinux"],
        manifest["entries"][""]["xattrs"]["security.selinux"],
    );
    let auto = &entries["bin/automatic"];
    assert_eq!(auto["mode"], 0o100750);
    assert_eq!(auto["uid"], 1000);
    assert_eq!(auto["gid"], 1001);
    assert_eq!(
        auto["xattrs"]["security.selinux"],
        "u:object_r:exact_exec:s0\0"
    );
    let capability = auto["xattrs"]["security.capability"]
        .as_str()
        .unwrap()
        .as_bytes();
    assert_eq!(
        capability,
        &[1, 0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    let manual = &entries["bin/manual"];
    assert_eq!(manual["mode"], 0o100710);
    assert_eq!(manual["uid"], 123);
    assert_eq!(manual["gid"], 456);
    assert_eq!(
        manual["xattrs"]["security.selinux"],
        "u:object_r:manual_exec:s0\0"
    );
    assert!(
        entries["bin/clear"]["xattrs"]
            .get("security.selinux")
            .is_none()
    );
    assert_eq!(
        entries["bin/pcre9"]["xattrs"]["security.selinux"],
        "u:object_r:pcre_exec:s0\0",
    );
}

#[test]
fn portable_workspaces_preserve_link_types_and_image_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let tools = [
        #[cfg(feature = "erofs")]
        "erofs",
        #[cfg(feature = "ext4")]
        "ext4",
    ];
    for tool in tools {
        let path = root.join(tool);
        fs::create_dir_all(path.join("work/root")).unwrap();
        let run = |args: &[&str]| {
            let output = Command::new(env!("CARGO_BIN_EXE_ait"))
                .arg(tool)
                .args(args)
                .current_dir(&path)
                .output()
                .unwrap();
            assert!(output.status.success(), "{args:?}: {output:?}");
        };
        fs::write(path.join("work/root/data"), b"contents").unwrap();
        fs::write(path.join("work/root/other"), b"contents").unwrap();
        fs::write(path.join("work/root/link"), b"data").unwrap();
        let entry = |mode| {
            serde_json::json!({
                "mode": mode, "uid": 0, "gid": 2000, "mtime": 1700000000, "mtime_nsec": 0,
                "xattrs": { "security.selinux": "u:object_r:system_file:s0\u{0}" }
            })
        };
        let manifest = serde_json::json!({
            "volume": { "block_size": 4096, "image_size": 16*1024*1024, "uuid": vec![1u8; 16] },
            "portable": true,
            "hardlinks": {"data": "data", "other": "data"},
            "entries": {
                "": entry(0o40755),
                "data": entry(0o100750),
                "other": entry(0o100750),
                "link": entry(0o120777)
            }
        });
        fs::write(
            path.join("work/metadata.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();

        run(&["pack", "work", "original.img"]);
        run(&["unpack", "original.img", "portable", "--portable"]);
        run(&["pack", "portable", "rebuilt.img"]);
        run(&["unpack", "rebuilt.img", "out", "--portable"]);
        let after: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join("out/metadata.json")).unwrap()).unwrap();
        assert_eq!(after["entries"], manifest["entries"]);
        assert_eq!(after["hardlinks"].as_object().unwrap().len(), 2);
        assert_eq!(after["hardlinks"]["data"], after["hardlinks"]["other"]);
        assert!(
            path.join("out/root/link")
                .symlink_metadata()
                .unwrap()
                .is_file()
        );
        assert_eq!(fs::read(path.join("out/root/link")).unwrap(), b"data");
    }
}
