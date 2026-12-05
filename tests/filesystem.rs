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
    fs::write(path.join("work/root/odd [name]#*"), b"odd").unwrap();

    let entry = |mode, label| {
        json!({
            "mode": mode, "uid": 1000, "gid": 1000, "mtime": 0, "mtime_nsec": 0,
            "xattrs": {"security.selinux": label}
        })
    };
    let mut manifest = json!({
        "volume": {"block_size": 4096, "image_size": 16777216, "uuid": vec![0; 16], "name": "fixture"},
        "entries": {
            "": entry(0o40755, "u:object_r:rootfs:s0"),
            "app": entry(0o100755, "u:object_r:system_file:s0\0"),
            "hard": entry(0o100755, "u:object_r:system_file:s0\0"),
            "alias": entry(0o120777, "u:object_r:system_link:s0"),
            "odd [name]#*": entry(0o100640, "u:object_r:odd_file:s0\0")
        }
    });
    manifest["entries"]["app"]["xattrs"]["user.binary"] = json!([0, 255]);
    manifest["entries"]["app"]["xattrs"]["security.capability"] = json!([
        1, 0, 0, 3, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0
    ]);
    manifest["entries"]["hard"] = manifest["entries"]["app"].clone();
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
    let mut unpack = vec!["unpack", "built.img", "result", "--mount-point", "/vendor"];
    if tool == "erofs" {
        unpack.extend(["--threads", "2"]);
    }
    for args in [pack.as_slice(), unpack.as_slice()] {
        let output = run(args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ait"))
            .current_dir(path)
            .args(args)
            .output()
            .unwrap()
    };
    let listing = cli(&["list", "built.img"]);
    assert!(listing.status.success(), "{listing:?}");
    let paths = String::from_utf8(listing.stdout).unwrap();
    for entry in ["/alias", "/app", "/hard", "/odd [name]#*"] {
        assert!(paths.lines().any(|path| path == entry));
    }
    let extracted = cli(&["extract-file", "built.img", "/hard", "one"]);
    assert!(extracted.status.success(), "{extracted:?}");
    assert_eq!(fs::read(path.join("one")).unwrap(), data);
    for (name, output) in [
        ("/alias", "link"),
        ("/..", "unsafe"),
        ("/missing", "miss"),
        ("/app", "one"),
    ] {
        assert!(
            !cli(&["extract-file", "built.img", name, output])
                .status
                .success()
        );
        assert_eq!(path.join(output).exists(), output == "one");
    }
    assert_eq!(fs::read(path.join("one")).unwrap(), data);

    #[cfg(feature = "sparse")]
    {
        let sparse = cli(&["sparse", "from-raw", "built.img", "image.simg"]);
        assert!(sparse.status.success(), "{sparse:?}");
        let listing = cli(&["list", "image.simg"]);
        assert!(listing.status.success(), "{listing:?}");
        assert_eq!(listing.stdout, paths.as_bytes());
        let extracted = cli(&["extract-file", "image.simg", "/app", "sparse-file"]);
        assert!(extracted.status.success(), "{extracted:?}");
        assert_eq!(fs::read(path.join("sparse-file")).unwrap(), data);
    }
    let result: Value =
        serde_json::from_slice(&fs::read(path.join("result/metadata.json")).unwrap()).unwrap();
    let config_path = path.join("result/fs_config");
    let contexts_path = path.join("result/file_contexts");
    let config = fs::read_to_string(&config_path).unwrap();
    let contexts = fs::read_to_string(&contexts_path).unwrap();
    assert_eq!(
        config,
        " 1000 1000 0755\nvendor/alias 1000 1000 0777\nvendor/app 1000 1000 0755\nvendor/hard 1000 1000 0755\n"
    );
    assert!(contexts.contains("/vendor -d u:object_r:rootfs:s0\n"));
    assert!(contexts.contains("/vendor/app -- u:object_r:system_file:s0\n"));
    assert!(contexts.contains(r"/vendor/odd\x20\[name\]\x23\* -- u:object_r:odd_file:s0"));
    assert_eq!(result["mount_point"], "/vendor");
    let entries = &result["entries"];
    assert_eq!(entries[""]["selinux_without_nul"], true);
    assert_eq!(entries["app"]["mode"], 0o100000);
    assert!(entries["app"].get("uid").is_none());
    assert!(entries["app"]["xattrs"].get("security.selinux").is_none());
    assert_eq!(entries["app"]["xattrs"]["user.binary"], json!([0, 255]));
    let capability = entries["app"]["xattrs"]["security.capability"]
        .as_str()
        .unwrap();
    let raw_capability = manifest["entries"]["app"]["xattrs"]["security.capability"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_u64().unwrap() as u8)
        .collect::<Vec<_>>();
    assert_eq!(capability.as_bytes(), raw_capability);
    assert_eq!(entries["odd [name]#*"]["uid"], 1000);
    assert_eq!(entries["odd [name]#*"]["mode"], 0o100640);
    if tool == "ext4" {
        let image = fs::read(path.join("built.img")).unwrap();
        let compat = u32::from_le_bytes(image[0x45c..0x460].try_into().unwrap());
        assert_ne!(compat & 0x8, 0, "ext4 did not advertise the xattr feature");
    }
    assert_eq!(fs::read(path.join("result/root/hard")).unwrap(), data);
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        fs::metadata(path.join("result/root/app")).unwrap().ino(),
        fs::metadata(path.join("result/root/hard")).unwrap().ino()
    );
    assert_eq!(result["volume"]["name"], manifest["volume"]["name"]);

    fs::write(
        &config_path,
        config.replace("vendor/app 1000 1000 0755\n", ""),
    )
    .unwrap();
    let missing = run(&["pack", "result", "missing.img"]);
    assert!(!missing.status.success(), "{missing:?}");
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing workspace fs_config entry"));
    assert!(!path.join("missing.img").exists());

    let edited_config = config.replace("1000 1000 0755", "123 456 0710");
    let edited_contexts = contexts.replace("system_file:s0", "vendor_file:s0");
    fs::write(&config_path, &edited_config).unwrap();
    fs::write(&contexts_path, &edited_contexts).unwrap();
    let repack = run(&["pack", "result", "edited.img"]);
    assert!(repack.status.success(), "{repack:?}");
    let reextract = run(&["unpack", "edited.img", "edited", "--mount-point", "/vendor"]);
    assert!(reextract.status.success(), "{reextract:?}");
    assert_eq!(
        fs::read_to_string(path.join("edited/fs_config")).unwrap(),
        edited_config
    );
    assert_eq!(
        fs::read_to_string(path.join("edited/file_contexts")).unwrap(),
        edited_contexts
    );
    let edited: Value =
        serde_json::from_slice(&fs::read(path.join("edited/metadata.json")).unwrap()).unwrap();
    assert_eq!(edited["entries"], result["entries"]);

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
    let unpack = run(&[
        "unpack",
        "with-new.img",
        "with-new",
        "--mount-point",
        "/vendor",
    ]);
    assert!(unpack.status.success(), "{unpack:?}");
    let metadata: Value =
        serde_json::from_slice(&fs::read(path.join("with-new/metadata.json")).unwrap()).unwrap();
    let entries = &metadata["entries"];
    assert_eq!(entries["app"], result["entries"]["app"]);
    assert_eq!(entries["inherit"]["selinux_without_nul"], true);
    assert!(entries["bin/automatic"].get("xattrs").is_none());
    let config = fs::read_to_string(path.join("with-new/fs_config")).unwrap();
    assert!(config.contains("vendor/app 1000 1000 0755\n"));
    assert!(config.contains("vendor/bin/automatic 1000 1001 0750 capabilities=0x2\n"));
    assert!(config.contains("vendor/bin/manual 123 456 0710\n"));
    let contexts = fs::read_to_string(path.join("with-new/file_contexts")).unwrap();
    assert!(contexts.contains("/vendor/inherit -- u:object_r:rootfs:s0\n"));
    assert!(contexts.contains("/vendor/bin/automatic -- u:object_r:exact_exec:s0\n"));
    assert!(contexts.contains("/vendor/bin/manual -- u:object_r:manual_exec:s0\n"));
    assert!(contexts.contains("/vendor/bin/pcre9 -- u:object_r:pcre_exec:s0\n"));
    assert!(!contexts.contains("/vendor/bin/clear"));
    let repack = run(&["pack", "with-new", "with-capability.img"]);
    assert!(repack.status.success(), "{repack:?}");
    let unpack = run(&[
        "unpack",
        "with-capability.img",
        "with-capability",
        "--mount-point",
        "/vendor",
    ]);
    assert!(unpack.status.success(), "{unpack:?}");
    assert_eq!(
        fs::read_to_string(path.join("with-capability/fs_config")).unwrap(),
        config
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
        let before: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join("portable/metadata.json")).unwrap())
                .unwrap();
        assert_eq!(after["entries"], before["entries"]);
        for file in ["fs_config", "file_contexts"] {
            assert_eq!(
                fs::read(path.join("out").join(file)).unwrap(),
                fs::read(path.join("portable").join(file)).unwrap()
            );
        }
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
