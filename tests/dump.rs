#![cfg(feature = "dump")]

use std::{
    fs::{self, File},
    io::Write,
    path::Path,
    process::{Command, Output},
};

use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ait"))
        .current_dir(root)
        .args(args)
        .output()
        .unwrap()
}

fn succeeds(root: &Path, args: &[&str]) {
    let result = run(root, args);
    assert!(result.status.success(), "{args:?}: {result:?}");
}

fn zip(path: &Path, entries: &[(&str, &[u8])]) {
    let mut zip = ZipWriter::new(File::create(path).unwrap());
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (path, contents) in entries {
        zip.start_file(*path, options).unwrap();
        zip.write_all(contents).unwrap();
    }
    zip.finish().unwrap();
}

#[cfg(all(feature = "payload-pack", feature = "ext4"))]
#[test]
fn dump_extracts_all_partitions_and_files_from_deflated_ota() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir_all(root.join("work/root/etc")).unwrap();
    fs::write(root.join("work/root/etc/build.prop"), b"ro.test=image\n").unwrap();
    fs::write(
        root.join("work/metadata.json"),
        r#"{"volume":{"block_size":4096,"image_size":16777216,"uuid":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},"entries":{"":{"mode":16877,"uid":0,"gid":0,"mtime":0,"mtime_nsec":0}}}"#,
    ).unwrap();
    succeeds(root, &["ext4", "pack", "work", "system.img"]);
    let vendor = vec![0x44; 4096];
    fs::write(root.join("vendor.img"), &vendor).unwrap();
    succeeds(
        root,
        &[
            "payload",
            "pack",
            "payload.bin",
            "-p",
            "system=system.img",
            "-p",
            "vendor=vendor.img",
        ],
    );
    let payload = fs::read(root.join("payload.bin")).unwrap();
    zip(&root.join("app.apk"), &[("classes.dex", b"app contents")]);
    let apk = fs::read(root.join("app.apk")).unwrap();
    zip(
        &root.join("ota.zip"),
        &[
            ("payload.bin", &payload),
            ("META-INF/metadata", b"info"),
            ("app.apk", &apk),
        ],
    );
    succeeds(
        root,
        &["dump", "ota.zip", "out", "--threads", "2", "--portable"],
    );

    assert_eq!(fs::read(root.join("out/payload.bin")).unwrap(), payload);
    assert_eq!(
        fs::read(root.join("out/META-INF/metadata")).unwrap(),
        b"info"
    );
    assert_eq!(fs::read(root.join("out/app.apk")).unwrap(), apk);
    assert!(!root.join("out/app.apk.dump").exists());
    assert_eq!(
        fs::read(root.join("out/payload.bin.dump/vendor.img")).unwrap(),
        vendor
    );
    let work = root.join("out/payload.bin.dump/system.img.dump");
    assert_eq!(
        fs::read(work.join("root/etc/build.prop")).unwrap(),
        b"ro.test=image\n"
    );
    assert!(work.join("fs_config").is_file());
}

#[test]
fn dump_rejects_escaping_zip_entries_and_cleans_up() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    zip(
        &root.join("bad.zip"),
        &[("good.bin", b"ok"), ("../outside", b"no")],
    );
    let result = run(root, &["dump", "bad.zip", "out"]);
    assert!(!result.status.success(), "{result:?}");
    assert!(!root.join("out").exists());
    assert!(!root.join("outside").exists());
}

#[test]
fn dump_recursively_extracts_compressed_tar_with_links() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut tar = tar::Builder::new(File::create(root.join("firmware.tar")).unwrap());
    let mut file = tar::Header::new_gnu();
    file.set_mode(0o644);
    file.set_size(4);
    tar.append_data(&mut file, "images/readme", &b"data"[..])
        .unwrap();
    let mut link = tar::Header::new_gnu();
    link.set_size(0);
    link.set_entry_type(tar::EntryType::Symlink);
    tar.append_link(&mut link, "images/link", "readme").unwrap();
    let mut link = tar::Header::new_gnu();
    link.set_size(0);
    link.set_entry_type(tar::EntryType::Link);
    tar.append_link(&mut link, "images/hardlink", "images/readme")
        .unwrap();
    tar.finish().unwrap();
    succeeds(
        root,
        &[
            "compression",
            "compress",
            "firmware.tar",
            "firmware.tar.gz",
            "--format",
            "gzip",
        ],
    );
    succeeds(root, &["dump", "firmware.tar.gz", "out"]);
    for (name, bytes) in [
        ("readme", &b"data"[..]),
        ("link", b"readme"),
        ("hardlink", b"data"),
    ] {
        assert_eq!(
            fs::read(root.join("out/firmware.tar.dump/images").join(name)).unwrap(),
            bytes
        );
    }
}

#[cfg(all(feature = "boot", feature = "ramdisk"))]
#[test]
fn dump_unpacks_boot_ramdisk_and_preserves_compression_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("tree")).unwrap();
    fs::write(root.join("tree/init.rc"), b"on boot\n").unwrap();
    succeeds(root, &["ramdisk", "pack", "tree", "ramdisk.gz", "--tree"]);
    succeeds(
        root,
        &["boot", "create-init-boot", "ramdisk.gz", "init_boot.img"],
    );
    succeeds(root, &["dump", "init_boot.img", "out"]);
    assert_eq!(
        fs::read(root.join("out/ramdisk.dump/root/init.rc")).unwrap(),
        b"on boot\n"
    );
    assert!(
        fs::read_to_string(root.join("out/ramdisk.dump/metadata.json"))
            .unwrap()
            .contains("\"format\": \"gzip\"")
    );
}
