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
    let listed = run(root, &["list", "ota.zip"]);
    assert!(listed.status.success(), "{listed:?}");
    let listed = String::from_utf8(listed.stdout).unwrap();
    assert!(listed.lines().any(|line| line == "system:/etc/build.prop"));
    assert!(!listed.contains("vendor:"));
    succeeds(
        root,
        &[
            "extract-file",
            "payload.bin",
            "system:/etc/build.prop",
            "one.prop",
        ],
    );
    succeeds(
        root,
        &[
            "extract-file",
            "ota.zip",
            "/etc/build.prop",
            "from-zip.prop",
            "-p",
            "system",
        ],
    );
    for name in ["one.prop", "from-zip.prop"] {
        assert_eq!(fs::read(root.join(name)).unwrap(), b"ro.test=image\n");
    }
    succeeds(
        root,
        &[
            "payload",
            "pack",
            "incremental.bin",
            "-p",
            "system=system.img",
            "--source-dir",
            ".",
        ],
    );
    let missing_source = run(root, &["list", "incremental.bin"]);
    assert!(!missing_source.status.success());
    succeeds(
        root,
        &[
            "extract-file",
            "incremental.bin",
            "system:/etc/build.prop",
            "delta.prop",
            "--source-dir",
            ".",
        ],
    );
    assert_eq!(
        fs::read(root.join("delta.prop")).unwrap(),
        b"ro.test=image\n"
    );
    let ambiguous = run(
        root,
        &[
            "extract-file",
            "payload.bin",
            "/etc/build.prop",
            "ambiguous",
        ],
    );
    assert!(!ambiguous.status.success() && !root.join("ambiguous").exists());

    #[cfg(feature = "super")]
    for (variant, extra) in [("raw", vec![]), ("sparse", vec!["--sparse"])] {
        let name = format!("{variant}-super.img");
        let mut pack = vec![
            "super",
            "pack",
            &name,
            "--device-size",
            "33554432",
            "-p",
            "system_a=system.img",
            "-p",
            "vendor_a=vendor.img",
        ];
        pack.extend(extra);
        succeeds(root, &pack);
        let listed = run(root, &["list", &name, "--slot", "1", "-p", "system_a"]);
        assert!(listed.status.success(), "{listed:?}");
        assert!(
            String::from_utf8(listed.stdout)
                .unwrap()
                .lines()
                .any(|line| line == "system_a:/etc/build.prop")
        );
        let output = format!("{variant}.prop");
        succeeds(
            root,
            &["extract-file", &name, "system_a:/etc/build.prop", &output],
        );
        assert_eq!(fs::read(root.join(output)).unwrap(), b"ro.test=image\n");
    }
    let dumped = run(
        root,
        &["dump", "ota.zip", "out", "--threads", "2", "--portable"],
    );
    assert!(dumped.status.success(), "{dumped:?}");
    let progress = String::from_utf8_lossy(&dumped.stderr);
    assert!(progress.lines().any(|line| {
        line.contains("system.img") && line.contains("Writing filesystem metadata finished")
    }));
    assert!(progress.contains("Calculating SHA-256 finished"));
    assert!(progress.contains("Writing file manifests finished"));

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
    let work = root.join("out/payload.bin.dump/system");
    assert_eq!(
        fs::read(work.join("etc/build.prop")).unwrap(),
        b"ro.test=image\n"
    );
    assert!(!work.join("root").exists());
    assert!(work.join(".ait-metadata/fs_config").is_file());
    assert!(work.join(".ait-metadata/file_contexts").is_file());
    let list = fs::read_to_string(root.join("out/all_files.txt")).unwrap();
    assert!(
        list.lines()
            .any(|line| line == "payload.bin.dump/system/etc/build.prop")
    );
    succeeds(
        root,
        &["ext4", "pack", "out/payload.bin.dump/system", "rebuilt.img"],
    );
    succeeds(root, &["ext4", "unpack", "rebuilt.img", "rebuilt"]);
    assert_eq!(
        fs::read(root.join("rebuilt/root/etc/build.prop")).unwrap(),
        b"ro.test=image\n"
    );
    assert!(!root.join("rebuilt/root/.ait-metadata").exists());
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
fn odin_tar_validates_its_md5_trailer_before_publishing() {
    use md5::{Digest, Md5};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let data = b"Odin partition contents";
    let mut archive = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_ustar();
    header.set_mode(0o640);
    header.set_size(data.len() as u64);
    archive
        .append_data(&mut header, "images/system.img", &data[..])
        .unwrap();
    let mut archive = archive.into_inner().unwrap();
    let checksum = Md5::digest(&archive);
    for byte in checksum {
        write!(archive, "{byte:02x}").unwrap();
    }
    fs::write(root.join("short.tar.md5"), &archive).unwrap();
    succeeds(root, &["unpack", "short.tar.md5", "short"]);
    writeln!(archive, " *firmware.tar").unwrap();
    fs::write(root.join("firmware.tar.md5"), &archive).unwrap();
    succeeds(root, &["unpack", "firmware.tar.md5", "unpacked"]);
    succeeds(root, &["dump", "firmware.tar.md5", "dumped"]);
    for output in ["short", "unpacked", "dumped"] {
        assert_eq!(
            fs::read(root.join(output).join("images/system.img")).unwrap(),
            data
        );
    }

    archive[512] ^= 1;
    fs::write(root.join("bad.tar.md5"), &archive).unwrap();
    for command in ["unpack", "dump"] {
        let invalid = run(root, &[command, "bad.tar.md5", "invalid"]);
        assert!(!invalid.status.success(), "{invalid:?}");
        assert!(
            String::from_utf8_lossy(&invalid.stderr).contains("Odin TAR MD5 checksum mismatch")
        );
        assert!(!root.join("invalid").exists());
    }
}

#[test]
fn zstd_archive_and_nested_stream_validate_their_frames() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let data = b"Zstd partition image".repeat(8192);
    fs::write(root.join("system.img"), &data).unwrap();
    succeeds(
        root,
        &[
            "compression",
            "compress",
            "system.img",
            "system.img.zst",
            "--format",
            "zstd",
        ],
    );
    succeeds(
        root,
        &["compression", "decompress", "system.img.zst", "system.raw"],
    );
    assert_eq!(fs::read(root.join("system.raw")).unwrap(), data);

    let archive = File::create(root.join("firmware.tar.zst")).unwrap();
    let mut encoder = zstd::stream::write::Encoder::new(archive, 3).unwrap();
    encoder.include_checksum(true).unwrap();
    let mut archive = tar::Builder::new(encoder);
    archive
        .append_path_with_name(root.join("system.img.zst"), "system.img.zst")
        .unwrap();
    archive.into_inner().unwrap().finish().unwrap();
    succeeds(root, &["unpack", "firmware.tar.zst", "unpacked"]);
    assert!(root.join("unpacked/system.img.zst").is_file());
    succeeds(root, &["dump", "firmware.tar.zst", "dumped"]);
    assert_eq!(
        fs::read(root.join("dumped/system.img.zst.dump/system.img")).unwrap(),
        data
    );

    let mut data = fs::read(root.join("firmware.tar.zst")).unwrap();
    *data.last_mut().unwrap() ^= 1;
    fs::write(root.join("bad.tar.zst"), data).unwrap();
    let invalid = run(root, &["unpack", "bad.tar.zst", "invalid"]);
    assert!(!invalid.status.success(), "{invalid:?}");
    assert!(!root.join("invalid").exists());
}

#[cfg(feature = "archive-7z")]
#[test]
fn extracts_solid_7z_archives_and_cleans_up_on_corruption() {
    // Produced by 7-Zip with solid compression and timestamps disabled.
    let hex = concat!(
        "377abcaf271c000496ca58648c0000000000000021000000000000004970",
        "5a2301001c6669727374207061796c6f61640a7365636f6e64207061796c",
        "6f61640a000000813307ae0fd01dd27c9f3f47412d1ea0d6330832efcc99",
        "6f2de4ca84aea5b4800e1f08c06c30f1153b63a2d630234633b8e99e54fa",
        "71eb3b6dc269fbc2be9aac44e427eb5e37a1ec4c949ba9406fbed528cfd5",
        "28a720e466bf3dd51e8f4faef44852b322cf757cdf0017062101096b0007",
        "0b01000123030101055d001000000c809a0a01bd9a10420000",
    );
    let mut archive: Vec<_> = hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("package.7z"), &archive).unwrap();
    succeeds(root, &["unpack", "package.7z", "unpacked"]);
    zip(&root.join("firmware.zip"), &[("package.7z", &archive)]);
    succeeds(root, &["dump", "firmware.zip", "dumped"]);
    for directory in ["unpacked", "dumped/package.7z.dump"] {
        let directory = root.join(directory);
        assert_eq!(
            fs::read(directory.join("images/system.img")).unwrap(),
            b"first payload\n"
        );
        assert_eq!(
            fs::read(directory.join("images/vendor.img")).unwrap(),
            b"second payload\n"
        );
    }

    archive[44] ^= 1;
    fs::write(root.join("bad.7z"), archive).unwrap();
    let invalid = run(root, &["unpack", "bad.7z", "invalid"]);
    assert!(!invalid.status.success(), "{invalid:?}");
    assert!(!root.join("invalid").exists());
}

#[cfg(all(feature = "boot", feature = "dtb"))]
#[test]
fn dump_exports_device_trees_inside_the_kernel_segment() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(
        root.join("board.dts"),
        r#"/dts-v1/; / { model = "board"; };"#,
    )
    .unwrap();
    succeeds(root, &["dtb", "compile", "board.dts", "board.dtb"]);
    let tree = fs::read(root.join("board.dtb")).unwrap();

    let mut kernel = vec![0x5a; 65535];
    kernel[..8].copy_from_slice(&[0xd0, 0x0d, 0xfe, 0xed, 0xff, 0xff, 0xff, 0xff]);
    kernel.extend_from_slice(&tree);
    kernel.extend_from_slice(&[0; 7]);
    kernel.extend_from_slice(&tree);
    kernel.extend_from_slice(&[0; 16384]);
    let mut boot = vec![0; 4096];
    boot[..8].copy_from_slice(b"ANDROID!");
    boot[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
    boot[20..24].copy_from_slice(&1580u32.to_le_bytes());
    boot[40..44].copy_from_slice(&3u32.to_le_bytes());
    boot.extend_from_slice(&kernel);
    fs::write(root.join("boot.img"), boot).unwrap();
    succeeds(root, &["dump", "boot.img", "out"]);

    assert_eq!(fs::read(root.join("out/kernel")).unwrap(), kernel);
    let matches = root.join("out/kernel.dump");
    for name in ["01_dtbdump_board", "02_dtbdump_board"] {
        assert_eq!(
            fs::read(matches.join(format!("dtb/{name}.dtb"))).unwrap(),
            tree
        );
        assert!(
            fs::read_to_string(matches.join(format!("dts/{name}.dts")))
                .unwrap()
                .contains("model")
        );
    }
    assert_eq!(fs::read_dir(matches.join("dtb")).unwrap().count(), 2);
}

#[test]
fn dump_lists_files_and_writes_sha256sums_in_path_order() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    zip(
        &root.join("files.zip"),
        &[("z", b"abc"), ("sub/a file", b"a")],
    );
    succeeds(root, &["dump", "files.zip", "out", "--threads", "4"]);
    succeeds(root, &["dump", "files.zip", "serial", "--threads", "1"]);
    for manifest in ["all_files.txt", "all_files.sha256"] {
        assert_eq!(
            fs::read(root.join("out").join(manifest)).unwrap(),
            fs::read(root.join("serial").join(manifest)).unwrap()
        );
    }
    assert_eq!(
        fs::read_to_string(root.join("out/all_files.txt")).unwrap(),
        "sub/a file\nz\n"
    );
    assert_eq!(
        fs::read_to_string(root.join("out/all_files.sha256")).unwrap(),
        concat!(
            "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb  sub/a file\n",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  z\n",
        ),
    );
}

#[test]
fn dump_preserves_existing_manifests_in_the_input() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir_all(root.join("input/.ait-manifests")).unwrap();
    fs::write(root.join("input/all_files.txt"), b"original\n").unwrap();
    fs::write(root.join("input/.ait-manifests/kept"), b"old data").unwrap();
    succeeds(root, &["dump", "input", "out"]);
    assert_eq!(
        fs::read(root.join("out/all_files.txt")).unwrap(),
        b"original\n"
    );
    let manifests = root.join("out/.ait-manifests.1");
    assert_eq!(
        fs::read_to_string(manifests.join("all_files.txt")).unwrap(),
        ".ait-manifests/kept\nall_files.txt\n",
    );
    let sums = fs::read_to_string(manifests.join("all_files.sha256")).unwrap();
    assert_eq!(sums.lines().count(), 2);
    assert!(sums.ends_with("  all_files.txt\n"));
}

#[cfg(feature = "boot")]
#[test]
fn dump_walks_a_directory_of_images_with_an_output_inside_it() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir_all(root.join("firmware/images")).unwrap();
    fs::create_dir(root.join("firmware/images/recovery")).unwrap();
    fs::write(root.join("firmware/images/recovery/original"), b"kept").unwrap();
    fs::write(root.join("firmware/images/recovery.1"), b"kept too").unwrap();
    fs::write(root.join("firmware/flash.sh"), b"script\n").unwrap();
    fs::write(root.join("firmware/images/unknown.img"), b"unknown").unwrap();
    let mut image = vec![0; 4096];
    image[..8].copy_from_slice(b"ANDROID!");
    image[20..24].copy_from_slice(&1580u32.to_le_bytes());
    image[40..44].copy_from_slice(&3u32.to_le_bytes());
    for name in ["boot.img", "images/recovery.img"] {
        fs::write(root.join("firmware").join(name), &image).unwrap();
    }
    succeeds(root, &["dump", "firmware", "firmware/images/out"]);
    let result = root.join("firmware/images/out");
    assert!(result.join("boot/header.bin").is_file());
    assert!(result.join("images/recovery.2/header.bin").is_file());
    assert_eq!(
        fs::read(result.join("images/recovery/original")).unwrap(),
        b"kept"
    );
    assert_eq!(
        fs::read(result.join("images/recovery.1")).unwrap(),
        b"kept too"
    );
    assert_eq!(
        fs::read(result.join("images/unknown.img")).unwrap(),
        b"unknown"
    );
    assert_eq!(fs::read(result.join("flash.sh")).unwrap(), b"script\n");
    assert!(!result.join("images/out").exists());
    let list = fs::read_to_string(result.join("all_files.txt")).unwrap();
    assert!(
        list.lines()
            .any(|line| line == "images/recovery.2/header.bin")
    );
    assert!(result.join("all_files.sha256").is_file());
}

#[cfg(all(unix, feature = "ramdisk"))]
#[test]
fn dump_lists_native_symlinks_and_escapes_manifest_paths() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("tree")).unwrap();
    std::os::unix::fs::symlink("missing", root.join("tree/link")).unwrap();
    fs::write(root.join("tree/odd\\name\nline\rstop"), b"a").unwrap();
    succeeds(
        root,
        &[
            "ramdisk",
            "pack",
            "tree",
            "ramdisk.cpio",
            "--tree",
            "--format",
            "raw",
        ],
    );
    succeeds(root, &["dump", "ramdisk.cpio", "out"]);
    let list = fs::read_to_string(root.join("out/.ait-metadata/all_files.txt")).unwrap();
    assert!(list.contains("link\n"));
    assert!(list.contains("\\odd\\\\name\\nline\\rstop\n"));
    let sums = fs::read_to_string(root.join("out/.ait-metadata/all_files.sha256")).unwrap();
    assert!(!sums.contains("link"));
    assert!(sums.contains("\\ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb  odd\\\\name\\nline\\rstop\n"));
    succeeds(root, &["ramdisk", "pack", "out", "rebuilt.cpio"]);
    succeeds(root, &["ramdisk", "unpack", "rebuilt.cpio", "rebuilt"]);
    assert_eq!(
        fs::read_link(root.join("rebuilt/root/link")).unwrap(),
        Path::new("missing")
    );
    assert!(!root.join("rebuilt/root/.ait-metadata").exists());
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
    #[cfg(feature = "boot")]
    {
        let mut boot = vec![0; 4096];
        boot[..8].copy_from_slice(b"ANDROID!");
        boot[20..24].copy_from_slice(&1580u32.to_le_bytes());
        boot[40..44].copy_from_slice(&3u32.to_le_bytes());
        let mut header = tar::Header::new_gnu();
        header.set_size(boot.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, "images/boot.img", &boot[..])
            .unwrap();
    }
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
    fs::copy(root.join("firmware.tar.gz"), root.join("firmware.tgz")).unwrap();
    succeeds(root, &["unpack", "firmware.tgz", "package"]);
    succeeds(root, &["dump", "firmware.tgz", "out"]);
    succeeds(root, &["dump", "firmware.tar.gz", "out-long"]);
    for (name, bytes) in [
        ("readme", &b"data"[..]),
        ("link", b"readme"),
        ("hardlink", b"data"),
    ] {
        for out in ["package", "out", "out-long"] {
            assert_eq!(
                fs::read(root.join(out).join("images").join(name)).unwrap(),
                bytes
            );
            assert!(!root.join(out).join("firmware.tar").exists());
        }
    }
    #[cfg(feature = "boot")]
    {
        assert!(root.join("out/images/boot/header.bin").is_file());
        assert!(!root.join("package/images/boot").exists());
    }
    assert!(root.join("out/all_files.sha256").is_file());

    let mut corrupt = fs::read(root.join("firmware.tgz")).unwrap();
    let crc = corrupt.len() - 8;
    corrupt[crc] ^= 1;
    fs::write(root.join("corrupt.tgz"), corrupt).unwrap();
    assert!(
        !run(root, &["unpack", "corrupt.tgz", "broken"])
            .status
            .success()
    );
    assert!(!root.join("broken").exists());
}

#[cfg(all(feature = "boot", feature = "ramdisk"))]
#[test]
fn dump_unpacks_boot_ramdisk_and_preserves_compression_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir_all(root.join("tree/.ait-metadata.1")).unwrap();
    fs::write(root.join("tree/.ait-metadata.1/metadata.json"), b"original").unwrap();
    fs::write(root.join("tree/metadata.json"), b"another original").unwrap();
    fs::write(root.join("tree/init.rc"), b"on boot\n").unwrap();
    succeeds(root, &["ramdisk", "pack", "tree", "ramdisk.gz", "--tree"]);
    succeeds(
        root,
        &["boot", "create-init-boot", "ramdisk.gz", "init_boot.img"],
    );
    succeeds(root, &["dump", "init_boot.img", "out"]);
    assert_eq!(
        fs::read(root.join("out/ramdisk.dump/init.rc")).unwrap(),
        b"on boot\n"
    );
    assert!(!root.join("out/ramdisk.dump/root").exists());
    assert!(
        fs::read_to_string(root.join("out/ramdisk.dump/.ait-metadata.2/metadata.json"))
            .unwrap()
            .contains("\"format\": \"gzip\"")
    );
    succeeds(root, &["ramdisk", "pack", "out/ramdisk.dump", "rebuilt.gz"]);
    succeeds(root, &["ramdisk", "unpack", "rebuilt.gz", "rebuilt"]);
    assert_eq!(
        fs::read(root.join("rebuilt/root/.ait-metadata.1/metadata.json")).unwrap(),
        b"original"
    );
    assert_eq!(
        fs::read(root.join("rebuilt/root/metadata.json")).unwrap(),
        b"another original"
    );
    assert!(!root.join("rebuilt/root/.ait-metadata.2").exists());
}
