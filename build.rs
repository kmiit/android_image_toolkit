fn main() {
    #[cfg(feature = "dtb")]
    build_dtc();
}

#[cfg(feature = "dtb")]
fn build_dtc() {
    use std::{env, fs, path::PathBuf, process::Command};

    const SOURCES: &[&str] = &[
        "checks.c",
        "data.c",
        "dtc.c",
        "flattree.c",
        "fstree.c",
        "livetree.c",
        "srcpos.c",
        "treesource.c",
        "util.c",
    ];
    const LIBFDT_SOURCES: &[&str] = &[
        "fdt.c",
        "fdt_ro.c",
        "fdt_wip.c",
        "fdt_sw.c",
        "fdt_rw.c",
        "fdt_strerror.c",
        "fdt_empty_tree.c",
        "fdt_addresses.c",
        "fdt_overlay.c",
        "fdt_check.c",
    ];
    let source = PathBuf::from("third_party/dtc");
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    println!("cargo:rerun-if-changed={}", source.display());
    assert!(
        source.join("dtc.c").is_file(),
        "DTC submodule is missing. Run git submodule update --init third_party/dtc"
    );

    let target_os = env::var("CARGO_CFG_TARGET_OS").expect("Cargo sets the target OS");
    let windows = target_os == "windows";
    let static_crt = env::var("CARGO_CFG_TARGET_FEATURE")
        .unwrap_or_default()
        .split(',')
        .any(|feature| feature == "crt-static");

    run(
        Command::new("bison")
            .arg("--defines")
            .arg("-o")
            .arg(output.join("dtc-parser.tab.c"))
            .arg(source.join("dtc-parser.y")),
        "generate DTC parser",
    );
    run(
        Command::new("flex")
            .arg("-o")
            .arg(output.join("dtc-lexer.c"))
            .arg(source.join("dtc-lexer.l")),
        "generate DTC lexer",
    );
    fs::write(
        output.join("version_gen.h"),
        "#define DTC_VERSION \"DTC 1.8.1\"\n",
    )
    .expect("write DTC version header");

    let compiler = cc::Build::new()
        .opt_level_str("s")
        .debug(false)
        .get_compiler();
    let windows_resource = windows.then(|| {
        assert!(
            !compiler.is_like_msvc(),
            "the dtb feature on Windows requires a MinGW-compatible C toolchain"
        );
        println!("cargo:rerun-if-changed=compat/dtc_windows");
        println!("cargo:rerun-if-env-changed=WINDRES");
        let compat = PathBuf::from("compat/dtc_windows");
        let native = env::var("HOST") == env::var("TARGET");
        let tool = env::var_os("WINDRES").unwrap_or_else(|| {
            if native {
                "windres".into()
            } else {
                format!(
                    "{}-w64-mingw32-windres",
                    env::var("CARGO_CFG_TARGET_ARCH").expect("target architecture")
                )
                .into()
            }
        });
        let resource = output.join("dtc-windows.o");
        run(
            Command::new(tool)
                .current_dir(&compat)
                .arg("utf8.rc")
                .arg(&resource),
            "build DTC Windows resources",
        );
        (compat.join("entry.c"), resource)
    });
    let executable = |name: &str| {
        output.join(if windows {
            format!("{name}.exe")
        } else {
            name.to_owned()
        })
    };
    let command = || {
        let mut command = compiler.to_command();
        command
            .args(["-DNO_YAML", "-D_GNU_SOURCE"])
            .arg("-I")
            .arg(&source)
            .arg("-I")
            .arg(source.join("libfdt"))
            .arg("-I")
            .arg(&output);
        if windows || (matches!(target_os.as_str(), "linux" | "android") && static_crt) {
            command.arg("-static");
        }
        match target_os.as_str() {
            "linux" | "android" | "windows" => {
                command.arg("-Wl,--gc-sections,-s");
            }
            "macos" => {
                command.arg("-Wl,-dead_strip,-x");
            }
            _ => {}
        }
        if let Some((entry, resource)) = &windows_resource {
            command.arg("-Dmain=ait_tool_main").arg(entry).arg(resource);
        }
        command
    };
    run(
        command()
            .args(SOURCES.iter().map(|file| source.join(file)))
            .arg(output.join("dtc-parser.tab.c"))
            .arg(output.join("dtc-lexer.c"))
            .arg("-o")
            .arg(executable("ait-dtc")),
        "build embedded DTC",
    );
    run(
        command()
            .arg(source.join("fdtoverlay.c"))
            .arg(source.join("util.c"))
            .args(
                LIBFDT_SOURCES
                    .iter()
                    .map(|file| source.join("libfdt").join(file)),
            )
            .arg("-o")
            .arg(executable("ait-fdtoverlay")),
        "build embedded fdtoverlay",
    );
}

#[cfg(feature = "dtb")]
fn run(command: &mut std::process::Command, action: &str) {
    let status = command
        .status()
        .unwrap_or_else(|error| panic!("{action}: {error}"));
    assert!(status.success(), "{action} failed with {status}");
}
