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

    assert_eq!(
        env::var("CARGO_CFG_TARGET_FAMILY").as_deref(),
        Ok("unix"),
        "the dtb feature requires a Unix target"
    );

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

    let compiler = cc::Build::new().opt_level(2).debug(false).get_compiler();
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
        command
    };
    run(
        command()
            .args(SOURCES.iter().map(|file| source.join(file)))
            .arg(output.join("dtc-parser.tab.c"))
            .arg(output.join("dtc-lexer.c"))
            .arg("-o")
            .arg(output.join("ait-dtc")),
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
            .arg(output.join("ait-fdtoverlay")),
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
