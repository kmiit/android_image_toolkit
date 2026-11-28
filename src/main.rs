use clap::Parser;

#[cfg(any(feature = "avb", feature = "boot"))]
mod avb;
#[cfg(feature = "boot")]
mod boot;
#[cfg(feature = "compression")]
mod compression;
#[cfg(any(all(feature = "dtb", unix), feature = "dtbo"))]
mod dtb;
#[cfg(all(feature = "erofs", unix))]
mod erofs;
#[cfg(all(feature = "ext4", unix))]
mod ext4;
#[cfg(any(
    feature = "avb",
    feature = "boot",
    feature = "compression",
    feature = "dtb",
    feature = "sparse",
    feature = "dtbo",
    feature = "erofs",
    feature = "ext4",
    feature = "payload",
    feature = "sdat",
    feature = "super"
))]
mod files;
#[cfg(all(any(feature = "ext4", feature = "erofs"), unix))]
mod fs_workspace;
#[cfg(any(feature = "avb", feature = "boot", feature = "dtbo"))]
mod image;
#[cfg(feature = "payload")]
mod payload;
#[cfg(all(feature = "ramdisk", unix))]
mod ramdisk;
#[cfg(feature = "sdat")]
mod sdat;
#[cfg(feature = "sparse")]
mod sparse;
#[cfg(feature = "super")]
mod super_image;

#[cfg(all(feature = "ramdisk", not(unix)))]
compile_error!("The ramdisk feature requires a Unix host for symlinks and file metadata");
#[cfg(all(feature = "erofs", not(unix)))]
compile_error!("The erofs feature requires a Unix host for symlinks and file metadata");
#[cfg(all(feature = "ext4", not(unix)))]
compile_error!("The ext4 feature requires a Unix host for symlinks and file metadata");

#[derive(Parser)]
#[command(version, about = "Android image tools", arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    tool: Tool,
}

#[derive(clap::Subcommand)]
enum Tool {
    /// List the tools compiled into this binary
    Tools,
    #[cfg(feature = "boot")]
    /// Inspect, unpack, or repack Android boot images
    Boot(boot::Args),
    #[cfg(all(feature = "ramdisk", unix))]
    /// Inspect, unpack, or pack Android ramdisk archives
    Ramdisk(ramdisk::Args),
    #[cfg(feature = "compression")]
    /// Compress or decompress Android image payloads
    Compression(compression::Args),
    #[cfg(any(all(feature = "dtb", unix), feature = "dtbo"))]
    #[cfg_attr(feature = "dtbo", command(visible_alias = "dtbo"))]
    /// Work with device trees and Android DT tables
    Dtb(dtb::Args),
    #[cfg(feature = "sparse")]
    /// Inspect or convert Android sparse images
    Sparse(sparse::Args),
    #[cfg(feature = "avb")]
    /// Inspect, extract, strip, or add Android Verified Boot footers
    Avb(avb::Args),
    #[cfg(feature = "payload")]
    /// Inspect and extract Android OTA payloads
    Payload(payload::Args),
    #[cfg(feature = "super")]
    /// Inspect and extract Android dynamic partition images
    Super(super_image::Args),
    #[cfg(feature = "sdat")]
    /// Extract raw images from full block-based OTA data
    Sdat(sdat::Args),
    #[cfg(all(feature = "erofs", unix))]
    /// Unpack and pack EROFS filesystem images
    Erofs(erofs::Args),
    #[cfg(all(feature = "ext4", unix))]
    /// Unpack and pack ext4 filesystem images
    Ext4(ext4::Args),
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ait: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<()> {
    match Cli::parse().tool {
        Tool::Tools => {
            let command = <Cli as clap::CommandFactory>::command();
            for tool in command
                .get_subcommands()
                .filter(|c| !matches!(c.get_name(), "tools" | "help"))
            {
                println!("{}", tool.get_name());
            }
            Ok(())
        }
        #[cfg(feature = "boot")]
        Tool::Boot(args) => boot::run(args),
        #[cfg(all(feature = "ramdisk", unix))]
        Tool::Ramdisk(args) => ramdisk::run(args),
        #[cfg(feature = "compression")]
        Tool::Compression(args) => compression::run(args),
        #[cfg(any(all(feature = "dtb", unix), feature = "dtbo"))]
        Tool::Dtb(args) => dtb::run(args),
        #[cfg(feature = "sparse")]
        Tool::Sparse(args) => sparse::run(args),
        #[cfg(feature = "avb")]
        Tool::Avb(args) => avb::run(args),
        #[cfg(feature = "payload")]
        Tool::Payload(args) => payload::run(args),
        #[cfg(feature = "super")]
        Tool::Super(args) => super_image::run(args),
        #[cfg(feature = "sdat")]
        Tool::Sdat(args) => sdat::run(args),
        #[cfg(all(feature = "erofs", unix))]
        Tool::Erofs(args) => erofs::run(args),
        #[cfg(all(feature = "ext4", unix))]
        Tool::Ext4(args) => ext4::run(args),
    }
}
