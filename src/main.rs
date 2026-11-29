use clap::Parser;

#[cfg(any(feature = "avb", feature = "boot"))]
mod avb;
#[cfg(any(feature = "avb", feature = "boot", feature = "dtb"))]
mod avb_footer;
#[cfg(feature = "boot")]
mod boot;
#[cfg(feature = "compression")]
mod compression;
#[cfg(any(feature = "dtb", feature = "dtbo"))]
mod dtb;
#[cfg(feature = "dump")]
mod dump;
#[cfg(feature = "erofs")]
mod erofs;
#[cfg(feature = "ext4")]
mod ext4;
#[cfg(any(
    feature = "avb",
    feature = "boot",
    feature = "compression",
    feature = "dtb",
    feature = "dump",
    feature = "sparse",
    feature = "dtbo",
    feature = "erofs",
    feature = "ext4",
    feature = "payload",
    feature = "sdat",
    feature = "super"
))]
mod files;
#[cfg(any(feature = "ext4", feature = "erofs"))]
mod fs_workspace;
#[cfg(any(feature = "avb", feature = "boot", feature = "dtbo"))]
mod image;
#[cfg(any(feature = "ext4", feature = "erofs", feature = "ramdisk"))]
mod metadata_policy;
#[cfg(feature = "payload")]
mod payload;
#[cfg(feature = "ramdisk")]
mod ramdisk;
#[cfg(feature = "sdat")]
mod sdat;
#[cfg(feature = "sparse")]
mod sparse;
#[cfg(feature = "super")]
mod super_image;

#[cfg(any(feature = "ext4", feature = "erofs", feature = "ramdisk"))]
mod workspace_host;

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
    #[cfg(feature = "dump")]
    /// Automatically extract firmware and its nested images
    Dump(dump::Args),
    #[cfg(feature = "boot")]
    /// Inspect, unpack, or repack Android boot images
    Boot(boot::Args),
    #[cfg(feature = "ramdisk")]
    /// Inspect, unpack, or pack Android ramdisk archives
    Ramdisk(ramdisk::Args),
    #[cfg(feature = "compression")]
    /// Compress or decompress Android image payloads
    Compression(compression::Args),
    #[cfg(any(feature = "dtb", feature = "dtbo"))]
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
    #[cfg(feature = "erofs")]
    /// Unpack and pack EROFS filesystem images
    Erofs(erofs::Args),
    #[cfg(feature = "ext4")]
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
        #[cfg(feature = "dump")]
        Tool::Dump(args) => args.run(),
        #[cfg(feature = "boot")]
        Tool::Boot(args) => boot::run(args),
        #[cfg(feature = "ramdisk")]
        Tool::Ramdisk(args) => ramdisk::run(args),
        #[cfg(feature = "compression")]
        Tool::Compression(args) => compression::run(args),
        #[cfg(any(feature = "dtb", feature = "dtbo"))]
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
        #[cfg(feature = "erofs")]
        Tool::Erofs(args) => erofs::run(args),
        #[cfg(feature = "ext4")]
        Tool::Ext4(args) => ext4::run(args),
    }
}
