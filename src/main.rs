use clap::{CommandFactory, FromArgMatches, Parser};

#[cfg(any(
    feature = "avb",
    feature = "boot",
    feature = "compression",
    feature = "dtb",
    feature = "erofs",
    feature = "ext4",
    feature = "payload",
    feature = "ramdisk",
    feature = "sdat",
    feature = "sparse",
    feature = "super"
))]
#[derive(clap::Args)]
struct ToolArgs<T: clap::Subcommand> {
    #[command(subcommand)]
    command: T,
}

#[derive(Parser)]
#[command(
    version,
    about = "Android Image Toolkit",
    arg_required_else_help = true
)]
struct Cli {
    /// Suppress progress and elapsed time on stderr
    #[arg(long, global = true)]
    no_progress: bool,
    #[command(subcommand)]
    tool: Tool,
}

#[derive(clap::Subcommand)]
enum Tool {
    /// List the tools compiled into this binary
    Tools,
    #[cfg(feature = "meta")]
    /// Read ROM build metadata as JSON
    Meta(ait::meta::Args),
    #[cfg(any(feature = "erofs", feature = "ext4"))]
    /// List file paths inside filesystem images, OTA payloads, or super images
    List(ait::fs::contents::ListArgs),
    #[cfg(any(feature = "erofs", feature = "ext4"))]
    /// Extract one file from an image by its path
    ExtractFile(ait::fs::contents::ExtractArgs),
    #[cfg(feature = "dump")]
    /// Automatically extract firmware and its nested images
    Dump(ait::dump::Args),
    #[cfg(feature = "dump")]
    /// Unpack a supported firmware archive
    Unpack(ait::dump::UnpackArgs),
    #[cfg(feature = "boot")]
    /// Inspect, unpack, or repack Android boot images
    Boot(ToolArgs<ait::boot::Command>),
    #[cfg(feature = "ramdisk")]
    /// Inspect, unpack, or pack Android ramdisk archives
    Ramdisk(ToolArgs<ait::fs::ramdisk::Command>),
    #[cfg(feature = "compression")]
    /// Compress or decompress Android image payloads
    Compression(ToolArgs<ait::compression::Command>),
    #[cfg(feature = "dtb")]
    #[command(visible_alias = "dtbo")]
    /// Work with device trees and Android DT tables
    Dtb(ToolArgs<ait::dtb::Command>),
    #[cfg(feature = "sparse")]
    /// Inspect or convert Android sparse images
    Sparse(ToolArgs<ait::sparse::Command>),
    #[cfg(feature = "avb")]
    /// Inspect, verify, and sign Android Verified Boot images
    Avb(ToolArgs<ait::avb::Command>),
    #[cfg(feature = "avb")]
    /// Query or change the dm-verity and verification flags in VBMeta
    Avbctl(ait::avb::ctl::Args),
    #[cfg(feature = "payload")]
    /// Inspect and extract Android OTA payloads
    Payload(ToolArgs<ait::payload::Command>),
    #[cfg(feature = "super")]
    /// Inspect, extract, and pack Android dynamic partition images
    Super(ToolArgs<ait::super_image::Command>),
    #[cfg(feature = "sdat")]
    /// Unpack and pack full block-based OTA data
    Sdat(ToolArgs<ait::sdat::Command>),
    #[cfg(feature = "erofs")]
    /// Unpack and pack EROFS filesystem images
    Erofs(ToolArgs<ait::fs::erofs::Command>),
    #[cfg(feature = "ext4")]
    /// Unpack and pack ext4 filesystem images
    Ext4(ToolArgs<ait::fs::ext4::Command>),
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
    let matches = Cli::command().get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
    if cli.no_progress || matches!(cli.tool, Tool::Tools) {
        return execute(cli.tool);
    }
    let (tool, matches) = matches.subcommand().expect("CLI requires a tool");
    let command = matches.subcommand_name();
    let label = match command {
        Some(command) => format!("{tool} {command}"),
        None => tool.to_owned(),
    };
    let operation = || execute(cli.tool);
    if matches!(tool, "avbctl" | "list" | "meta")
        || matches!(command, Some("info" | "list" | "verify"))
    {
        ait::progress::run_plain(&label, operation)
    } else {
        ait::progress::run(&label, operation)
    }
}

fn execute(tool: Tool) -> anyhow::Result<()> {
    match tool {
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
        #[cfg(feature = "meta")]
        Tool::Meta(args) => args.run(),
        #[cfg(any(feature = "erofs", feature = "ext4"))]
        Tool::List(args) => args.run(),
        #[cfg(any(feature = "erofs", feature = "ext4"))]
        Tool::ExtractFile(args) => args.run(),
        #[cfg(feature = "dump")]
        Tool::Dump(args) => args.run(),
        #[cfg(feature = "dump")]
        Tool::Unpack(args) => ait::dump::unpack_archive(&args.input, &args.directory),
        #[cfg(feature = "boot")]
        Tool::Boot(args) => ait::boot::run(args.command),
        #[cfg(feature = "ramdisk")]
        Tool::Ramdisk(args) => ait::fs::ramdisk::run(args.command),
        #[cfg(feature = "compression")]
        Tool::Compression(args) => ait::compression::run(args.command),
        #[cfg(feature = "dtb")]
        Tool::Dtb(args) => ait::dtb::run(args.command),
        #[cfg(feature = "sparse")]
        Tool::Sparse(args) => ait::sparse::run(args.command),
        #[cfg(feature = "avb")]
        Tool::Avb(args) => ait::avb::run(args.command),
        #[cfg(feature = "avb")]
        Tool::Avbctl(args) => args.run(),
        #[cfg(feature = "payload")]
        Tool::Payload(args) => ait::payload::run(args.command),
        #[cfg(feature = "super")]
        Tool::Super(args) => ait::super_image::run(args.command),
        #[cfg(feature = "sdat")]
        Tool::Sdat(args) => ait::sdat::run(args.command),
        #[cfg(feature = "erofs")]
        Tool::Erofs(args) => ait::fs::erofs::run(args.command),
        #[cfg(feature = "ext4")]
        Tool::Ext4(args) => ait::fs::ext4::run(args.command),
    }
}
