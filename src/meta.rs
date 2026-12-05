use std::{
    collections::BTreeMap,
    io::{self, BufReader, Read},
    path::PathBuf,
};

#[cfg(feature = "payload")]
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use prost::Message;
use serde_json::{Value, json};
use zip::read::{ArchiveOffset, Config, ZipArchive};

use crate::{input::Device, ota_metadata::OtaMetadata, progress};

#[cfg(feature = "boot")]
mod kernel;

#[derive(clap::Args)]
pub struct Args {
    /// OTA ZIP, payload, super, filesystem image, or HTTP(S) URL
    pub input: PathBuf,
    /// Super metadata slot (default 0)
    #[cfg(feature = "super")]
    #[arg(long)]
    pub slot: Option<u32>,
    /// Original partition images for an incremental payload
    #[cfg(feature = "payload")]
    #[arg(long)]
    pub source_dir: Option<PathBuf>,
    /// Look for the Linux release string in the OTA boot partition
    #[cfg(feature = "boot")]
    #[arg(long)]
    pub kernel: bool,
}

impl Args {
    pub fn run(self) -> Result<()> {
        let metadata = self.read()?;
        serde_json::to_writer_pretty(io::stdout().lock(), &metadata)?;
        println!();
        Ok(())
    }

    /// Return the metadata fields available in the supplied input.
    pub fn read(&self) -> Result<BTreeMap<&'static str, Value>> {
        progress::stage("Opening ROM metadata input");
        #[cfg(any(feature = "sparse", feature = "super"))]
        crate::block::require_complete_sparse(&self.input)?;
        let device = Device::open(&self.input)?;
        let header = device.header(8)?;
        let mut report = Report::default();

        if header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06") {
            let has_payload = report.ota_zip(&device)?;
            #[cfg(feature = "payload")]
            if has_payload {
                self.payload(device, &mut report)?;
            }
            #[cfg(not(feature = "payload"))]
            let _ = has_payload;
        } else if header.starts_with(b"CrAU") {
            #[cfg(feature = "payload")]
            self.payload(device, &mut report)?;
            #[cfg(not(feature = "payload"))]
            anyhow::bail!("enable the payload feature to read metadata from payload.bin");
        } else if header.starts_with(b"ANDROID!") || header.starts_with(b"VNDRBOOT") {
            #[cfg(feature = "boot")]
            report.boot(device)?;
            #[cfg(not(feature = "boot"))]
            anyhow::bail!("enable the boot feature to read boot image metadata");
        } else {
            #[cfg(any(feature = "erofs", feature = "ext4"))]
            {
                let mut partitions = Vec::new();
                #[cfg(feature = "super")]
                let slot = self.slot;
                #[cfg(not(feature = "super"))]
                let slot = None;
                crate::fs::contents::visit_build_properties(device, slot, |name, properties| {
                    let rank = name.and_then(property_partition).unwrap_or(0);
                    partitions.push((rank, properties));
                    Ok(())
                })?;
                partitions.sort_by_key(|(rank, _)| *rank);
                for (_, properties) in partitions {
                    report.properties(&properties)?;
                }
            }
            #[cfg(not(any(feature = "erofs", feature = "ext4")))]
            anyhow::bail!("enable the ext4 or erofs feature to read filesystem build properties");
        }
        report.finish()
    }

    #[cfg(feature = "payload")]
    fn payload(&self, device: Device, report: &mut Report) -> Result<()> {
        #[cfg(feature = "super")]
        ensure!(self.slot.is_none(), "--slot requires a super image");
        progress::stage("Reading OTA payload manifest");
        let payload = unpayload::Payload::from_reader(Arc::new(device))?;
        let manifest = payload.manifest();
        report.text("security_patch", manifest.security_patch_level.as_deref());
        report.timestamp("payload_max_timestamp", manifest.max_timestamp);
        let options = unpayload::ImageOptions {
            source_dir: self.source_dir.clone(),
            ..Default::default()
        };

        #[cfg(any(feature = "erofs", feature = "ext4"))]
        {
            let mut partitions: Vec<_> = payload
                .partitions()
                .iter()
                .filter_map(|part| {
                    let name = part.partition_name.as_str();
                    property_partition(name).map(|rank| (rank, name))
                })
                .collect();
            partitions.sort_unstable();
            for (_, name) in partitions {
                progress::stage(format_args!("Reading build properties from {name}"));
                if let Some(device) = payload_partition(&payload, &options, name)? {
                    for bytes in crate::fs::contents::build_properties(device)
                        .with_context(|| format!("read build properties from {name}"))?
                    {
                        report.properties(&bytes)?;
                    }
                }
            }
        }
        #[cfg(feature = "boot")]
        if self.kernel
            && let Some(name) = ["boot", "boot_a", "boot_b", "kernel"]
                .into_iter()
                .find(|name| payload.partition(name).is_some())
            && let Some(device) = payload_partition(&payload, &options, name)?
        {
            let header = device.header(8)?;
            if header.starts_with(b"ANDROID!") || header.starts_with(b"VNDRBOOT") {
                report.boot(device)?;
            } else {
                let size = device.size();
                report.kernel(device, 0, size)?;
            }
        }
        let _ = options;
        Ok(())
    }
}

#[cfg(all(
    feature = "payload",
    any(feature = "boot", feature = "erofs", feature = "ext4")
))]
fn payload_partition(
    payload: &unpayload::Payload,
    options: &unpayload::ImageOptions,
    name: &str,
) -> Result<Option<Device>> {
    match payload.open_image(name, options) {
        Ok(image) => Ok(Some(Device::new(image))),
        Err(unpayload::Error::MissingSource(_)) if options.source_dir.is_none() => {
            progress::message(format_args!(
                "ait: add --source-dir to inspect incremental partition {name}"
            ));
            Ok(None)
        }
        Err(error) => Err(error).with_context(|| format!("open OTA partition {name}")),
    }
}

#[cfg(any(feature = "erofs", feature = "ext4"))]
pub(crate) fn property_partition(name: &str) -> Option<usize> {
    let name = name
        .strip_suffix("_a")
        .or_else(|| name.strip_suffix("_b"))
        .unwrap_or(name);
    ["system", "system_ext", "product", "vendor", "odm"]
        .iter()
        .position(|partition| *partition == name)
}

#[derive(Default)]
struct Report {
    fields: BTreeMap<&'static str, Value>,
}

impl Report {
    fn text(&mut self, key: &'static str, value: Option<&str>) {
        if let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) {
            self.fields.entry(key).or_insert_with(|| json!(value));
        }
    }

    fn timestamp(&mut self, key: &'static str, timestamp: Option<i64>) {
        if let Some(timestamp) = timestamp.filter(|&seconds| seconds > 0) {
            self.fields.entry(key).or_insert_with(|| json!(timestamp));
        }
    }

    fn ota_zip(&mut self, device: &Device) -> Result<bool> {
        progress::stage("Reading OTA ZIP metadata");
        let config = Config {
            archive_offset: ArchiveOffset::Known(0),
        };
        let mut zip = ZipArchive::with_config(config, BufReader::new(device.cursor()))?;
        if let Some(bytes) = zip_entry(&mut zip, "META-INF/com/android/metadata.pb")? {
            let metadata =
                OtaMetadata::decode(bytes.as_slice()).context("decode OTA metadata.pb")?;
            if let Some(post) = metadata.postcondition {
                self.text("device", Some(&post.device.join("|")));
                self.text("fingerprint", Some(&post.build.join("|")));
                self.text("build_incremental", Some(&post.incremental));
                self.text("sdk", Some(&post.sdk));
                self.text("security_patch", Some(&post.security_patch_level));
                self.timestamp("build_timestamp", Some(post.timestamp));
            }
        }
        if let Some(bytes) = zip_entry(&mut zip, "META-INF/com/android/metadata")? {
            let props = parse_properties(&bytes).context("read OTA metadata")?;
            for (key, property) in [
                ("device", "post-device"),
                ("device", "pre-device"),
                ("fingerprint", "post-build"),
                ("build_incremental", "post-build-incremental"),
                ("sdk", "post-sdk-level"),
                ("security_patch", "post-security-patch-level"),
            ] {
                self.text(key, props.get(property).copied());
            }
            self.timestamp(
                "build_timestamp",
                props
                    .get("post-timestamp")
                    .and_then(|value| value.parse().ok()),
            );
        }
        for name in ["system/build.prop", "build.prop", "vendor/build.prop"] {
            if let Some(bytes) = zip_entry(&mut zip, name)? {
                self.properties(&bytes)?;
            }
        }
        Ok(zip.file_names().any(|name| {
            name.is_ok_and(|name| name == "payload.bin" || name.ends_with("/payload.bin"))
        }))
    }

    fn properties(&mut self, bytes: &[u8]) -> Result<()> {
        let props = parse_properties(bytes).context("read Android build properties")?;
        const BUILD: &[&str] = &[
            "ro.build.",
            "ro.system.build.",
            "ro.system_ext.build.",
            "ro.product.build.",
            "ro.vendor.build.",
            "ro.odm.build.",
        ];
        const PRODUCT: &[&str] = &[
            "ro.product.",
            "ro.product.system.",
            "ro.product.product.",
            "ro.product.vendor.",
            "ro.product.odm.",
        ];
        let find = |name: &str, prefixes: &[&str]| {
            prefixes.iter().find_map(|prefix| {
                props
                    .get(format!("{prefix}{name}").as_str())
                    .copied()
                    .filter(|value| !value.is_empty())
            })
        };
        for (key, suffix) in [
            ("android_version", "version.release"),
            ("build_incremental", "version.incremental"),
            ("build_id", "id"),
            ("fingerprint", "fingerprint"),
            ("sdk", "version.sdk"),
            ("build_date", "date"),
        ] {
            self.text(key, find(suffix, BUILD));
        }
        for key in ["device", "model", "manufacturer"] {
            self.text(key, find(key, PRODUCT));
        }
        self.text(
            "rom_version",
            [
                "ro.lineage.display.version",
                "ro.lineage.version",
                "ro.modversion",
                "ro.mi.os.version.incremental",
                "ro.mi.os.version.name",
                "ro.miui.ui.version.name",
            ]
            .iter()
            .find_map(|name| props.get(name).copied().filter(|value| !value.is_empty())),
        );
        self.text(
            "security_patch",
            find("version.security_patch", &["ro.build.", "ro.system.build."]),
        );
        self.text(
            "vendor_security_patch",
            find("security_patch", &["ro.vendor.build."])
                .or_else(|| find("version.security_patch", &["ro.vendor.build."])),
        );
        self.timestamp(
            "build_timestamp",
            find("date.utc", BUILD).and_then(|value| value.parse().ok()),
        );
        Ok(())
    }

    #[cfg(feature = "boot")]
    fn boot(&mut self, device: Device) -> Result<()> {
        progress::stage("Reading boot image metadata");
        let metadata = crate::boot::metadata(&mut device.cursor(), device.size())?;
        self.text("boot_android_version", metadata.android_version.as_deref());
        self.text("boot_patch_level", metadata.patch_level.as_deref());
        if let Some((offset, size)) = metadata.kernel {
            self.kernel(device, offset, size)?;
        }
        Ok(())
    }

    #[cfg(feature = "boot")]
    fn kernel(&mut self, device: Device, offset: u64, size: u64) -> Result<()> {
        let version = kernel::version(device, offset, size)?;
        self.text("kernel_version", version.as_deref());
        Ok(())
    }

    fn finish(mut self) -> Result<BTreeMap<&'static str, Value>> {
        if let Some(fingerprint) = self.fields.get("fingerprint").and_then(Value::as_str)
            && let Some((_, build)) = fingerprint
                .split('|')
                .next()
                .unwrap_or_default()
                .split_once(':')
        {
            let mut fields = build.split('/');
            let version = fields.next().map(str::to_owned);
            let build_id = fields.next().map(str::to_owned);
            let incremental = fields.next().map(str::to_owned);
            self.text("android_version", version.as_deref());
            self.text("build_id", build_id.as_deref());
            self.text("build_incremental", incremental.as_deref());
        }
        if let Some(timestamp) = self.fields.get("build_timestamp").and_then(Value::as_i64)
            && let Some(date) = utc_date(timestamp)
        {
            self.fields.insert("build_date", json!(date));
        }
        for key in ["build_incremental", "build_id"] {
            if let Some(version) = self.fields.get(key).cloned() {
                self.fields.entry("rom_version").or_insert(version);
                break;
            }
        }
        ensure!(!self.fields.is_empty(), "no ROM build metadata found");
        Ok(self.fields)
    }
}

fn zip_entry(zip: &mut ZipArchive<impl Read + io::Seek>, name: &str) -> Result<Option<Vec<u8>>> {
    let mut entry = match zip.by_name(name) {
        Ok(entry) => entry,
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("open ZIP entry {name}")),
    };
    let max = 1024 * 1024;
    ensure!(entry.size() <= max, "metadata entry {name} exceeds 1 MiB");
    let mut bytes = Vec::new();
    entry.by_ref().take(max + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == entry.size(),
        "incomplete ZIP entry {name}"
    );
    Ok(Some(bytes))
}

fn parse_properties(bytes: &[u8]) -> Result<BTreeMap<&str, &str>> {
    let mut fields = BTreeMap::new();
    for line in std::str::from_utf8(bytes)?
        .trim_start_matches('\u{feff}')
        .lines()
    {
        let line = line.trim();
        if !line.starts_with('#')
            && let Some((key, value)) = line.split_once('=')
        {
            fields.insert(key.trim(), value.trim());
        }
    }
    Ok(fields)
}

fn utc_date(timestamp: i64) -> Option<String> {
    let days = timestamp.div_euclid(86_400);
    // Convert days since 1970 to the Gregorian date, using March as the first month.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day = shifted.rem_euclid(146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let year_day = day - (365 * year + year / 4 - year / 100);
    let month_index = (5 * year_day + 2) / 153;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let date = year_day - (153 * month_index + 2) / 5 + 1;
    let year = year + 400 * era + i64::from(month <= 2);
    let seconds = timestamp.rem_euclid(86_400);
    (0..=9999).contains(&year).then(|| {
        format!(
            "{year:04}-{month:02}-{date:02}T{:02}:{:02}:{:02}Z",
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        )
    })
}
