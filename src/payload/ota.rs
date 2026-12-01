use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use prost::Message;
use sha2::{Digest, Sha256};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

const PAYLOAD: &str = "payload.bin";
const PROPERTIES: &str = "payload_properties.txt";
const METADATA: &str = "META-INF/com/android/metadata";
const METADATA_PROTO: &str = "META-INF/com/android/metadata.pb";
const PROPERTY_FILES: &str = "ota-property-files";
const STREAMING_FILES: &str = "ota-streaming-property-files";

pub(super) struct Metadata {
    fields: BTreeMap<String, String>,
    proto: OtaMetadata,
}

impl Metadata {
    pub(super) fn read(path: &Path, incremental: bool) -> Result<Self> {
        let mut fields = BTreeMap::new();
        for line in BufReader::new(crate::files::open(path)?).lines() {
            let line = line?;
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .context("expected KEY=VALUE in OTA metadata")?;
            ensure!(
                !key.is_empty() && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "invalid OTA metadata key {key:?}"
            );
            ensure!(
                fields.insert(key.to_owned(), value.to_owned()).is_none(),
                "duplicate OTA metadata key {key:?}"
            );
        }
        let get = |key| fields.get(key).map(String::as_str).unwrap_or("");
        let get_list = |key| {
            get(key)
                .split('|')
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect()
        };
        ensure!(get("ota-type") == "AB", "OTA metadata must set ota-type=AB");
        for key in [
            "pre-device",
            "post-build",
            "post-build-incremental",
            "post-timestamp",
        ] {
            ensure!(!get(key).is_empty(), "missing OTA metadata field {key:?}");
        }
        ensure!(
            !incremental
                || (!get("pre-build").is_empty() && !get("pre-build-incremental").is_empty()),
            "incremental OTA ZIP requires pre-build and pre-build-incremental"
        );
        let timestamp = get("post-timestamp")
            .parse()
            .context("invalid post-timestamp")?;
        ensure!(timestamp > 0, "post-timestamp must be positive");
        let proto = OtaMetadata {
            ota_type: 1,
            wipe: get("ota-wipe") == "yes",
            downgrade: get("ota-downgrade") == "yes",
            retrofit: get("ota-retrofit-dynamic-partitions") == "yes",
            spl_downgrade: get("spl-downgrade") == "yes",
            precondition: Some(DeviceState {
                device: get_list("pre-device"),
                build: get_list("pre-build"),
                incremental: get("pre-build-incremental").to_owned(),
                ..Default::default()
            }),
            postcondition: Some(DeviceState {
                device: get_list("pre-device"),
                build: get_list("post-build"),
                incremental: get("post-build-incremental").to_owned(),
                timestamp,
                sdk: get("post-sdk-level").to_owned(),
                security_patch_level: get("post-security-patch-level").to_owned(),
            }),
            ..Default::default()
        };
        Ok(Self { fields, proto })
    }

    pub(super) fn timestamp(&self) -> i64 {
        self.proto.postcondition.as_ref().unwrap().timestamp
    }

    pub(super) fn security_patch_level(&self) -> Option<&str> {
        self.fields
            .get("post-security-patch-level")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }

    pub(super) fn write(
        mut self,
        output: &mut File,
        header: &[u8],
        metadata_signature_size: u64,
        data_size: u64,
        write_data: impl FnOnce(&mut dyn Write) -> Result<()>,
    ) -> Result<()> {
        let metadata_size = header.len() as u64;
        let metadata_range = metadata_size + metadata_signature_size;
        let payload_size = metadata_size
            .checked_add(data_size)
            .context("payload size overflow")?;
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let mut zip = ZipWriter::new(output);
        zip.start_file(
            PAYLOAD,
            options.large_file(payload_size >= u64::from(u32::MAX)),
        )?;
        let mut payload = PayloadHash {
            writer: &mut zip,
            hash: Sha256::new(),
        };
        payload.write_all(header)?;
        write_data(&mut payload)?;
        crate::progress::stage("Writing OTA ZIP properties and metadata");
        let hash = STANDARD.encode(payload.hash.finalize());
        zip.start_file(PROPERTIES, options)?;
        writeln!(
            zip,
            "FILE_HASH={hash}\nFILE_SIZE={payload_size}\nMETADATA_HASH={}\nMETADATA_SIZE={metadata_size}",
            STANDARD.encode(Sha256::digest(header))
        )?;

        let mut archive = zip.finish_into_readable()?;
        let payload = entry_location(&mut archive, PAYLOAD)?;
        let properties = entry_location(&mut archive, PROPERTIES)?;
        let metadata_offset = archive.central_directory_start() + 30 + METADATA.len() as u64;
        let package_files = format!(
            "{PAYLOAD}:{}:{},{PROPERTIES}:{}:{}",
            payload.0, payload.1, properties.0, properties.1
        );
        let mut lengths = (0, 0);
        let (legacy, proto, proto_offset) = loop {
            let proto_offset = metadata_offset + lengths.0 + 30 + METADATA_PROTO.len() as u64;
            let shared = format!(
                "{package_files},metadata:{metadata_offset}:{},metadata.pb:{proto_offset}:{}",
                lengths.0, lengths.1
            );
            let all = format!(
                "payload_metadata.bin:{}:{metadata_range},{shared}",
                payload.0
            );
            for (key, value) in [(PROPERTY_FILES, all), (STREAMING_FILES, shared)] {
                self.fields.insert(key.to_owned(), value.clone());
                self.proto.property_files.insert(key.to_owned(), value);
            }
            let legacy: String = self
                .fields
                .iter()
                .map(|(key, value)| format!("{key}={value}\n"))
                .collect();
            let proto = self.proto.encode_to_vec();
            let size = (legacy.len() as u64, proto.len() as u64);
            if size == lengths {
                break (legacy, proto, proto_offset);
            }
            lengths = size;
        };
        let mut zip = ZipWriter::new_append(archive.into_inner())?;
        zip.start_file(METADATA, options)?;
        zip.write_all(legacy.as_bytes())?;
        zip.start_file(METADATA_PROTO, options)?;
        zip.write_all(&proto)?;
        let mut archive = zip.finish_into_readable()?;
        ensure!(
            payload == (entry_location(&mut archive, PAYLOAD)?)
                && properties == (entry_location(&mut archive, PROPERTIES)?)
                && entry_location(&mut archive, METADATA)? == (metadata_offset, lengths.0)
                && entry_location(&mut archive, METADATA_PROTO)? == (proto_offset, lengths.1),
            "OTA ZIP streaming offsets do not match the archive"
        );
        Ok(())
    }
}

fn entry_location(archive: &mut ZipArchive<&mut File>, name: &str) -> Result<(u64, u64)> {
    let entry = archive.by_name(name)?;
    Ok((
        entry.data_start().context("missing ZIP data offset")?,
        entry.size(),
    ))
}

struct PayloadHash<W> {
    writer: W,
    hash: Sha256,
}

impl<W: Write> Write for PayloadHash<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let count = self.writer.write(bytes)?;
        self.hash.update(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

// AOSP build/make/tools/releasetools/ota_metadata.proto.
#[derive(Message)]
struct DeviceState {
    #[prost(string, repeated, tag = "1")]
    device: Vec<String>,
    #[prost(string, repeated, tag = "2")]
    build: Vec<String>,
    #[prost(string, tag = "3")]
    incremental: String,
    #[prost(int64, tag = "4")]
    timestamp: i64,
    #[prost(string, tag = "5")]
    sdk: String,
    #[prost(string, tag = "6")]
    security_patch_level: String,
}

#[derive(Message)]
struct OtaMetadata {
    #[prost(int32, tag = "1")]
    ota_type: i32,
    #[prost(bool, tag = "2")]
    wipe: bool,
    #[prost(bool, tag = "3")]
    downgrade: bool,
    #[prost(btree_map = "string, string", tag = "4")]
    property_files: BTreeMap<String, String>,
    #[prost(message, optional, tag = "5")]
    precondition: Option<DeviceState>,
    #[prost(message, optional, tag = "6")]
    postcondition: Option<DeviceState>,
    #[prost(bool, tag = "7")]
    retrofit: bool,
    #[prost(bool, tag = "9")]
    spl_downgrade: bool,
}
