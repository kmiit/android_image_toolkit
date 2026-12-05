use std::collections::BTreeMap;

use prost::Message;

// AOSP build/make/tools/releasetools/ota_metadata.proto.
#[derive(Message)]
pub(crate) struct DeviceState {
    #[prost(string, repeated, tag = "1")]
    pub(crate) device: Vec<String>,
    #[prost(string, repeated, tag = "2")]
    pub(crate) build: Vec<String>,
    #[prost(string, tag = "3")]
    pub(crate) incremental: String,
    #[prost(int64, tag = "4")]
    pub(crate) timestamp: i64,
    #[prost(string, tag = "5")]
    pub(crate) sdk: String,
    #[prost(string, tag = "6")]
    pub(crate) security_patch_level: String,
}

#[derive(Message)]
pub(crate) struct OtaMetadata {
    #[prost(int32, tag = "1")]
    pub(crate) ota_type: i32,
    #[prost(bool, tag = "2")]
    pub(crate) wipe: bool,
    #[prost(bool, tag = "3")]
    pub(crate) downgrade: bool,
    #[prost(btree_map = "string, string", tag = "4")]
    pub(crate) property_files: BTreeMap<String, String>,
    #[prost(message, optional, tag = "5")]
    pub(crate) precondition: Option<DeviceState>,
    #[prost(message, optional, tag = "6")]
    pub(crate) postcondition: Option<DeviceState>,
    #[prost(bool, tag = "7")]
    pub(crate) retrofit: bool,
    #[prost(bool, tag = "9")]
    pub(crate) spl_downgrade: bool,
}
