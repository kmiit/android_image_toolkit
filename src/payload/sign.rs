use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use prost::{
    Message,
    encoding::{
        DecodeContext, WireType, decode_key, decode_varint, encode_key, encode_varint, skip_field,
    },
};
use rsa::{PrivateKey, traits::PublicKeyParts};
use sha2::{Digest, Sha256};

use crate::files;

use super::pack::payload_header;

/// Sign or replace the signatures of a raw version 2 Android OTA payload.
pub fn sign_payload(input: &Path, output: &Path, key: &PrivateKey) -> Result<()> {
    let mut input = files::open(input)?;
    let len = input.metadata()?.len();
    let mut header = [0; 24];
    input.read_exact(&mut header)?;
    ensure!(
        &header[..4] == b"CrAU",
        "expected a raw Android OTA payload"
    );
    ensure!(
        header[4..12] == 2u64.to_be_bytes(),
        "payload signing requires major version 2"
    );
    let manifest_size = u64::from_be_bytes(header[12..20].try_into().unwrap());
    let metadata_sig_size = u64::from(u32::from_be_bytes(header[20..24].try_into().unwrap()));
    let data_at = 24u64
        .checked_add(manifest_size)
        .and_then(|size| size.checked_add(metadata_sig_size))
        .filter(|&size| size <= len)
        .context("payload metadata extends beyond the input")?;

    let manifest_size = usize::try_from(manifest_size)?;
    let mut original = Vec::new();
    original.try_reserve_exact(manifest_size)?;
    original.resize(manifest_size, 0);
    input.read_exact(&mut original)?;
    let (manifest, offset, size) = remove_signatures(&original)?;
    let available = len - data_at;
    let data_size = match (offset, size) {
        (None, None) if metadata_sig_size == 0 => available,
        (Some(offset), Some(size)) if offset.checked_add(size) == Some(available) => offset,
        _ => bail!("inconsistent payload signature offsets or sizes"),
    };
    input.seek(SeekFrom::Start(data_at))?;
    let mut data = input.take(data_size);
    let signed = SignedPayload::new(&manifest, data_size, key)?;
    let progress = crate::progress::count(
        "Signing OTA payload data",
        crate::progress::Unit::Bytes,
        Some(data_size),
    );
    files::write(output, |output| {
        output.write_all(&signed.header)?;
        signed.write_body(output, |output| {
            ensure!(
                progress.copy(&mut data, output, data_size)? == data_size,
                "truncated payload data"
            );
            Ok(())
        })
    })
}

// Preserve the wire bytes of fields that newer update_engine versions may add.
fn remove_signatures(mut input: &[u8]) -> Result<(Vec<u8>, Option<u64>, Option<u64>)> {
    let mut manifest = Vec::new();
    manifest.try_reserve_exact(input.len())?;
    let mut offset = None;
    let mut size = None;
    while !input.is_empty() {
        let start = input;
        let (tag, kind) = decode_key(&mut input)?;
        let value = match tag {
            4 => Some(&mut offset),
            5 => Some(&mut size),
            _ => None,
        };
        if let Some(value) = value {
            ensure!(
                kind == WireType::Varint && value.is_none(),
                "invalid payload signature field {tag}"
            );
            *value = Some(decode_varint(&mut input)?);
        } else {
            skip_field(kind, tag, &mut input, DecodeContext::default())?;
            manifest.extend_from_slice(&start[..start.len() - input.len()]);
        }
    }
    Ok((manifest, offset, size))
}

pub(super) struct SignedPayload<'a> {
    pub header: Vec<u8>,
    metadata_signature: Vec<u8>,
    key: &'a PrivateKey,
}

impl<'a> SignedPayload<'a> {
    pub fn new(manifest: &[u8], data_size: u64, key: &'a PrivateKey) -> Result<Self> {
        crate::progress::stage("Signing OTA payload metadata");
        let signature_len = signature_message(vec![0; key.size()])?.len();
        let mut manifest = manifest.to_vec();
        for (tag, value) in [(4, data_size), (5, signature_len as u64)] {
            encode_key(tag, WireType::Varint, &mut manifest);
            encode_varint(value, &mut manifest);
        }
        let header = payload_header(&manifest, u32::try_from(signature_len)?);
        let metadata_signature =
            signature_message(key.pkcs1v15_sign_prehash::<Sha256>(&Sha256::digest(&header))?)?;
        ensure!(
            metadata_signature.len() == signature_len,
            "unexpected metadata signature size"
        );
        Ok(Self {
            header,
            metadata_signature,
            key,
        })
    }

    pub fn metadata_signature_size(&self) -> u64 {
        self.metadata_signature.len() as u64
    }

    pub fn body_size(&self, data_size: u64) -> Result<u64> {
        data_size
            .checked_add(2 * self.metadata_signature_size())
            .context("signed payload size overflow")
    }

    pub fn write_body(
        &self,
        output: &mut dyn Write,
        write_data: impl FnOnce(&mut dyn Write) -> Result<()>,
    ) -> Result<()> {
        output.write_all(&self.metadata_signature)?;
        let mut writer = SignedData {
            output,
            digest: Sha256::new_with_prefix(&self.header),
        };
        write_data(&mut writer)?;
        crate::progress::stage("Signing OTA payload digest");
        let signature = signature_message(
            self.key
                .pkcs1v15_sign_prehash::<Sha256>(&writer.digest.finalize())?,
        )?;
        ensure!(
            signature.len() == self.metadata_signature.len(),
            "unexpected payload signature size"
        );
        writer.output.write_all(&signature)?;
        Ok(())
    }
}

fn signature_message(data: Vec<u8>) -> Result<Vec<u8>> {
    let signature = Signature {
        unpadded_size: u32::try_from(data.len())?,
        data,
    };
    Ok(Signatures {
        values: vec![signature],
    }
    .encode_to_vec())
}

// AOSP system/update_engine/update_metadata.proto.
#[derive(Message)]
struct Signatures {
    #[prost(message, repeated, tag = "1")]
    values: Vec<Signature>,
}

#[derive(Message)]
struct Signature {
    #[prost(bytes, tag = "2")]
    data: Vec<u8>,
    #[prost(fixed32, tag = "3")]
    unpadded_size: u32,
}

struct SignedData<'a> {
    output: &'a mut dyn Write,
    digest: Sha256,
}

impl Write for SignedData<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.output.write(bytes)?;
        self.digest.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}
