use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use cms::{
    cert::{CertificateChoices, IssuerAndSerialNumber},
    content_info::{CmsVersion, ContentInfo},
    signed_data::{EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo},
};
use rsa::{PrivateKey, PublicKey, pkcs8::DecodePublicKey, traits::PublicKeyParts};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_cert::{
    Certificate,
    der::{
        Any, AnyRef, Decode, DecodePem, Encode, EncodePem,
        asn1::{ObjectIdentifier as Oid, OctetString},
        pem::LineEnding,
    },
    spki::AlgorithmIdentifierOwned,
};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

use crate::{
    files,
    signing::{KeyArgs, OTA_TEST_CERT, OTA_TEST_KEY},
};

const OTACERT: &str = "META-INF/com/android/otacert";
const EOCD: [u8; 4] = *b"PK\x05\x06";
const SHA1_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.5");
const SHA256_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.11");
const SHA256_ECDSA: Oid = Oid::new_unwrap("1.2.840.10045.4.3.2");
const MD5_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.4");
const SHA1: Oid = Oid::new_unwrap("1.3.14.3.2.26");
const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const CMS_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.1");
const CMS_SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");

pub(super) struct Signing {
    pub key: PrivateKey,
    pub certificate: Option<Certificate>,
}

impl Signing {
    pub fn load(args: &KeyArgs, certificate: Option<&Path>, zip: bool) -> Result<Option<Self>> {
        ensure!(
            certificate.is_none() || zip,
            "--certificate requires an OTA ZIP output"
        );
        ensure!(
            certificate.is_none() || args.key.is_some(),
            "--certificate requires --key; --test-key includes a certificate"
        );
        let Some(key) = args.load(OTA_TEST_KEY)? else {
            return Ok(None);
        };
        let certificate = if let Some(path) = certificate {
            let bytes =
                fs::read(path).with_context(|| format!("read certificate {}", path.display()))?;
            Some(if bytes.starts_with(b"-----BEGIN") {
                Certificate::from_pem(&bytes)?
            } else {
                Certificate::from_der(&bytes)?
            })
        } else if zip && args.test_key {
            Some(Certificate::from_pem(OTA_TEST_CERT)?)
        } else {
            None
        };
        Ok(Some(Self { key, certificate }))
    }
}

/// Sign an existing OTA ZIP for Android recovery, preserving its payload offsets.
pub fn sign_ota_zip(
    input: &Path,
    output: &Path,
    key: &PrivateKey,
    certificate: &Certificate,
) -> Result<()> {
    let mut input = files::open(input)?;
    let len = input.metadata()?.len();
    let progress =
        crate::progress::count("Copying OTA ZIP", crate::progress::Unit::Bytes, Some(len));
    files::write(output, |output| {
        progress.copy(&mut input, output, u64::MAX)?;
        sign_file(output, key, certificate)
    })
}

pub(super) fn sign_file(
    file: &mut File,
    key: &PrivateKey,
    certificate: &Certificate,
) -> Result<()> {
    let tbs = certificate.tbs_certificate();
    let public = PublicKey::from_public_key_der(&tbs.subject_public_key_info().to_der()?)?;
    ensure!(
        public == key.to_public_key(),
        "OTA certificate does not match the signing key"
    );
    ensure!(
        matches!(public.n().bit_width(), 2048 | 4096)
            && matches!(public.e_bytes().as_ref(), [3] | [1, 0, 1]),
        "Android recovery requires an RSA-2048 or RSA-4096 key with exponent 3 or 65537"
    );
    let (digest_oid, signature_oid) = match certificate.signature_algorithm().oid {
        SHA1_RSA | MD5_RSA => (SHA1, SHA1_RSA),
        SHA256_RSA | SHA256_ECDSA => (SHA256, SHA256_RSA),
        oid => bail!("certificate signature algorithm {oid} is unsupported by Android recovery"),
    };

    add_certificate(file, certificate)?;
    let archive_len = file.seek(SeekFrom::End(-22))?;
    let mut eocd = [0; 22];
    file.read_exact(&mut eocd)?;
    ensure!(
        eocd[..4] == EOCD && eocd[20..] == [0, 0],
        "expected a ZIP end record with an empty comment"
    );
    let signed_len = archive_len + 20;
    file.rewind()?;
    let source = (&mut *file).take(signed_len);
    let signature = if digest_oid == SHA1 {
        key.pkcs1v15_sign_prehash::<Sha1>(&digest::<Sha1>(source, signed_len)?)?
    } else {
        key.pkcs1v15_sign_prehash::<Sha256>(&digest::<Sha256>(source, signed_len)?)?
    };

    let algorithm = |oid| AlgorithmIdentifierOwned {
        oid,
        parameters: Some(Any::from(AnyRef::NULL)),
    };
    let signer = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: tbs.issuer().clone(),
            serial_number: tbs.serial_number().clone(),
        }),
        digest_alg: algorithm(digest_oid),
        signed_attrs: None,
        signature_algorithm: algorithm(signature_oid),
        signature: OctetString::new(signature)?,
        unsigned_attrs: None,
    };
    let cms = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: vec![algorithm(digest_oid)].try_into()?,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: CMS_DATA,
            econtent: None,
        },
        certificates: Some(vec![CertificateChoices::Certificate(certificate.clone())].try_into()?),
        crls: None,
        signer_infos: vec![signer].try_into()?,
    };
    let signature = ContentInfo {
        content_type: CMS_SIGNED_DATA,
        content: Any::encode_from(&cms)?,
    }
    .to_der()?;
    let mut comment = b"signed by ait\0".to_vec();
    comment.extend_from_slice(&signature);
    let signature_distance = u16::try_from(signature.len() + 6)?;
    let comment_size = u16::try_from(comment.len() + 6)?;
    comment.extend_from_slice(&signature_distance.to_le_bytes());
    comment.extend_from_slice(&[0xff; 2]);
    comment.extend_from_slice(&comment_size.to_le_bytes());
    ensure!(
        !comment.windows(EOCD.len()).any(|bytes| bytes == EOCD),
        "OTA signature contains a spurious ZIP end marker"
    );
    file.seek(SeekFrom::Start(signed_len))?;
    file.write_all(&comment_size.to_le_bytes())?;
    file.write_all(&comment)?;
    Ok(())
}

fn add_certificate(file: &mut File, certificate: &Certificate) -> Result<()> {
    let archive = ZipArchive::new(&mut *file)?;
    ensure!(
        archive.offset() == 0,
        "expected an OTA ZIP without a prefix"
    );
    let stale: Vec<_> = archive
        .file_names()
        .filter_map(Result::ok)
        .filter(|name| {
            *name == OTACERT
                || *name == "META-INF/MANIFEST.MF"
                || (name.starts_with("META-INF/")
                    && [".SF", ".RSA", ".DSA", ".EC"]
                        .iter()
                        .any(|suffix| name.ends_with(suffix)))
        })
        .map(|name| name.into_owned())
        .collect();
    let mut output = ZipWriter::new_append(archive.into_inner())?;
    output.set_comment("")?;
    for name in stale {
        output.hide_file(&name)?;
    }
    output.start_file(
        OTACERT,
        SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
    )?;
    output.write_all(certificate.to_pem(LineEnding::LF)?.as_bytes())?;
    output.finish()?;
    Ok(())
}

fn digest<D: Digest>(mut source: impl Read, mut remaining: u64) -> Result<Vec<u8>> {
    let progress = crate::progress::count(
        "Hashing OTA ZIP for signing",
        crate::progress::Unit::Bytes,
        Some(remaining),
    );
    let mut digest = D::new();
    let mut buffer = [0u8; 128 * 1024];
    while remaining > 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        source.read_exact(&mut buffer[..count])?;
        digest.update(&buffer[..count]);
        remaining -= count as u64;
        progress.advance(count as u64);
    }
    Ok(digest.finalize().to_vec())
}
