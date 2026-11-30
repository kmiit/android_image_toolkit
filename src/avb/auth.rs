use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

use anyhow::{Result, ensure};
use rsa::{
    BoxedUint, PrivateKey, PublicKey, pkcs1::DecodeRsaPublicKey, pkcs8::DecodePublicKey,
    traits::PublicKeyParts,
};
use sha2::{Digest, Sha256, Sha512};

use crate::{files, image::copy_at, signing::read_private};

use super::{
    command::Algorithm,
    footer::{FOOTER_SIZE, Header, VBMETA_HEADER_SIZE},
    vbmeta::{FLAGS_OFFSET, MAX_VBMETA, Vbmeta, be32, be64, put32, put64, read_at},
};

pub(super) struct Image {
    pub file: File,
    pub footer: Option<Header>,
    pub len: u64,
    blob: Vec<u8>,
}

impl Image {
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = files::open(path)?;
        let len = file.metadata()?.len();
        let footer = Header::read(&mut file, len)?;
        Self::read(file, len, footer)
    }

    #[cfg(any(target_os = "android", test))]
    pub fn from_partition(file: File, len: u64) -> Result<Self> {
        Self::read(file, len, None)
    }

    fn read(mut file: File, len: u64, footer: Option<Header>) -> Result<Self> {
        let (offset, limit) = footer.as_ref().map_or((0, len), Header::vbmeta);
        let mut header = [0; VBMETA_HEADER_SIZE];
        read_at(&mut file, offset, &mut header)?;
        Vbmeta::from_header(&header, offset, limit)?;
        let size = VBMETA_HEADER_SIZE as u64 + be64(&header, 12) + be64(&header, 20);
        ensure!(size <= MAX_VBMETA, "VBMeta exceeds the 64 KiB limit");
        let mut blob = vec![0; size as usize];
        blob[..VBMETA_HEADER_SIZE].copy_from_slice(&header);
        file.read_exact(&mut blob[VBMETA_HEADER_SIZE..])?;
        Ok(Self {
            file,
            footer,
            len,
            blob,
        })
    }

    pub fn descriptors(&self) -> &[u8] {
        field(self.auxiliary(), self.header(), 96)
    }

    pub fn required_version(&self) -> (u32, u32) {
        (be32(self.header(), 4), be32(self.header(), 8))
    }

    pub fn flags(&self) -> u32 {
        be32(self.header(), FLAGS_OFFSET)
    }

    pub fn flags_offset(&self) -> u64 {
        self.footer.as_ref().map_or(0, |footer| footer.vbmeta().0) + FLAGS_OFFSET as u64
    }

    pub fn sign_blob(&self, key: &PrivateKey, algorithm: Algorithm, flags: u32) -> Result<Vec<u8>> {
        let key_metadata = field(self.auxiliary(), self.header(), 80);
        let public_key = field(self.auxiliary(), self.header(), 64);
        sign_blob(
            self.header(),
            self.descriptors(),
            Some((public_key, key_metadata)),
            key,
            algorithm,
            flags,
        )
    }

    #[cfg(any(target_os = "android", test))]
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    pub fn signed(&self) -> bool {
        be32(self.header(), 28) != 0
    }

    pub fn verify_signature(&self, expected: Option<&[u8]>) -> Result<()> {
        let header = self.header();
        let algorithm = be32(header, 28);
        if algorithm == 0 {
            ensure!(expected.is_none(), "VBMeta is unsigned");
            return Ok(());
        }
        let (algorithm, bits) = match algorithm {
            1 => (Algorithm::Sha256, 2048),
            2 => (Algorithm::Sha256, 4096),
            3 => (Algorithm::Sha256, 8192),
            4 => (Algorithm::Sha512, 2048),
            5 => (Algorithm::Sha512, 4096),
            6 => (Algorithm::Sha512, 8192),
            _ => anyhow::bail!("unsupported VBMeta signature algorithm {algorithm}"),
        };
        let auxiliary = self.auxiliary();
        let key = field(auxiliary, header, 64);
        if let Some(expected) = expected {
            ensure!(
                expected == key,
                "VBMeta public key differs from the expected key"
            );
        }
        let public = decode_key(key)?;
        ensure!(
            public.size() * 8 == bits,
            "AVB key size does not match the signature algorithm"
        );
        let authentication =
            &self.blob[VBMETA_HEADER_SIZE..VBMETA_HEADER_SIZE + be64(header, 12) as usize];
        let stored_hash = field(authentication, header, 32);
        let signature = field(authentication, header, 48);
        let digest = digest(algorithm, header, auxiliary);
        ensure!(stored_hash == digest, "VBMeta authentication hash mismatch");
        match algorithm {
            Algorithm::Sha256 => public.pkcs1v15_verify_prehash::<Sha256>(&digest, signature)?,
            Algorithm::Sha512 => public.pkcs1v15_verify_prehash::<Sha512>(&digest, signature)?,
        }
        Ok(())
    }

    fn header(&self) -> &[u8] {
        &self.blob[..VBMETA_HEADER_SIZE]
    }

    fn auxiliary(&self) -> &[u8] {
        &self.blob[VBMETA_HEADER_SIZE + be64(self.header(), 12) as usize..]
    }
}

pub(super) fn sign(
    path: &Path,
    output: &Path,
    key: &PrivateKey,
    algorithm: Algorithm,
) -> Result<()> {
    let mut image = Image::open(path)?;
    let signed = image.sign_blob(key, algorithm, image.flags())?;
    write_signed(&mut image, output, &signed)
}

pub(super) fn sign_unsigned(
    blob: &[u8],
    key: &PrivateKey,
    algorithm: Algorithm,
) -> Result<Vec<u8>> {
    let (header, aux) = blob.split_at(VBMETA_HEADER_SIZE);
    sign_blob(
        header,
        field(aux, header, 96),
        None,
        key,
        algorithm,
        be32(header, FLAGS_OFFSET),
    )
}

fn sign_blob(
    header: &[u8],
    descriptors: &[u8],
    previous_key_metadata: Option<(&[u8], &[u8])>,
    private: &PrivateKey,
    algorithm: Algorithm,
    flags: u32,
) -> Result<Vec<u8>> {
    let key = encode_key(&private.to_public_key())?;
    let key_version = match private.size() * 8 {
        2048 => 1,
        4096 => 2,
        8192 => 3,
        other => anyhow::bail!("unsupported AVB RSA key size {other}"),
    };
    let id = match algorithm {
        Algorithm::Sha256 => key_version,
        Algorithm::Sha512 => key_version + 3,
    };

    super::descriptor::parse(descriptors)?;
    let key_metadata = previous_key_metadata
        .filter(|(old, _)| *old == key)
        .map_or(&[][..], |(_, metadata)| metadata);
    let key_at = descriptors.len();
    let metadata_at = key_at + key.len();
    let mut auxiliary = Vec::new();
    auxiliary.extend_from_slice(descriptors);
    auxiliary.extend_from_slice(&key);
    auxiliary.extend_from_slice(key_metadata);
    auxiliary.resize(auxiliary.len().next_multiple_of(64), 0);
    let digest_size = match algorithm {
        Algorithm::Sha256 => 32,
        Algorithm::Sha512 => 64,
    };
    let authentication_size = (digest_size + private.size()).next_multiple_of(64);
    let size = VBMETA_HEADER_SIZE + authentication_size + auxiliary.len();
    ensure!(
        size as u64 <= MAX_VBMETA,
        "signed VBMeta exceeds the 64 KiB limit"
    );

    let mut header = header.to_vec();
    put32(&mut header, FLAGS_OFFSET, flags);
    put64(&mut header, 12, authentication_size as u64);
    put64(&mut header, 20, auxiliary.len() as u64);
    put32(&mut header, 28, id);
    for (offset, start, length) in [
        (32, 0, digest_size),
        (48, digest_size, private.size()),
        (64, key_at, key.len()),
        (80, metadata_at, key_metadata.len()),
        (96, 0, descriptors.len()),
    ] {
        put64(&mut header, offset, start as u64);
        put64(&mut header, offset + 8, length as u64);
    }
    let digest = digest(algorithm, &header, &auxiliary);
    let signature = match algorithm {
        Algorithm::Sha256 => private.pkcs1v15_sign_prehash::<Sha256>(&digest)?,
        Algorithm::Sha512 => private.pkcs1v15_sign_prehash::<Sha512>(&digest)?,
    };
    header.extend_from_slice(&digest);
    header.extend_from_slice(&signature);
    header.resize(VBMETA_HEADER_SIZE + authentication_size, 0);
    header.extend_from_slice(&auxiliary);
    Ok(header)
}

pub(super) fn write_signed(image: &mut Image, output: &Path, blob: &[u8]) -> Result<()> {
    files::write(output, |output| {
        if let Some(footer) = &image.footer {
            let (offset, _) = footer.vbmeta();
            let footer_offset = image.len - FOOTER_SIZE as u64;
            ensure!(
                blob.len() as u64 <= footer_offset - offset,
                "signed VBMeta does not fit before the AVB footer"
            );
            copy_at(&mut image.file, output, 0, offset)?;
            output.write_all(blob)?;
            let mut footer = [0; FOOTER_SIZE];
            read_at(&mut image.file, footer_offset, &mut footer)?;
            put64(&mut footer, 28, blob.len() as u64);
            output.seek(SeekFrom::Start(footer_offset))?;
            output.write_all(&footer)?;
        } else {
            output.write_all(blob)?;
            let original_tail = image.blob.len().max(blob.len()) as u64;
            if original_tail < image.len {
                output.seek(SeekFrom::Start(original_tail))?;
                copy_at(
                    &mut image.file,
                    output,
                    original_tail,
                    image.len - original_tail,
                )?;
            } else {
                output.set_len(image.len.max(blob.len() as u64))?;
            }
        }
        Ok(())
    })
}

pub(super) fn expected_key(path: &Path) -> Result<Vec<u8>> {
    let key = fs::read(path)?;
    let Ok(text) = std::str::from_utf8(&key) else {
        decode_key(&key)?;
        return Ok(key);
    };
    if !text.starts_with("-----BEGIN") {
        decode_key(&key)?;
        return Ok(key);
    }
    let public = PublicKey::from_public_key_pem(text)
        .or_else(|_| PublicKey::from_pkcs1_pem(text))
        .ok();
    if let Some(public) = public {
        return encode_key(&public);
    }
    encode_key(&read_private(&key)?.to_public_key())
}

pub(super) fn test_public_key() -> Result<Vec<u8>> {
    encode_key(&read_private(crate::signing::AVB_TEST_KEY)?.to_public_key())
}

fn encode_key(key: &PublicKey) -> Result<Vec<u8>> {
    let modulus = key.n_bytes();
    let bits = key.n().bit_width();
    ensure!(
        matches!(bits, 2048 | 4096 | 8192),
        "unsupported AVB RSA modulus size {bits}"
    );
    ensure!(
        *key.e_bytes() == [1, 0, 1],
        "AVB RSA keys use exponent 65537"
    );
    let last_word = be32(&modulus, modulus.len() - 4);
    let mut inverse = 1u32;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(last_word.wrapping_mul(inverse)));
    }
    let mut radix_squared = vec![0; 2 * modulus.len() + 1];
    radix_squared[0] = 1;
    let rr = BoxedUint::from_be_slice_vartime(&radix_squared)
        .rem_vartime(key.n())
        .to_be_bytes();
    let mut encoded = Vec::with_capacity(8 + 2 * modulus.len());
    encoded.extend_from_slice(&bits.to_be_bytes());
    encoded.extend_from_slice(&inverse.wrapping_neg().to_be_bytes());
    encoded.extend_from_slice(&modulus);
    encoded.extend_from_slice(&rr[rr.len() - modulus.len()..]);
    Ok(encoded)
}

fn decode_key(bytes: &[u8]) -> Result<PublicKey> {
    ensure!(bytes.len() >= 8, "truncated AVB RSA public key");
    let bits = be32(bytes, 0);
    ensure!(
        matches!(bits, 2048 | 4096 | 8192),
        "unsupported AVB RSA modulus size {bits}"
    );
    let size = bits as usize / 8;
    ensure!(
        bytes.len() == 8 + 2 * size,
        "invalid AVB RSA public key size"
    );
    let modulus = BoxedUint::from_be_slice_vartime(&bytes[8..8 + size]);
    let key = PublicKey::new(modulus, BoxedUint::from(65537u32))?;
    ensure!(
        bytes == encode_key(&key)?,
        "invalid AVB RSA Montgomery parameters"
    );
    Ok(key)
}

// Vbmeta::read checked these ranges against their respective blocks.
fn field<'a>(block: &'a [u8], header: &[u8], index: usize) -> &'a [u8] {
    let offset = be64(header, index) as usize;
    let size = be64(header, index + 8) as usize;
    &block[offset..offset + size]
}

fn digest(algorithm: Algorithm, header: &[u8], auxiliary: &[u8]) -> Vec<u8> {
    match algorithm {
        Algorithm::Sha256 => Sha256::new()
            .chain_update(header)
            .chain_update(auxiliary)
            .finalize()
            .to_vec(),
        Algorithm::Sha512 => Sha512::new()
            .chain_update(header)
            .chain_update(auxiliary)
            .finalize()
            .to_vec(),
    }
}
