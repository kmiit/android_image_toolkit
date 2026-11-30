use std::{fs, path::PathBuf};

use anyhow::{Context, Result, ensure};
use rsa::{PrivateKey, pkcs1::DecodeRsaPrivateKey, pkcs8::DecodePrivateKey};

#[cfg(feature = "avb")]
pub(crate) const AVB_TEST_KEY: &[u8] = include_bytes!("signing/aosp-avb-rsa4096.pem");
#[cfg(feature = "payload-sign")]
pub(crate) const OTA_TEST_KEY: &[u8] = include_bytes!("signing/aosp-ota-testkey.pk8");
#[cfg(feature = "payload-sign")]
pub(crate) const OTA_TEST_CERT: &[u8] = include_bytes!("signing/aosp-ota-testkey.x509.pem");

/// Select a private key for image signing.
#[derive(Clone, Debug, Default, clap::Args)]
pub struct KeyArgs {
    /// RSA private key in PEM or PKCS#8 DER format
    #[arg(long, global = true, value_name = "FILE")]
    pub key: Option<PathBuf>,
    /// Use the built-in AOSP development signing key
    #[arg(long, global = true)]
    pub test_key: bool,
}

impl KeyArgs {
    pub(crate) fn load(&self, test_key: &[u8]) -> Result<Option<PrivateKey>> {
        ensure!(
            !(self.key.is_some() && self.test_key),
            "use either --key or --test-key"
        );
        if let Some(path) = &self.key {
            let bytes = fs::read(path).with_context(|| format!("read key {}", path.display()))?;
            return Ok(Some(read_private(&bytes)?));
        }
        if self.test_key {
            return Ok(Some(read_private(test_key)?));
        }
        Ok(None)
    }
}

pub(crate) fn read_private(bytes: &[u8]) -> Result<PrivateKey> {
    if bytes.starts_with(b"-----BEGIN") {
        let pem = std::str::from_utf8(bytes)?;
        return PrivateKey::from_pkcs8_pem(pem)
            .or_else(|_| PrivateKey::from_pkcs1_pem(pem))
            .context("decode RSA private key PEM");
    }
    PrivateKey::from_pkcs8_der(bytes).context("decode RSA private key DER")
}
