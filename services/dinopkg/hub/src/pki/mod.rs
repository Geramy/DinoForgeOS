use std::env;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use dinopkg_core::{
    ArtifactClass, PkiTier, PkiTrustStore, X509Certificate, X509Crl, parse_pem_blocks,
};

use crate::db::RegistryDb;
use crate::error::{HubError, Result};

mod helpers;
mod issue_crl;
use helpers::{
    decode_sig_bytes, find_first_existing, find_tier_file, load_crls_from_dir, map_pki_error,
    now_secs,
};
pub use helpers::{normalize_serial_hex, parse_artifact_class};

pub const DEFAULT_PKI_DIR: &str = "/etc/dinopkg-hub/pki";
pub const PKI_DIR_ENV: &str = "DINOPKG_HUB_PKI_DIR";

pub enum KeyInput<'a> {
    CsrPem(&'a str),
    PublicKeyPem(&'a str),
}


/// 5-Tier PKI Trust Store, Tier-3 X.509 Issuer, and CRL Manager for `dinopkg-hub`.
pub struct HubPki {
    pub(super) base_store: PkiTrustStore,
    pub(super) root_ca_pem: String,
    pub(super) tier3_ca: Option<X509Certificate>,
    pub(super) tier3_ca_pem: Option<String>,
    pub(super) tier3_ca_key_pem: Option<String>,
    pub(super) ca_lock: Mutex<()>,
}

impl HubPki {
    /// Resolves `DINOPKG_HUB_PKI_DIR` (or `/etc/dinopkg-hub/pki` if present on disk).
    pub fn from_env_or_default() -> Result<Option<Self>> {
        if let Ok(val) = env::var(PKI_DIR_ENV)
            && !val.trim().is_empty()
        {
            return Ok(Some(Self::load_from_dir(Path::new(val.trim()))?));
        }
        let default_dir = Path::new(DEFAULT_PKI_DIR);
        if default_dir.is_dir() {
            return Ok(Some(Self::load_from_dir(default_dir)?));
        }
        Ok(None)
    }

    /// Loads Root CA, Tier 0..4 CAs, static CRLs, and optional Tier-3 issuing key from `dir`.
    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        let now_unix = now_secs();
        let root_path = find_first_existing(dir, &["dinoforge-root-ca.crt", "root-ca.crt"])
            .ok_or_else(|| {
                HubError::Internal(format!(
                    "missing Root CA (dinoforge-root-ca.crt or root-ca.crt) in '{}'",
                    dir.display()
                ))
            })?;
        let root_ca_pem = fs::read_to_string(&root_path)?;
        let root_ca = X509Certificate::from_pem_or_der(root_ca_pem.as_bytes())?;
        let mut base_store = PkiTrustStore::new(root_ca, now_unix)?;

        let mut tier3_ca: Option<X509Certificate> = None;
        let mut tier3_ca_pem: Option<String> = None;

        for (tier, exact_names, prefix) in [
            (PkiTier::Tier0Kernel, &["tier0.crt"][..], "dinoforge-tier0-"),
            (PkiTier::Tier1Driver, &["tier1.crt"][..], "dinoforge-tier1-"),
            (PkiTier::Tier2System, &["tier2.crt"][..], "dinoforge-tier2-"),
            (
                PkiTier::Tier3App,
                &["dinoforge-tier3-pkg-ca.crt", "tier3.crt"][..],
                "dinoforge-tier3-",
            ),
            (PkiTier::Tier4Tls, &["tier4.crt"][..], "dinoforge-tier4-"),
        ] {
            if let Some(ca_path) = find_tier_file(dir, exact_names, prefix, ".crt") {
                let pem = fs::read_to_string(&ca_path)?;
                let cert = X509Certificate::from_pem_or_der(pem.as_bytes())?;
                base_store.add_tier_ca(tier, cert.clone(), now_unix)?;
                if tier == PkiTier::Tier3App {
                    tier3_ca = Some(cert);
                    tier3_ca_pem = Some(pem);
                }
            }
        }

        let tier3_ca_key_pem = if let Some(key_path) = find_tier_file(
            dir,
            &["dinoforge-tier3-pkg-ca.key", "tier3.key"],
            "dinoforge-tier3-",
            ".key",
        ) {
            Some(fs::read_to_string(&key_path)?)
        } else {
            None
        };

        load_crls_from_dir(dir, &mut base_store)?;
        let crl_sub = dir.join("crl");
        if crl_sub.is_dir() {
            load_crls_from_dir(&crl_sub, &mut base_store)?;
        }

        Ok(Self {
            base_store,
            root_ca_pem,
            tier3_ca,
            tier3_ca_pem,
            tier3_ca_key_pem,
            ca_lock: Mutex::new(()),
        })
    }

    pub fn has_tier3_issuer(&self) -> bool {
        self.tier3_ca.is_some() && self.tier3_ca_pem.is_some() && self.tier3_ca_key_pem.is_some()
    }

    /// Verifies an X.509 artifact signature against the 5-Tier PKI Trust Store + live SQLite CRL.
    pub fn verify_submission_x509(
        &self,
        db: &RegistryDb,
        publisher_id: &str,
        cert_pem: &str,
        chain_pem: Option<&str>,
        sig_encoded: &str,
        payload: &[u8],
        artifact_class: ArtifactClass,
    ) -> Result<X509Certificate> {
        let leaf = X509Certificate::from_pem_or_der(cert_pem.as_bytes())?;
        let serial_hex = leaf.serial_hex();

        if let Some(rec) = db.get_x509_cert(&serial_hex)? {
            if rec.publisher_id != publisher_id {
                return Err(HubError::Forbidden(format!(
                    "X.509 certificate '{serial_hex}' belongs to publisher '{}', not '{publisher_id}'",
                    rec.publisher_id
                )));
            }
            if rec.revoked_at_ms.is_some() {
                return Err(HubError::Forbidden(format!(
                    "X.509 certificate '{serial_hex}' is revoked"
                )));
            }
        }

        let mut store = self.base_store.clone();
        if let Some(crl_state) = db.get_crl_state()? {
            let crl = X509Crl::from_pem_or_der(crl_state.crl_pem.as_bytes())?;
            store.add_verified_crl(crl)?;
        }

        let mut intermediates = Vec::new();
        if let Some(chain) = chain_pem
            && !chain.trim().is_empty()
        {
            for der in parse_pem_blocks(chain, "CERTIFICATE")? {
                if der != leaf.raw_der {
                    intermediates.push(X509Certificate::from_der(&der)?);
                }
            }
        }

        let sig_der = decode_sig_bytes(sig_encoded)?;
        let now_unix = now_secs();
        store
            .verify_artifact_signature(&leaf, &intermediates, artifact_class, payload, &sig_der, now_unix)
            .map_err(map_pki_error)?;

        Ok(leaf)
    }
}
