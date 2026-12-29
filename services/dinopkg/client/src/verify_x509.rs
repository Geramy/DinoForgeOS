use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_core::{
    ArtifactClass, CAP_DMA, CAP_PROC, CAP_SECURITY, PackageManifest, PkiTrustStore,
    VerifiedChain, X509Certificate, X509Crl, parse_pem_blocks,
};

use crate::error::{IoContextExt, Result};

/// Relative path to the DinoForgeOS 5-Tier PKI root directory (`/etc/dinoforge/pki`).
pub const PKI_DIR_REL: &str = "etc/dinoforge/pki";
/// Relative path to the Tier-4 HTTPS root/CA bundle (`/etc/dinoforge/pki/ca-certificates.crt`).
pub const CA_CERTIFICATES_REL: &str = "etc/dinoforge/pki/ca-certificates.crt";

/// Loads `/etc/dinoforge/pki/` (`root-ca.crt`, `tier{0..4}.crt`, `*.crl`) under `root` if present.
pub fn load_system_pki(root: &Path, now_unix: Option<u64>) -> Result<Option<PkiTrustStore>> {
    let pki_dir = root.join(PKI_DIR_REL);
    if !pki_dir.join("root-ca.crt").is_file() && !pki_dir.join("dinoforge-root-ca.crt").is_file() {
        return Ok(None);
    }
    let now = now_unix.unwrap_or_else(current_unix_secs);
    Ok(Some(PkiTrustStore::load_from_dir(&pki_dir, now)?))
}

/// Returns the HTTPS CA bundle path (`/etc/dinoforge/pki/ca-certificates.crt`,
/// `/etc/ssl/certs/ca-certificates.crt`, or DinoForge Root CA fallback) if present.
pub fn ca_certificates_bundle_path(root: &Path) -> Option<PathBuf> {
    let candidates = [
        CA_CERTIFICATES_REL,
        "etc/ssl/certs/ca-certificates.crt",
        "etc/dinoforge/pki/root-ca.crt",
        "etc/dinoforge/pki/dinoforge-root-ca.crt",
        "config/certs/dinoforge-root-ca.crt",
    ];
    for rel in candidates {
        let p = root.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Infers the minimum 5-Tier [`ArtifactClass`] required for a `.dpk` package manifest.
pub fn classify_package_artifact(manifest: &PackageManifest) -> ArtifactClass {
    let caps = manifest.permissions.implied_caps();
    if !manifest.service_units.is_empty() || (caps & (CAP_PROC | CAP_SECURITY | CAP_DMA)) != 0 {
        ArtifactClass::Tier2System
    } else {
        ArtifactClass::Tier3App
    }
}

/// Loads one or more PEM/DER X.509 certificates from a file.
pub fn load_x509_certs(path: &Path) -> Result<Vec<X509Certificate>> {
    let bytes = fs::read(path).io_ctx(|| format!("read x509 cert '{}'", path.display()))?;
    if let Ok(text) = core::str::from_utf8(&bytes)
        && text.contains("-----BEGIN CERTIFICATE-----")
    {
        let blocks = parse_pem_blocks(text, "CERTIFICATE")?;
        let mut out = Vec::with_capacity(blocks.len());
        for der in blocks {
            out.push(X509Certificate::from_der(&der)?);
        }
        return Ok(out);
    }
    Ok(vec![X509Certificate::from_der(&bytes)?])
}

/// Verifies an X.509-signed payload/artifact against the 5-Tier PKI Policy Engine and CRLs.
pub fn verify_x509_artifact(
    pki: &PkiTrustStore,
    leaf: &X509Certificate,
    intermediates: &[X509Certificate],
    extra_crls: &[X509Crl],
    artifact_class: ArtifactClass,
    payload: &[u8],
    signature_der: &[u8],
    now_unix: Option<u64>,
) -> Result<VerifiedChain> {
    let now = now_unix.unwrap_or_else(current_unix_secs);
    if extra_crls.is_empty() {
        return Ok(pki.verify_artifact_signature(
            leaf,
            intermediates,
            artifact_class,
            payload,
            signature_der,
            now,
        )?);
    }
    let mut store = pki.clone();
    for crl in extra_crls {
        store.add_verified_crl(crl.clone())?;
    }
    Ok(store.verify_artifact_signature(
        leaf,
        intermediates,
        artifact_class,
        payload,
        signature_der,
        now,
    )?)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
