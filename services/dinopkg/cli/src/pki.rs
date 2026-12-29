use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_core::PackageManifest;
use dinopkg_core::x509_pki::{
    ArtifactClass, PkiTier, PkiTrustStore, VerifiedChain, X509Certificate, X509Crl, parse_pem_blocks,
};

use crate::ec_key::encode_pem;
use crate::error::{CliError, Result};
use crate::http::{get_bytes, join_url};

#[derive(Debug, Clone)]
pub struct LoadedX509Cert {
    pub leaf: X509Certificate,
    pub intermediates: Vec<X509Certificate>,
    pub leaf_pem: String,
    pub chain_pem: String,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns `true` if `path` looks like an X.509 certificate (`.crt`/`.pem`/`.cer` or PEM/DER content).
pub fn is_x509_cert_file(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && matches!(
            ext.to_ascii_lowercase().as_str(),
            "crt" | "pem" | "cer" | "der"
        )
    {
        return true;
    }
    if let Ok(bytes) = fs::read(path) {
        if let Ok(text) = core::str::from_utf8(&bytes) {
            let trimmed = text.trim_start();
            if trimmed.starts_with('{') {
                return false;
            }
            if trimmed.contains("-----BEGIN CERTIFICATE-----") {
                return true;
            }
        }
        return bytes.first() == Some(&0x30) && X509Certificate::from_der(&bytes).is_ok();
    }
    false
}

/// Parses an X.509 leaf certificate (and any bundled/sibling `chain.pem` intermediates).
pub fn load_x509_cert_and_chain(cert_path: &Path) -> Result<LoadedX509Cert> {
    let raw = fs::read(cert_path)?;
    let (leaf, mut intermediates, leaf_pem, mut chain_blocks_pem) =
        if let Ok(text) = core::str::from_utf8(&raw)
            && text.contains("-----BEGIN CERTIFICATE-----")
        {
            let ders = parse_pem_blocks(text, "CERTIFICATE")?;
            let mut iter = ders.into_iter();
            let leaf_der = iter
                .next()
                .ok_or_else(|| CliError::InvalidArg("empty certificate PEM file".into()))?;
            let leaf = X509Certificate::from_der(&leaf_der)?;
            let leaf_pem = encode_pem("CERTIFICATE", &leaf_der);
            let mut ints = Vec::new();
            let mut int_pems = Vec::new();
            for der in iter {
                let c = X509Certificate::from_der(&der)?;
                if c.issuer_raw != c.subject_raw {
                    ints.push(c);
                    int_pems.push(encode_pem("CERTIFICATE", &der));
                }
            }
            (leaf, ints, leaf_pem, int_pems)
        } else {
            let leaf = X509Certificate::from_der(&raw)?;
            let leaf_pem = encode_pem("CERTIFICATE", &leaf.raw_der);
            (leaf, Vec::new(), leaf_pem, Vec::new())
        };

    if let Some(parent) = cert_path.parent() {
        let sibling_chain = parent.join("chain.pem");
        if sibling_chain.is_file()
            && sibling_chain != cert_path
            && let Ok(chain_text) = fs::read_to_string(&sibling_chain)
            && chain_text.contains("-----BEGIN CERTIFICATE-----")
        {
            for der in parse_pem_blocks(&chain_text, "CERTIFICATE")? {
                if !intermediates.iter().any(|c| c.raw_der == der) {
                    let c = X509Certificate::from_der(&der)?;
                    if c.issuer_raw != c.subject_raw {
                        intermediates.push(c);
                        chain_blocks_pem.push(encode_pem("CERTIFICATE", &der));
                    }
                }
            }
        }
    }

    Ok(LoadedX509Cert {
        leaf,
        intermediates,
        leaf_pem,
        chain_pem: chain_blocks_pem.concat(),
    })
}

/// Locates the local PKI trust directory (`--pki-dir`, `$DINOFORGE_PKI_DIR`,
/// sibling dir of `cert_path`, `/etc/dinoforge/pki`, or `config/certs`).
pub fn resolve_pki_dir(explicit: Option<&Path>, cert_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if has_root_ca(p) {
            return Ok(p.to_path_buf());
        }
        return Err(CliError::InvalidArg(format!(
            "PKI directory '{}' missing dinoforge-root-ca.crt / root-ca.crt",
            p.display()
        )));
    }

    if let Ok(env_dir) = env::var("DINOFORGE_PKI_DIR")
        && !env_dir.trim().is_empty()
    {
        let p = PathBuf::from(env_dir.trim());
        if has_root_ca(&p) {
            return Ok(p);
        }
    }

    if let Some(cp) = cert_path
        && let Some(parent) = cp.parent()
    {
        if has_root_ca(parent) {
            return Ok(parent.to_path_buf());
        }
        if let Some(grand) = parent.parent()
            && has_root_ca(grand)
        {
            return Ok(grand.to_path_buf());
        }
    }

    let sys_pki = Path::new("/etc/dinoforge/pki");
    if has_root_ca(sys_pki) {
        return Ok(sys_pki.to_path_buf());
    }

    if let Ok(cwd) = env::current_dir() {
        let mut cur: Option<&Path> = Some(&cwd);
        while let Some(dir) = cur {
            let cand = dir.join("config/certs");
            if has_root_ca(&cand) {
                return Ok(cand);
            }
            cur = dir.parent();
        }
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut cur: Option<&Path> = Some(manifest_dir);
    while let Some(dir) = cur {
        let cand = dir.join("config/certs");
        if has_root_ca(&cand) {
            return Ok(cand);
        }
        cur = dir.parent();
    }

    Err(CliError::CheckFailed(
        "cannot locate DinoForgeOS Root CA (checked /etc/dinoforge/pki and config/certs)".into(),
    ))
}

fn has_root_ca(dir: &Path) -> bool {
    dir.join("root-ca.crt").is_file() || dir.join("dinoforge-root-ca.crt").is_file()
}

/// Loads `PkiTrustStore` supporting both `/etc/dinoforge/pki` (`tier{0..4}.crt`) and
/// `config/certs` (`dinoforge-tier{0..4}-*-ca.crt`) naming conventions plus CRLs.
pub fn load_local_pki_store(dir: &Path, now_unix: u64) -> Result<PkiTrustStore> {
    let root_path = if dir.join("root-ca.crt").is_file() {
        dir.join("root-ca.crt")
    } else if dir.join("dinoforge-root-ca.crt").is_file() {
        dir.join("dinoforge-root-ca.crt")
    } else {
        return Err(CliError::CheckFailed(format!(
            "missing root-ca.crt or dinoforge-root-ca.crt in '{}'",
            dir.display()
        )));
    };
    let root_ca = X509Certificate::from_pem_or_der(&fs::read(root_path)?)?;
    let mut store = PkiTrustStore::new(root_ca, now_unix)?;

    let tier_candidates = [
        (
            PkiTier::Tier0Kernel,
            &["tier0.crt", "dinoforge-tier0-kernel-ca.crt"][..],
        ),
        (
            PkiTier::Tier1Driver,
            &["tier1.crt", "dinoforge-tier1-driver-ca.crt"][..],
        ),
        (
            PkiTier::Tier2System,
            &["tier2.crt", "dinoforge-tier2-system-ca.crt"][..],
        ),
        (
            PkiTier::Tier3App,
            &["tier3.crt", "dinoforge-tier3-pkg-ca.crt"][..],
        ),
        (
            PkiTier::Tier4Tls,
            &["tier4.crt", "dinoforge-tier4-tls-ca.crt"][..],
        ),
    ];

    for (tier, names) in tier_candidates {
        for fname in names {
            let p = dir.join(fname);
            if p.is_file() {
                let ca = X509Certificate::from_pem_or_der(&fs::read(&p)?)?;
                store.add_tier_ca(tier, ca, now_unix)?;
                break;
            }
        }
    }

    load_crls_in_dir(&mut store, dir)?;
    let crl_sub = dir.join("crl");
    if crl_sub.is_dir() {
        load_crls_in_dir(&mut store, &crl_sub)?;
    }

    Ok(store)
}

fn load_crls_in_dir(store: &mut PkiTrustStore, dir: &Path) -> Result<()> {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("crl") {
                let bytes = fs::read(&p)?;
                add_crls_from_bytes(store, &bytes)?;
            }
        }
    }
    Ok(())
}

/// Fetches `/v1/pki/crl.pem` from `hub_url` and registers all verified CRLs into `store`.
pub fn fetch_and_apply_hub_crl(store: &mut PkiTrustStore, hub_url: &str) -> Result<bool> {
    let url = join_url(hub_url, "/v1/pki/crl.pem");
    let resp = get_bytes(&url)?;
    if matches!(resp.status, 404 | 405 | 501) {
        return Ok(false);
    }
    if !(200..300).contains(&resp.status) {
        return Err(CliError::Http {
            status: resp.status,
            message: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    if resp.body.trim_ascii().is_empty() {
        return Ok(true);
    }
    add_crls_from_bytes(store, &resp.body)?;
    Ok(true)
}

fn add_crls_from_bytes(store: &mut PkiTrustStore, bytes: &[u8]) -> Result<()> {
    if let Ok(text) = core::str::from_utf8(bytes)
        && text.contains("-----BEGIN X509 CRL-----")
    {
        for der in parse_pem_blocks(text, "X509 CRL")? {
            let crl = X509Crl::from_der(&der)?;
            store.add_verified_crl(crl)?;
        }
        return Ok(());
    }
    let crl = X509Crl::from_der(bytes)?;
    store.add_verified_crl(crl)?;
    Ok(())
}

pub fn parse_artifact_class(
    explicit_tier: Option<&str>,
    manifest: Option<&PackageManifest>,
) -> Result<ArtifactClass> {
    if let Some(raw) = explicit_tier {
        return match raw.trim().to_ascii_lowercase().as_str() {
            "0" | "tier0" | "tier-0" | "kernel" => Ok(ArtifactClass::Tier0Kernel),
            "1" | "tier1" | "tier-1" | "driver" | "firmware" => Ok(ArtifactClass::Tier1Driver),
            "2" | "tier2" | "tier-2" | "system" | "daemon" => Ok(ArtifactClass::Tier2System),
            "3" | "tier3" | "tier-3" | "app" | "pkg" => Ok(ArtifactClass::Tier3App),
            "4" | "tier4" | "tier-4" | "tls" => Err(CliError::CheckFailed(
                "Tier-4 TLS policy cannot be used as a code artifact class".into(),
            )),
            other => Err(CliError::InvalidArg(format!(
                "unknown artifact tier '{other}' (expected tier0, tier1, tier2, or tier3)"
            ))),
        };
    }

    if let Some(m) = manifest {
        for ep in &m.entrypoints {
            if let Some(cat) = &ep.category {
                match cat.trim().to_ascii_lowercase().as_str() {
                    "kernel" | "boot" => return Ok(ArtifactClass::Tier0Kernel),
                    "driver" | "firmware" => return Ok(ArtifactClass::Tier1Driver),
                    "system" | "daemon" => return Ok(ArtifactClass::Tier2System),
                    _ => {}
                }
            }
        }
    }

    Ok(ArtifactClass::Tier3App)
}

pub const fn artifact_class_str(class: ArtifactClass) -> &'static str {
    match class {
        ArtifactClass::Tier0Kernel => "tier0_kernel",
        ArtifactClass::Tier1Driver => "tier1_driver",
        ArtifactClass::Tier2System => "tier2_system",
        ArtifactClass::Tier3App => "tier3_app",
    }
}

/// Runs full local 5-Tier PKI validation (Root + Tier CAs + CRLs + EKU + validity + policy).
pub fn verify_x509_for_artifact(
    cert_path: &Path,
    explicit_pki_dir: Option<&Path>,
    hub_url: Option<&str>,
    artifact_class: ArtifactClass,
) -> Result<(LoadedX509Cert, VerifiedChain)> {
    let now_unix = now_unix_secs();
    let loaded = load_x509_cert_and_chain(cert_path)?;
    let pki_dir = resolve_pki_dir(explicit_pki_dir, Some(cert_path))?;
    let mut store = load_local_pki_store(&pki_dir, now_unix)?;

    // Enforce 5-Tier policy, EKU, validity, and local CRLs before contacting the hub.
    let verified = store.verify_code_signing_chain(
        &loaded.leaf,
        &loaded.intermediates,
        artifact_class,
        now_unix,
    )?;

    if let Some(hub) = hub_url
        && !hub.trim().is_empty()
    {
        if fetch_and_apply_hub_crl(&mut store, hub)? {
            let verified_after_crl = store.verify_code_signing_chain(
                &loaded.leaf,
                &loaded.intermediates,
                artifact_class,
                now_unix,
            )?;
            return Ok((loaded, verified_after_crl));
        }
    }

    Ok((loaded, verified))
}
