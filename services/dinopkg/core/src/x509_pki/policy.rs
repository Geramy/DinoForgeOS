use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::cert::{ArtifactClass, PkiTier, TlsUsage, X509Certificate};
use super::chain::{resolve_single_tier, validate_intermediate_ca, validate_root_ca, verify_chain_common};
use super::crl::X509Crl;
use crate::error::{DinopkgError, Result};

/// Verified certificate chain output from the 5-Tier PKI Policy Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedChain {
    pub leaf: X509Certificate,
    pub intermediates: Vec<X509Certificate>,
    pub tier: PkiTier,
}

/// DinoForgeOS 5-Tier PKI Trust Store & Policy Engine.
#[derive(Debug, Clone)]
pub struct PkiTrustStore {
    pub root_ca: X509Certificate,
    pub tier_cas: BTreeMap<PkiTier, X509Certificate>,
    pub crls: Vec<X509Crl>,
}

impl PkiTrustStore {
    /// Initializes a 5-Tier PKI trust store from a verified Root CA (`CN=DinoForgeOS Root CA`).
    pub fn new(root_ca: X509Certificate, now_unix: u64) -> Result<Self> {
        validate_root_ca(&root_ca, now_unix)?;
        Ok(Self {
            root_ca,
            tier_cas: BTreeMap::new(),
            crls: Vec::new(),
        })
    }

    /// Loads `/etc/dinoforge/pki/` (`root-ca.crt` or `dinoforge-root-ca.crt`, `tier{0..4}.crt`, and `*.crl`).
    pub fn load_from_dir(dir: &Path, now_unix: u64) -> Result<Self> {
        let root_path = if dir.join("root-ca.crt").is_file() {
            dir.join("root-ca.crt")
        } else if dir.join("dinoforge-root-ca.crt").is_file() {
            dir.join("dinoforge-root-ca.crt")
        } else {
            return Err(DinopkgError::X509(format!(
                "missing root-ca.crt in '{}'",
                dir.display()
            )));
        };
        let root_ca = X509Certificate::from_pem_or_der(&fs::read(root_path)?)?;
        let mut store = Self::new(root_ca, now_unix)?;

        let tier_files = [
            (PkiTier::Tier0Kernel, "tier0.crt"),
            (PkiTier::Tier1Driver, "tier1.crt"),
            (PkiTier::Tier2System, "tier2.crt"),
            (PkiTier::Tier3App, "tier3.crt"),
            (PkiTier::Tier4Tls, "tier4.crt"),
        ];
        for (tier, fname) in tier_files {
            let p = dir.join(fname);
            if p.is_file() {
                let ca = X509Certificate::from_pem_or_der(&fs::read(&p)?)?;
                store.add_tier_ca(tier, ca, now_unix)?;
            }
        }

        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("crl") {
                    let crl = X509Crl::from_pem_or_der(&fs::read(&p)?)?;
                    store.add_verified_crl(crl)?;
                }
            }
        }
        let crl_subdir = dir.join("crl");
        if crl_subdir.is_dir()
            && let Ok(entries) = fs::read_dir(crl_subdir)
        {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("crl") {
                    let crl = X509Crl::from_pem_or_der(&fs::read(&p)?)?;
                    store.add_verified_crl(crl)?;
                }
            }
        }

        Ok(store)
    }

    /// Registers a verified Tier Intermediate CA (`tier{0..4}.crt`).
    pub fn add_tier_ca(
        &mut self,
        expected_tier: PkiTier,
        ca: X509Certificate,
        now_unix: u64,
    ) -> Result<()> {
        validate_intermediate_ca(&ca, &self.root_ca, Some(expected_tier), 0, now_unix)?;
        self.tier_cas.insert(expected_tier, ca);
        Ok(())
    }

    /// Verifies and registers a signed CRL issued by either the Root CA or a known Tier CA.
    pub fn add_verified_crl(&mut self, crl: X509Crl) -> Result<()> {
        if crl.issuer_raw == self.root_ca.subject_raw {
            crl.verify_signature_by(&self.root_ca)?;
            self.crls.push(crl);
            return Ok(());
        }
        for ca in self.tier_cas.values() {
            if crl.issuer_raw == ca.subject_raw {
                crl.verify_signature_by(ca)?;
                self.crls.push(crl);
                return Ok(());
            }
        }
        Err(DinopkgError::X509(
            "CRL issuer does not match any trusted CA in PkiTrustStore".to_owned(),
        ))
    }

    /// Checks whether `serial` is revoked in any registered verified CRL.
    pub fn is_serial_revoked(&self, serial: &[u8]) -> bool {
        self.crls.iter().any(|crl| crl.is_serial_revoked(serial))
    }

    /// Verifies a code/package signing certificate chain against `artifact_class`,
    /// enforcing 5-Tier isolation, `id-kp-codeSigning`, BasicConstraints, CRL revocation, and validity.
    pub fn verify_code_signing_chain(
        &self,
        leaf: &X509Certificate,
        intermediates: &[X509Certificate],
        artifact_class: ArtifactClass,
        now_unix: u64,
    ) -> Result<VerifiedChain> {
        let leaf_tiers = leaf.pki_tiers();
        if leaf_tiers.contains(&PkiTier::Tier4Tls) {
            return Err(DinopkgError::PkiPolicyViolation(
                "Tier-4 TLS certificate (1.3.6.1.4.1.61337.1.4) is strictly forbidden from code signing"
                    .to_owned(),
            ));
        }
        if !leaf.has_code_signing_eku() {
            return Err(DinopkgError::PkiPolicyViolation(
                "code-signing certificate missing required id-kp-codeSigning EKU".to_owned(),
            ));
        }

        let required_tier = artifact_class.required_tier();
        let leaf_tier = resolve_single_tier(leaf, "leaf")?;
        if leaf_tier != required_tier {
            return Err(DinopkgError::PkiPolicyViolation(format!(
                "tier mismatch: leaf certificate has policy {} ({:?}), but artifact requires {} ({:?})",
                leaf_tier.oid_str(),
                leaf_tier,
                required_tier.oid_str(),
                required_tier
            )));
        }

        let chain_intermediates =
            verify_chain_common(self, leaf, intermediates, Some(required_tier), now_unix)?;

        Ok(VerifiedChain {
            leaf: leaf.clone(),
            intermediates: chain_intermediates,
            tier: leaf_tier,
        })
    }

    /// Verifies a Tier-4 TLS certificate chain (`serverAuth` / `clientAuth`),
    /// enforcing that `id-kp-codeSigning` is ABSENT and policy is `1.3.6.1.4.1.61337.1.4`.
    pub fn verify_tls_chain(
        &self,
        leaf: &X509Certificate,
        intermediates: &[X509Certificate],
        usage: TlsUsage,
        now_unix: u64,
    ) -> Result<VerifiedChain> {
        if leaf.has_code_signing_eku() {
            return Err(DinopkgError::PkiPolicyViolation(
                "Tier-4 TLS certificate must NOT carry id-kp-codeSigning EKU".to_owned(),
            ));
        }
        let leaf_tier = resolve_single_tier(leaf, "leaf")?;
        if leaf_tier != PkiTier::Tier4Tls {
            return Err(DinopkgError::PkiPolicyViolation(format!(
                "TLS verification requires Tier-4 policy ({}), found {}",
                PkiTier::Tier4Tls.oid_str(),
                leaf_tier.oid_str()
            )));
        }
        match usage {
            TlsUsage::ServerAuth if !leaf.has_server_auth_eku() => {
                return Err(DinopkgError::PkiPolicyViolation(
                    "Tier-4 server TLS certificate missing id-kp-serverAuth EKU".to_owned(),
                ));
            }
            TlsUsage::ClientAuth if !leaf.has_client_auth_eku() => {
                return Err(DinopkgError::PkiPolicyViolation(
                    "Tier-4 client TLS certificate missing id-kp-clientAuth EKU".to_owned(),
                ));
            }
            _ => {}
        }

        let chain_intermediates =
            verify_chain_common(self, leaf, intermediates, Some(PkiTier::Tier4Tls), now_unix)?;

        Ok(VerifiedChain {
            leaf: leaf.clone(),
            intermediates: chain_intermediates,
            tier: PkiTier::Tier4Tls,
        })
    }

    /// Verifies the full 5-Tier code-signing chain AND verifies `signature_der` over `payload`.
    pub fn verify_artifact_signature(
        &self,
        leaf: &X509Certificate,
        intermediates: &[X509Certificate],
        artifact_class: ArtifactClass,
        payload: &[u8],
        signature_der: &[u8],
        now_unix: u64,
    ) -> Result<VerifiedChain> {
        let verified = self.verify_code_signing_chain(
            leaf,
            intermediates,
            artifact_class,
            now_unix,
        )?;
        verified
            .leaf
            .verify_payload_signature(payload, signature_der)?;
        Ok(verified)
    }
}
