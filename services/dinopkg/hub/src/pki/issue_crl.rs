use std::fs;
use std::path::{Path, PathBuf};

use dinopkg_core::{
    ArtifactClass, OID_DINOFORGE_TIER_3, PkiTier, X509Certificate, X509Crl, parse_pem_blocks,
};
use sha2::{Digest, Sha256};

use crate::db::{CrlStateRecord, RegistryDb, X509CertRecord};
use crate::error::{HubError, Result};
use super::{HubPki, KeyInput};
use super::helpers::{
    generate_positive_serial_hex, now_secs, path_str, run_openssl, run_openssl_stdout,
    validate_common_name,
};

struct TempWorkDir {
    path: PathBuf,
}

impl TempWorkDir {
    fn new(tag: &str) -> Result<Self> {
        let path = std::env::temp_dir().join(format!("dinopkg-pki-{tag}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

impl HubPki {
    /// Ensures `crl_state` in SQLite WAL is initialized with CRL #1 when Tier-3 CA is present.
    pub fn ensure_initial_crl(&self, db: &RegistryDb) -> Result<Option<CrlStateRecord>> {
        if let Some(existing) = db.get_crl_state()? {
            return Ok(Some(existing));
        }
        if !self.has_tier3_issuer() {
            return Ok(None);
        }
        let revoked = db.list_revoked_x509_certs()?;
        let crl_pem = self.generate_crl_pem(&revoked, 1)?;
        let rec = db.upsert_crl_state(1, &crl_pem)?;
        Ok(Some(rec))
    }

    /// Mints an ECDSA P-384 Tier-3 (`1.3.6.1.4.1.61337.1.3`, `codeSigning`, `CA:FALSE`) leaf cert.
    pub fn issue_tier3_cert(
        &self,
        publisher_id: &str,
        common_name: &str,
        key_input: KeyInput<'_>,
        validity_days: u32,
        issued_by_fp: Option<&str>,
    ) -> Result<X509CertRecord> {
        validate_common_name(common_name)?;
        if validity_days == 0 || validity_days > 3650 {
            return Err(HubError::BadRequest(
                "validity_days must be in 1..=3650".to_owned(),
            ));
        }

        let (tier3_pem, tier3_key_pem) = match (&self.tier3_ca_pem, &self.tier3_ca_key_pem) {
            (Some(c), Some(k)) => (c.as_str(), k.as_str()),
            _ => {
                return Err(HubError::Forbidden(
                    "Tier-3 issuing CA certificate/key not configured on this hub".to_owned(),
                ));
            }
        };

        let _guard = self
            .ca_lock
            .lock()
            .map_err(|_| HubError::Internal("PKI CA mutex poisoned".to_owned()))?;

        let work = TempWorkDir::new("issue")?;
        let ca_crt_path = work.path().join("tier3.crt");
        let ca_key_path = work.path().join("tier3.key");
        let ext_path = work.path().join("leaf.ext");
        let out_crt_path = work.path().join("leaf.crt");

        fs::write(&ca_crt_path, tier3_pem)?;
        fs::write(&ca_key_path, tier3_key_pem)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ca_key_path, fs::Permissions::from_mode(0o600))?;
        }

        let ext_cfg = format!(
            "basicConstraints = critical, CA:FALSE\n\
             keyUsage = critical, digitalSignature\n\
             extendedKeyUsage = critical, codeSigning\n\
             certificatePolicies = {OID_DINOFORGE_TIER_3}\n"
        );
        fs::write(&ext_path, ext_cfg)?;

        let serial_hex = generate_positive_serial_hex();
        let serial_arg = format!("0x{serial_hex}");
        let days_arg = validity_days.to_string();
        let subj_arg = format!("/O=DinoForgeOS/CN={common_name}");

        match key_input {
            KeyInput::CsrPem(csr_pem) => {
                if !csr_pem.contains("-----BEGIN CERTIFICATE REQUEST-----") {
                    return Err(HubError::BadRequest(
                        "csr_pem must contain -----BEGIN CERTIFICATE REQUEST-----".to_owned(),
                    ));
                }
                let csr_path = work.path().join("req.csr");
                fs::write(&csr_path, csr_pem)?;
                run_openssl(
                    &["req", "-in", path_str(&csr_path)?, "-verify", "-noout"],
                    work.path(),
                    "CSR verification failed",
                )?;
                run_openssl(
                    &[
                        "x509",
                        "-req",
                        "-sha384",
                        "-in",
                        path_str(&csr_path)?,
                        "-CA",
                        path_str(&ca_crt_path)?,
                        "-CAkey",
                        path_str(&ca_key_path)?,
                        "-set_serial",
                        &serial_arg,
                        "-days",
                        &days_arg,
                        "-extfile",
                        path_str(&ext_path)?,
                        "-subj",
                        &subj_arg,
                        "-out",
                        path_str(&out_crt_path)?,
                    ],
                    work.path(),
                    "failed to sign Tier-3 certificate from CSR",
                )?;
            }
            KeyInput::PublicKeyPem(pubkey_pem) => {
                if !pubkey_pem.contains("-----BEGIN PUBLIC KEY-----") {
                    return Err(HubError::BadRequest(
                        "public_key_pem must contain -----BEGIN PUBLIC KEY-----".to_owned(),
                    ));
                }
                let pub_path = work.path().join("pub.pem");
                let dummy_key_path = work.path().join("dummy.key");
                let dummy_csr_path = work.path().join("dummy.csr");
                fs::write(&pub_path, pubkey_pem)?;

                // Validate public key PEM parses cleanly via OpenSSL.
                run_openssl(
                    &["pkey", "-pubin", "-in", path_str(&pub_path)?, "-noout"],
                    work.path(),
                    "invalid public_key_pem",
                )?;
                run_openssl(
                    &[
                        "ecparam",
                        "-name",
                        "secp384r1",
                        "-genkey",
                        "-noout",
                        "-out",
                        path_str(&dummy_key_path)?,
                    ],
                    work.path(),
                    "failed to create ephemeral CSR key",
                )?;
                run_openssl(
                    &[
                        "req",
                        "-new",
                        "-sha384",
                        "-key",
                        path_str(&dummy_key_path)?,
                        "-subj",
                        &subj_arg,
                        "-out",
                        path_str(&dummy_csr_path)?,
                    ],
                    work.path(),
                    "failed to build CSR",
                )?;
                run_openssl(
                    &[
                        "x509",
                        "-req",
                        "-sha384",
                        "-in",
                        path_str(&dummy_csr_path)?,
                        "-force_pubkey",
                        path_str(&pub_path)?,
                        "-CA",
                        path_str(&ca_crt_path)?,
                        "-CAkey",
                        path_str(&ca_key_path)?,
                        "-set_serial",
                        &serial_arg,
                        "-days",
                        &days_arg,
                        "-extfile",
                        path_str(&ext_path)?,
                        "-out",
                        path_str(&out_crt_path)?,
                    ],
                    work.path(),
                    "failed to sign Tier-3 certificate from public_key_pem",
                )?;
            }
        }

        let cert_pem = fs::read_to_string(&out_crt_path)?;
        let parsed = X509Certificate::from_pem_or_der(cert_pem.as_bytes())?;

        // Extract canonical SubjectPublicKeyInfo DER to compute spki_sha256.
        let spki_pem = run_openssl_stdout(
            &["x509", "-in", path_str(&out_crt_path)?, "-pubkey", "-noout"],
            work.path(),
            "failed to extract SPKI",
        )?;
        let spki_ders = parse_pem_blocks(&spki_pem, "PUBLIC KEY")?;
        let spki_der = spki_ders
            .first()
            .ok_or_else(|| HubError::Internal("missing PUBLIC KEY block from x509".to_owned()))?;
        let spki_sha256 = hex::encode(Sha256::digest(spki_der));

        let now_unix = now_secs();
        let chain_pem = format!("{}\n{}", tier3_pem.trim_end(), self.root_ca_pem.trim_end());
        let intermediates = parse_pem_blocks(&chain_pem, "CERTIFICATE")?
            .into_iter()
            .map(|der| X509Certificate::from_der(&der))
            .collect::<dinopkg_core::Result<Vec<_>>>()?;

        self.base_store.verify_code_signing_chain(
            &parsed,
            &intermediates,
            ArtifactClass::Tier3App,
            now_unix,
        )?;

        Ok(X509CertRecord {
            serial_hex: parsed.serial_hex(),
            publisher_id: publisher_id.to_owned(),
            subject_cn: parsed.subject_cn.unwrap_or_else(|| common_name.to_owned()),
            tier: PkiTier::Tier3App as u8,
            policy_oid: OID_DINOFORGE_TIER_3.to_owned(),
            spki_sha256,
            cert_pem,
            chain_pem,
            issued_at_ms: parsed.not_before.saturating_mul(1_000),
            expires_at_ms: parsed.not_after.saturating_mul(1_000),
            revoked_at_ms: None,
            revoke_reason: None,
            issued_by_fp: issued_by_fp.map(str::to_owned),
        })
    }

    /// Regenerates and signs the Tier-3 PEM CRL from all revoked `x509_certs` rows.
    pub fn regenerate_crl(&self, db: &RegistryDb) -> Result<CrlStateRecord> {
        let next_num = db
            .get_crl_state()?
            .map_or(1, |cur| cur.crl_number.saturating_add(1));
        let revoked = db.list_revoked_x509_certs()?;
        let crl_pem = self.generate_crl_pem(&revoked, next_num)?;
        db.upsert_crl_state(next_num, &crl_pem)
    }

    fn generate_crl_pem(&self, revoked: &[X509CertRecord], crl_number: u64) -> Result<String> {
        let (tier3_cert, tier3_pem, tier3_key_pem) = (
            self.tier3_ca.as_ref().ok_or_else(|| {
                HubError::Forbidden("Tier-3 issuing CA certificate not configured".to_owned())
            })?,
            self.tier3_ca_pem.as_deref().ok_or_else(|| {
                HubError::Forbidden("Tier-3 issuing CA PEM not configured".to_owned())
            })?,
            self.tier3_ca_key_pem.as_deref().ok_or_else(|| {
                HubError::Forbidden("Tier-3 issuing CA key not configured".to_owned())
            })?,
        );

        let _guard = self
            .ca_lock
            .lock()
            .map_err(|_| HubError::Internal("PKI CA mutex poisoned".to_owned()))?;

        let work = TempWorkDir::new("crl")?;
        let crl_db_dir = work.path().join("crl_db");
        fs::create_dir_all(&crl_db_dir)?;
        fs::write(crl_db_dir.join("index.txt"), "")?;
        fs::write(crl_db_dir.join("crlnumber"), format!("{crl_number:02x}\n"))?;

        let ca_crt_path = work.path().join("tier3.crt");
        let ca_key_path = work.path().join("tier3.key");
        let ca_cnf_path = work.path().join("ca.cnf");
        let out_crl_path = work.path().join("tier3.crl");

        fs::write(&ca_crt_path, tier3_pem)?;
        fs::write(&ca_key_path, tier3_key_pem)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ca_key_path, fs::Permissions::from_mode(0o600))?;
        }

        let ca_cnf = format!(
            "[ ca ]\n\
             default_ca = CA_default\n\
             [ CA_default ]\n\
             database = {db}/index.txt\n\
             crlnumber = {db}/crlnumber\n\
             default_md = sha384\n\
             default_crl_days = 30\n",
            db = crl_db_dir.display()
        );
        fs::write(&ca_cnf_path, ca_cnf)?;

        for (i, rec) in revoked.iter().enumerate() {
            let cert_file = work.path().join(format!("rev_{i}.crt"));
            fs::write(&cert_file, &rec.cert_pem)?;
            run_openssl(
                &[
                    "ca",
                    "-config",
                    path_str(&ca_cnf_path)?,
                    "-revoke",
                    path_str(&cert_file)?,
                    "-cert",
                    path_str(&ca_crt_path)?,
                    "-keyfile",
                    path_str(&ca_key_path)?,
                ],
                work.path(),
                "failed to record certificate revocation in OpenSSL CRL database",
            )?;
        }

        run_openssl(
            &[
                "ca",
                "-config",
                path_str(&ca_cnf_path)?,
                "-gencrl",
                "-cert",
                path_str(&ca_crt_path)?,
                "-keyfile",
                path_str(&ca_key_path)?,
                "-out",
                path_str(&out_crl_path)?,
            ],
            work.path(),
            "failed to generate signed Tier-3 CRL",
        )?;

        let crl_pem = fs::read_to_string(&out_crl_path)?;
        let parsed_crl = X509Crl::from_pem_or_der(crl_pem.as_bytes())?;
        parsed_crl.verify_signature_by(tier3_cert)?;
        Ok(crl_pem)
    }
}
