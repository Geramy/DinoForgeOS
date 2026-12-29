use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_core::{
    ArtifactClass, DinopkgError, OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2,
    OID_DINOFORGE_TIER_3, OID_DINOFORGE_TIER_4, PkiTier, PkiTrustStore, TlsUsage, X509Certificate,
    X509Crl,
};

fn temp_pki_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinopkg_x509_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_openssl(args: &[&str], cwd: &Path) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("openssl CLI must be available for X.509 fixture generation");
    assert!(
        out.status.success(),
        "openssl {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn gen_p384_key(dir: &Path, name: &str) {
    run_openssl(
        &[
            "ecparam",
            "-name",
            "secp384r1",
            "-genkey",
            "-noout",
            "-out",
            &format!("{name}.key"),
        ],
        dir,
    );
}

fn issue_cert(
    dir: &Path,
    name: &str,
    cn: &str,
    ext_cfg: &str,
    ca_cert: Option<&str>,
    ca_key: Option<&str>,
    serial_hex: &str,
    days: &str,
) {
    gen_p384_key(dir, name);
    let csr_path = format!("{name}.csr");
    let key_path = format!("{name}.key");
    let crt_path = format!("{name}.crt");
    let ext_path = format!("{name}.ext");
    fs::write(dir.join(&ext_path), ext_cfg).unwrap();

    run_openssl(
        &[
            "req",
            "-new",
            "-sha384",
            "-key",
            &key_path,
            "-subj",
            &format!("/O=DinoForgeOS/CN={cn}"),
            "-out",
            &csr_path,
        ],
        dir,
    );

    match (ca_cert, ca_key) {
        (None, None) => {
            run_openssl(
                &[
                    "x509",
                    "-req",
                    "-sha384",
                    "-in",
                    &csr_path,
                    "-signkey",
                    &key_path,
                    "-set_serial",
                    serial_hex,
                    "-days",
                    days,
                    "-extfile",
                    &ext_path,
                    "-out",
                    &crt_path,
                ],
                dir,
            );
        }
        (Some(cc), Some(ck)) => {
            run_openssl(
                &[
                    "x509",
                    "-req",
                    "-sha384",
                    "-in",
                    &csr_path,
                    "-CA",
                    cc,
                    "-CAkey",
                    ck,
                    "-set_serial",
                    serial_hex,
                    "-days",
                    days,
                    "-extfile",
                    &ext_path,
                    "-out",
                    &crt_path,
                ],
                dir,
            );
        }
        _ => unreachable!(),
    }
}

fn build_five_tier_openssl_fixture(dir: &Path) {
    // Root CA
    issue_cert(
        dir,
        "root-ca",
        "DinoForgeOS Root CA",
        "basicConstraints = critical, CA:TRUE, pathlen:1\n\
         keyUsage = critical, keyCertSign, cRLSign\n",
        None,
        None,
        "0x01",
        "3650",
    );

    // Tier 0..3 Intermediate CAs + Code-Signing Leaves
    for (tier_num, oid, cn) in [
        (0, OID_DINOFORGE_TIER_0, "DinoForgeOS Tier 0 Kernel CA"),
        (1, OID_DINOFORGE_TIER_1, "DinoForgeOS Tier 1 Driver CA"),
        (2, OID_DINOFORGE_TIER_2, "DinoForgeOS Tier 2 System CA"),
        (3, OID_DINOFORGE_TIER_3, "DinoForgeOS Tier 3 App CA"),
    ] {
        let ca_name = format!("tier{tier_num}");
        let ca_ext = format!(
            "basicConstraints = critical, CA:TRUE, pathlen:0\n\
             keyUsage = critical, keyCertSign, cRLSign\n\
             certificatePolicies = {oid}\n"
        );
        issue_cert(
            dir,
            &ca_name,
            cn,
            &ca_ext,
            Some("root-ca.crt"),
            Some("root-ca.key"),
            &format!("0x1{tier_num}"),
            "1825",
        );

        let leaf_name = format!("leaf{tier_num}");
        let leaf_ext = format!(
            "basicConstraints = critical, CA:FALSE\n\
             keyUsage = critical, digitalSignature\n\
             extendedKeyUsage = critical, codeSigning\n\
             certificatePolicies = {oid}\n"
        );
        issue_cert(
            dir,
            &leaf_name,
            &format!("Signer Tier {tier_num}"),
            &leaf_ext,
            Some(&format!("{ca_name}.crt")),
            Some(&format!("{ca_name}.key")),
            &format!("0x2{tier_num}"),
            "365",
        );
    }

    // Tier 4 TLS Intermediate CA + TLS Leaf (NO codeSigning!)
    let t4_ext = format!(
        "basicConstraints = critical, CA:TRUE, pathlen:0\n\
         keyUsage = critical, keyCertSign, cRLSign\n\
         certificatePolicies = {OID_DINOFORGE_TIER_4}\n"
    );
    issue_cert(
        dir,
        "tier4",
        "DinoForgeOS Tier 4 TLS CA",
        &t4_ext,
        Some("root-ca.crt"),
        Some("root-ca.key"),
        "0x14",
        "1825",
    );

    let tls_leaf_ext = format!(
        "basicConstraints = critical, CA:FALSE\n\
         keyUsage = critical, digitalSignature, keyEncipherment\n\
         extendedKeyUsage = critical, serverAuth, clientAuth\n\
         certificatePolicies = {OID_DINOFORGE_TIER_4}\n"
    );
    issue_cert(
        dir,
        "leaf4",
        "hub.dinoforge.org",
        &tls_leaf_ext,
        Some("tier4.crt"),
        Some("tier4.key"),
        "0x24",
        "365",
    );

    // Extra Tier-3 leaf to revoke via OpenSSL CRL
    let rev_leaf_ext = format!(
        "basicConstraints = critical, CA:FALSE\n\
         keyUsage = critical, digitalSignature\n\
         extendedKeyUsage = critical, codeSigning\n\
         certificatePolicies = {OID_DINOFORGE_TIER_3}\n"
    );
    issue_cert(
        dir,
        "leaf3_revoked",
        "Compromised Publisher",
        &rev_leaf_ext,
        Some("tier3.crt"),
        Some("tier3.key"),
        "0x3399",
        "365",
    );

    // Generate OpenSSL CRL signed by tier3 CA revoking leaf3_revoked (serial 0x3399)
    fs::create_dir_all(dir.join("crl_db")).unwrap();
    fs::write(dir.join("crl_db/index.txt"), "").unwrap();
    fs::write(dir.join("crl_db/crlnumber"), "01\n").unwrap();
    let ca_cnf = format!(
        "[ ca ]\n\
         default_ca = CA_default\n\
         [ CA_default ]\n\
         database = {db}/index.txt\n\
         crlnumber = {db}/crlnumber\n\
         default_md = sha384\n\
         default_crl_days = 30\n",
        db = dir.join("crl_db").display()
    );
    fs::write(dir.join("ca.cnf"), ca_cnf).unwrap();
    run_openssl(
        &[
            "ca",
            "-config",
            "ca.cnf",
            "-revoke",
            "leaf3_revoked.crt",
            "-cert",
            "tier3.crt",
            "-keyfile",
            "tier3.key",
        ],
        dir,
    );
    run_openssl(
        &[
            "ca",
            "-config",
            "ca.cnf",
            "-gencrl",
            "-cert",
            "tier3.crt",
            "-keyfile",
            "tier3.key",
            "-out",
            "tier3.crl",
        ],
        dir,
    );
}

#[test]
fn verifies_five_tier_openssl_p384_chains_payloads_and_enforces_tier_isolation() {
    let dir = temp_pki_dir("five_tier");
    build_five_tier_openssl_fixture(&dir);

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let store = PkiTrustStore::load_from_dir(&dir, now_unix).unwrap();
    assert_eq!(store.tier_cas.len(), 5);
    assert_eq!(store.crls.len(), 1);

    let load_cert = |name: &str| {
        X509Certificate::from_pem_or_der(&fs::read(dir.join(format!("{name}.crt"))).unwrap())
            .unwrap()
    };

    let leaf0 = load_cert("leaf0");
    let leaf1 = load_cert("leaf1");
    let leaf2 = load_cert("leaf2");
    let leaf3 = load_cert("leaf3");
    let leaf4 = load_cert("leaf4");
    let leaf3_revoked = load_cert("leaf3_revoked");

    // 1. Positive verification across all 5 tiers.
    assert_eq!(
        store
            .verify_code_signing_chain(&leaf0, &[], ArtifactClass::Tier0Kernel, now_unix)
            .unwrap()
            .tier,
        PkiTier::Tier0Kernel
    );
    assert_eq!(
        store
            .verify_code_signing_chain(&leaf1, &[], ArtifactClass::Tier1Driver, now_unix)
            .unwrap()
            .tier,
        PkiTier::Tier1Driver
    );
    assert_eq!(
        store
            .verify_code_signing_chain(&leaf2, &[], ArtifactClass::Tier2System, now_unix)
            .unwrap()
            .tier,
        PkiTier::Tier2System
    );
    assert_eq!(
        store
            .verify_code_signing_chain(&leaf3, &[], ArtifactClass::Tier3App, now_unix)
            .unwrap()
            .tier,
        PkiTier::Tier3App
    );
    assert_eq!(
        store
            .verify_tls_chain(&leaf4, &[], TlsUsage::ServerAuth, now_unix)
            .unwrap()
            .tier,
        PkiTier::Tier4Tls
    );
    assert_eq!(
        store
            .verify_tls_chain(&leaf4, &[], TlsUsage::ClientAuth, now_unix)
            .unwrap()
            .tier,
        PkiTier::Tier4Tls
    );

    // 2. Verify real OpenSSL ECDSA P-384 detached artifact signature!
    let payload = b"DinoForgeOS kernel vmlinux-0.1.0 artifact bytes";
    fs::write(dir.join("artifact.bin"), payload).unwrap();
    run_openssl(
        &[
            "dgst",
            "-sha384",
            "-sign",
            "leaf0.key",
            "-out",
            "artifact.sig",
            "artifact.bin",
        ],
        &dir,
    );
    let sig_der = fs::read(dir.join("artifact.sig")).unwrap();
    store
        .verify_artifact_signature(&leaf0, &[], ArtifactClass::Tier0Kernel, payload, &sig_der, now_unix)
        .unwrap();

    // Tampered payload fails ECDSA P-384 verification.
    assert!(
        store
            .verify_artifact_signature(
                &leaf0,
                &[],
                ArtifactClass::Tier0Kernel,
                b"tampered",
                &sig_der,
                now_unix
            )
            .is_err()
    );

    // 3. HARD REJECT: Tier-3 attempting to sign Tier0Kernel, Tier1Driver, or Tier2System!
    for forbidden_class in [
        ArtifactClass::Tier0Kernel,
        ArtifactClass::Tier1Driver,
        ArtifactClass::Tier2System,
    ] {
        let err = store
            .verify_code_signing_chain(&leaf3, &[], forbidden_class, now_unix)
            .unwrap_err();
        assert!(
            matches!(err, DinopkgError::PkiPolicyViolation(_)),
            "Tier-3 must be rejected for {forbidden_class:?}, got {err:?}"
        );
    }

    // 4. HARD REJECT: Tier-4 TLS cert attempting to sign ANY code/package/artifact!
    for code_class in [
        ArtifactClass::Tier0Kernel,
        ArtifactClass::Tier1Driver,
        ArtifactClass::Tier2System,
        ArtifactClass::Tier3App,
    ] {
        let err = store
            .verify_code_signing_chain(&leaf4, &[], code_class, now_unix)
            .unwrap_err();
        assert!(
            matches!(err, DinopkgError::PkiPolicyViolation(_)),
            "Tier-4 TLS must be rejected for {code_class:?}, got {err:?}"
        );
    }

    // 5. HARD REJECT: Revoked serial in CRL!
    assert!(store.is_serial_revoked(&leaf3_revoked.serial_number));
    let rev_err = store
        .verify_code_signing_chain(&leaf3_revoked, &[], ArtifactClass::Tier3App, now_unix)
        .unwrap_err();
    assert!(
        matches!(rev_err, DinopkgError::CertificateRevoked(_)),
        "expected CertificateRevoked, got {rev_err:?}"
    );

    // 6. HARD REJECT: Expired / not-yet-valid window!
    assert!(
        store
            .verify_code_signing_chain(&leaf3, &[], ArtifactClass::Tier3App, 100)
            .is_err()
    );
    assert!(
        store
            .verify_code_signing_chain(&leaf3, &[], ArtifactClass::Tier3App, now_unix + 400 * 86400)
            .is_err()
    );

    // 7. HARD REJECT: Tier-4 TLS cert issued WITH codeSigning EKU must fail verify_tls_chain!
    let bad_tls_ext = format!(
        "basicConstraints = critical, CA:FALSE\n\
         keyUsage = critical, digitalSignature\n\
         extendedKeyUsage = critical, serverAuth, codeSigning\n\
         certificatePolicies = {OID_DINOFORGE_TIER_4}\n"
    );
    issue_cert(
        &dir,
        "bad_tls_codesign",
        "bad-tls.dinoforge.org",
        &bad_tls_ext,
        Some("tier4.crt"),
        Some("tier4.key"),
        "0x4499",
        "365",
    );
    let bad_tls = load_cert("bad_tls_codesign");
    assert!(matches!(
        store.verify_tls_chain(&bad_tls, &[], TlsUsage::ServerAuth, now_unix),
        Err(DinopkgError::PkiPolicyViolation(_))
    ));

    // 8. HARD REJECT: CRL tampering fails CRL signature check!
    let crl = X509Crl::from_pem_or_der(&fs::read(dir.join("tier3.crl")).unwrap()).unwrap();
    let mut bad_crl = crl;
    bad_crl.signature_bytes[10] ^= 0xFF;
    let mut store2 = store;
    assert!(store2.add_verified_crl(bad_crl).is_err());

    let _ = fs::remove_dir_all(&dir);
}
