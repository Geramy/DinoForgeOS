use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_client::{
    ClientError, PackageStore, TrustStore, ca_certificates_bundle_path, load_system_pki, run_cli,
};
use dinopkg_core::{
    Checkpoint, DinopkgError, DpkBuilder, MerkleTree, OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1,
    OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3, OID_DINOFORGE_TIER_4, PackageManifest,
    PackageSignatureEnvelope, SigningKey, key_id_from_pubkey,
};

fn temp_root(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinopkg_client_pki_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_openssl(args: &[&str], cwd: &Path) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("openssl CLI required");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn issue_p384_cert(
    dir: &Path,
    name: &str,
    cn: &str,
    ext_cfg: &str,
    ca_cert: Option<&str>,
    ca_key: Option<&str>,
    serial_hex: &str,
) {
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
    fs::write(dir.join(format!("{name}.ext")), ext_cfg).unwrap();
    run_openssl(
        &[
            "req",
            "-new",
            "-sha384",
            "-key",
            &format!("{name}.key"),
            "-subj",
            &format!("/O=DinoForgeOS/CN={cn}"),
            "-out",
            &format!("{name}.csr"),
        ],
        dir,
    );
    match (ca_cert, ca_key) {
        (None, None) => run_openssl(
            &[
                "x509",
                "-req",
                "-sha384",
                "-in",
                &format!("{name}.csr"),
                "-signkey",
                &format!("{name}.key"),
                "-set_serial",
                serial_hex,
                "-days",
                "365",
                "-extfile",
                &format!("{name}.ext"),
                "-out",
                &format!("{name}.crt"),
            ],
            dir,
        ),
        (Some(cc), Some(ck)) => run_openssl(
            &[
                "x509",
                "-req",
                "-sha384",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                cc,
                "-CAkey",
                ck,
                "-set_serial",
                serial_hex,
                "-days",
                "365",
                "-extfile",
                &format!("{name}.ext"),
                "-out",
                &format!("{name}.crt"),
            ],
            dir,
        ),
        _ => unreachable!(),
    }
}

#[test]
fn dino_client_enforces_five_tier_etc_dinoforge_pki_and_crl() {
    let root = temp_root("etc_pki");
    let pki_dir = root.join("etc/dinoforge/pki");
    let work_dir = root.join("work");
    fs::create_dir_all(&pki_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();

    // Generate Root CA + Tier 0..4 CAs + Tier 3 leaf + Tier 4 TLS leaf + CRL
    issue_p384_cert(
        &work_dir,
        "root-ca",
        "DinoForgeOS Root CA",
        "basicConstraints = critical, CA:TRUE, pathlen:1\nkeyUsage = critical, keyCertSign, cRLSign\n",
        None,
        None,
        "0x01",
    );
    for (n, oid) in [
        (0, OID_DINOFORGE_TIER_0),
        (1, OID_DINOFORGE_TIER_1),
        (2, OID_DINOFORGE_TIER_2),
        (3, OID_DINOFORGE_TIER_3),
        (4, OID_DINOFORGE_TIER_4),
    ] {
        issue_p384_cert(
            &work_dir,
            &format!("tier{n}"),
            &format!("DinoForgeOS Tier {n} CA"),
            &format!(
                "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\ncertificatePolicies = {oid}\n"
            ),
            Some("root-ca.crt"),
            Some("root-ca.key"),
            &format!("0x1{n}"),
        );
    }

    issue_p384_cert(
        &work_dir,
        "leaf3",
        "Publisher App Signer",
        &format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_3}\n"
        ),
        Some("tier3.crt"),
        Some("tier3.key"),
        "0x23",
    );
    issue_p384_cert(
        &work_dir,
        "leaf3_rev",
        "Revoked Publisher",
        &format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_3}\n"
        ),
        Some("tier3.crt"),
        Some("tier3.key"),
        "0x29",
    );
    issue_p384_cert(
        &work_dir,
        "leaf4_tls",
        "hub.dinoforge.org",
        &format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = critical, serverAuth, clientAuth\ncertificatePolicies = {OID_DINOFORGE_TIER_4}\n"
        ),
        Some("tier4.crt"),
        Some("tier4.key"),
        "0x24",
    );

    // Revoke leaf3_rev in tier3.crl
    fs::create_dir_all(work_dir.join("crl_db")).unwrap();
    fs::write(work_dir.join("crl_db/index.txt"), "").unwrap();
    fs::write(work_dir.join("crl_db/crlnumber"), "01\n").unwrap();
    fs::write(
        work_dir.join("ca.cnf"),
        format!(
            "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndatabase = {db}/index.txt\ncrlnumber = {db}/crlnumber\ndefault_md = sha384\ndefault_crl_days = 30\n",
            db = work_dir.join("crl_db").display()
        ),
    )
    .unwrap();
    run_openssl(
        &[
            "ca",
            "-config",
            "ca.cnf",
            "-revoke",
            "leaf3_rev.crt",
            "-cert",
            "tier3.crt",
            "-keyfile",
            "tier3.key",
        ],
        &work_dir,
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
        &work_dir,
    );

    // Populate /etc/dinoforge/pki/ public certs + CRL + ca-certificates.crt
    for fname in [
        "root-ca.crt",
        "tier0.crt",
        "tier1.crt",
        "tier2.crt",
        "tier3.crt",
        "tier4.crt",
        "tier3.crl",
    ] {
        fs::copy(work_dir.join(fname), pki_dir.join(fname)).unwrap();
    }
    fs::copy(
        work_dir.join("root-ca.crt"),
        pki_dir.join("ca-certificates.crt"),
    )
    .unwrap();

    let pki = load_system_pki(&root, None).unwrap().expect("PKI loaded");
    assert_eq!(pki.tier_cas.len(), 5);
    assert_eq!(pki.crls.len(), 1);
    assert!(ca_certificates_bundle_path(&root).is_some());

    assert_eq!(
        run_cli(&[
            "dino".into(),
            "--root".into(),
            root.display().to_string(),
            "pkg".into(),
            "pki".into(),
            "status".into(),
        ])
        .unwrap(),
        0
    );

    // Build a Tier-3 user app .dpk with Ed25519 dual-sig + Merkle proof + X.509 P-384 signature.
    let manifest = PackageManifest::parse_toml(
        r#"
name = "x509-app"
version = "1.0.0"
arch = "aarch64"
abi_version = 1
license = "MIT"
description = "5-Tier PKI verified app"
publisher_id = "org.dinoforge"
"#,
    )
    .unwrap();
    let mut builder = DpkBuilder::new(manifest.clone()).unwrap();
    builder
        .add_file("bin/x509-app", 0o755, true, b"\x7fELF-x509-app".to_vec())
        .unwrap();
    let archive = builder.build().unwrap();
    let dpk_bytes = archive.to_dpk_bytes().unwrap();
    let dpk_path = work_dir.join("x509-app.dpk");
    fs::write(&dpk_path, &dpk_bytes).unwrap();

    let pub_sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let reg_sk = SigningKey::from_bytes(&[0x72u8; 32]);
    let pub_id = key_id_from_pubkey(&pub_sk.verifying_key().to_bytes());
    let reg_id = key_id_from_pubkey(&reg_sk.verifying_key().to_bytes());

    let mut trust = TrustStore::default();
    trust
        .add_publisher_key(&pub_id, &pub_sk.verifying_key().to_bytes())
        .unwrap();
    trust
        .add_registry_key(&reg_id, &reg_sk.verifying_key().to_bytes())
        .unwrap();
    trust.save(&root).unwrap();

    let mut tree = MerkleTree::new();
    let mut env =
        PackageSignatureEnvelope::sign_publisher(&manifest, archive.archive_blake3, pub_id, &pub_sk)
            .unwrap();
    let idx = tree.append_leaf_hash(env.log_leaf_hash);
    env.countersign_registry(&manifest, reg_id, &reg_sk, idx, 1_767_000_000)
        .unwrap();
    let proof = tree.inclusion_proof(0).unwrap();
    let cp = Checkpoint::sign(
        "hub.dinoforge.org",
        tree.len(),
        tree.root(),
        1_767_000_001,
        &key_id_from_pubkey(&reg_sk.verifying_key().to_bytes()),
        &reg_sk,
    )
    .unwrap();

    fs::write(work_dir.join("env.json"), serde_json::to_vec(&env).unwrap()).unwrap();
    fs::write(
        work_dir.join("proof.json"),
        serde_json::to_vec(&proof).unwrap(),
    )
    .unwrap();
    fs::write(work_dir.join("cp.json"), serde_json::to_vec(&cp).unwrap()).unwrap();

    run_openssl(
        &[
            "dgst",
            "-sha384",
            "-sign",
            "leaf3.key",
            "-out",
            "dpk.sig3",
            "x509-app.dpk",
        ],
        &work_dir,
    );
    run_openssl(
        &[
            "dgst",
            "-sha384",
            "-sign",
            "leaf3_rev.key",
            "-out",
            "dpk.sig_rev",
            "x509-app.dpk",
        ],
        &work_dir,
    );
    run_openssl(
        &[
            "dgst",
            "-sha384",
            "-sign",
            "leaf4_tls.key",
            "-out",
            "dpk.sig4",
            "x509-app.dpk",
        ],
        &work_dir,
    );

    // 1. Valid Tier-3 install succeeds.
    assert_eq!(
        run_cli(&[
            "dino".into(),
            "--root".into(),
            root.display().to_string(),
            "pkg".into(),
            "install".into(),
            dpk_path.display().to_string(),
            "--envelope".into(),
            work_dir.join("env.json").display().to_string(),
            "--proof".into(),
            work_dir.join("proof.json").display().to_string(),
            "--checkpoint".into(),
            work_dir.join("cp.json").display().to_string(),
            "--x509-cert".into(),
            work_dir.join("leaf3.crt").display().to_string(),
            "--x509-sig".into(),
            work_dir.join("dpk.sig3").display().to_string(),
        ])
        .unwrap(),
        0
    );
    assert!(PackageStore::new(&root)
        .current_link()
        .join("bin/x509-app")
        .is_file());

    // 2. Tier-3 cert attempting to verify Tier-0 kernel or Tier-2 system MUST fail!
    let err_t0 = run_cli(&[
        "dino".into(),
        "--root".into(),
        root.display().to_string(),
        "pkg".into(),
        "verify".into(),
        dpk_path.display().to_string(),
        "--x509-cert".into(),
        work_dir.join("leaf3.crt").display().to_string(),
        "--x509-sig".into(),
        work_dir.join("dpk.sig3").display().to_string(),
        "--tier".into(),
        "0".into(),
    ])
    .unwrap_err();
    assert!(matches!(
        err_t0,
        ClientError::Core(DinopkgError::PkiPolicyViolation(_))
    ));

    // 3. Tier-4 TLS cert attempting to verify ANY package MUST fail!
    let err_t4 = run_cli(&[
        "dino".into(),
        "--root".into(),
        root.display().to_string(),
        "pkg".into(),
        "verify".into(),
        dpk_path.display().to_string(),
        "--x509-cert".into(),
        work_dir.join("leaf4_tls.crt").display().to_string(),
        "--x509-sig".into(),
        work_dir.join("dpk.sig4").display().to_string(),
        "--tier".into(),
        "3".into(),
    ])
    .unwrap_err();
    assert!(matches!(
        err_t4,
        ClientError::Core(DinopkgError::PkiPolicyViolation(_))
    ));

    // 4. Revoked Tier-3 cert in tier3.crl MUST fail!
    let err_rev = run_cli(&[
        "dino".into(),
        "--root".into(),
        root.display().to_string(),
        "pkg".into(),
        "verify".into(),
        dpk_path.display().to_string(),
        "--x509-cert".into(),
        work_dir.join("leaf3_rev.crt").display().to_string(),
        "--x509-sig".into(),
        work_dir.join("dpk.sig_rev").display().to_string(),
        "--tier".into(),
        "3".into(),
    ])
    .unwrap_err();
    assert!(matches!(
        err_rev,
        ClientError::Core(DinopkgError::CertificateRevoked(_))
    ));

    let _ = fs::remove_dir_all(&root);
}
