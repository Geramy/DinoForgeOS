use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use dinocfgc::atomic_lkg::read_blob_and_pki_file;
use dinocfgc::cli::run_dinocfgc_args;
use dinocfgc::elf_dso::{ElfTargetArch, inspect_libsysconfig_so};
use dinocfgc::pipeline::{CompileOptions, SysConfigPaths, compile_and_stage};
use dinocfgc::pki_tier1::{
    OracleAssetSignature, OracleSignResponse, PkiTrustAnchor, SYSCONFIG_PKI_SCHEMA,
    SysConfigPkiBundle, SysConfigPkiStatus, TIER1_DRIVER_OID, blob_sha384_hex,
    build_oracle_sign_request, bundle_from_oracle_response, sign_blob_tier1_p384,
    verify_blob_tier1_pki,
};
use kernel_crypto_pki::{
    OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3,
    OID_DINOFORGE_TIER_4, PkiTier, PkiVerifier, ValidityClock, X509Certificate,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinocfgc_pki_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_openssl(args: &[&str], cwd: &Path) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("openssl CLI required for P-384 PKI test fixtures");
    assert!(
        out.status.success(),
        "openssl {:?} failed:\n{}",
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

fn generate_ca_crl(dir: &Path, ca_crt: &str, ca_key: &str, revoked_crt: Option<&str>) -> String {
    let ca_db = dir.join("ca_db");
    fs::create_dir_all(&ca_db).unwrap();
    fs::write(ca_db.join("index.txt"), "").unwrap();
    fs::write(ca_db.join("crlnumber"), "01\n").unwrap();
    let conf = format!(
        "[ ca ]\ndefault_ca = test_ca\n[ test_ca ]\ndatabase = {}/index.txt\ncrlnumber = {}/crlnumber\ndefault_md = sha384\ndefault_crl_days = 30\n",
        ca_db.display(),
        ca_db.display()
    );
    fs::write(dir.join("crl.cnf"), conf).unwrap();
    if let Some(rcrt) = revoked_crt {
        run_openssl(
            &[
                "ca",
                "-config",
                "crl.cnf",
                "-revoke",
                rcrt,
                "-cert",
                ca_crt,
                "-keyfile",
                ca_key,
            ],
            dir,
        );
    }
    run_openssl(
        &[
            "ca",
            "-config",
            "crl.cnf",
            "-gencrl",
            "-cert",
            ca_crt,
            "-keyfile",
            ca_key,
            "-out",
            "revoked.crl",
        ],
        dir,
    );
    fs::read_to_string(dir.join("revoked.crl")).unwrap()
}

struct PkiFixture {
    dir: PathBuf,
    root_pem: String,
    tier1_ca_pem: String,
    tier1_chain_pem: String,
    tier1_key_pem: Vec<u8>,
    tier1_leaf_crt_path: PathBuf,
}

fn setup_pki_fixture(tag: &str) -> PkiFixture {
    let dir = unique_tmp_dir(tag);
    issue_p384_cert(
        &dir,
        "root-ca",
        "DinoForgeOS Root CA",
        "basicConstraints = critical, CA:TRUE, pathlen:1\nkeyUsage = critical, keyCertSign, cRLSign\n",
        None,
        None,
        "0x01",
    );
    issue_p384_cert(
        &dir,
        "tier1-ca",
        "DinoForgeOS Tier 1 Driver CA",
        &format!(
            "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nextendedKeyUsage = codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_1}\n"
        ),
        Some("root-ca.crt"),
        Some("root-ca.key"),
        "0x11",
    );
    issue_p384_cert(
        &dir,
        "tier1-sysconfig-signer",
        "DinoForgeOS SysConfig Tier-1 Signer",
        &format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_1}\n"
        ),
        Some("tier1-ca.crt"),
        Some("tier1-ca.key"),
        "0x101",
    );

    let root_pem = fs::read_to_string(dir.join("root-ca.crt")).unwrap();
    let tier1_ca_pem = fs::read_to_string(dir.join("tier1-ca.crt")).unwrap();
    let tier1_leaf_pem = fs::read_to_string(dir.join("tier1-sysconfig-signer.crt")).unwrap();
    let tier1_chain_pem = format!("{tier1_leaf_pem}{tier1_ca_pem}");
    fs::write(dir.join("tier1-chain.pem"), &tier1_chain_pem).unwrap();

    // Also verify PKCS#8 key conversion works cleanly later.
    let tier1_key_pem = fs::read(dir.join("tier1-sysconfig-signer.key")).unwrap();
    let tier1_leaf_crt_path = dir.join("tier1-sysconfig-signer.crt");

    PkiFixture {
        dir,
        root_pem,
        tier1_ca_pem,
        tier1_chain_pem,
        tier1_key_pem,
        tier1_leaf_crt_path,
    }
}

fn setup_profile_root(tag: &str, profile_name: &str) -> (PathBuf, SysConfigPaths) {
    let root = unique_tmp_dir(tag);
    let paths = SysConfigPaths::under_root(&root);
    fs::create_dir_all(paths.base_toml.parent().unwrap()).unwrap();
    fs::create_dir_all(&paths.conf_d_dir).unwrap();
    fs::create_dir_all(paths.dso_path.parent().unwrap()).unwrap();
    let src = repo_root().join("config/sysconfig").join(profile_name);
    fs::copy(&src, &paths.base_toml).unwrap();
    (root, paths)
}

fn current_clock() -> ValidityClock {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    ValidityClock::UnixTime(now)
}

#[test]
fn tier1_p384_sign_attach_dso_embed_and_openssl_interop() {
    let fix = setup_pki_fixture("sign_attach");
    let (sys_root, mut paths) = setup_profile_root("profile_attach", "qemu-x86_64.toml");
    paths.pki_cert_path = Some(fix.dir.join("tier1-chain.pem"));
    paths.pki_key_path = Some(fix.dir.join("tier1-sysconfig-signer.key"));
    paths.pki_root_ca_path = Some(fix.dir.join("root-ca.crt"));

    let opts = CompileOptions {
        arch: ElfTargetArch::X86_64,
        attach_pki: true,
        require_tier1_pki: true,
        ..Default::default()
    };
    let compiled = compile_and_stage(&paths, &opts).unwrap();
    assert!(matches!(
        compiled.pki_status,
        Some(SysConfigPkiStatus::Verified {
            tier: PkiTier::Tier1Driver,
            ..
        })
    ));

    // Attached DFSPKI1 trailer in sysconfig.bin must decode and verify strictly.
    let (decoded_blob, attached_opt) = read_blob_and_pki_file(&paths.bin_path).unwrap();
    assert_eq!(decoded_blob, compiled.blob);
    let attached = attached_opt.expect("sysconfig.bin must carry attached DFSPKI1 bundle");
    assert_eq!(attached.schema, SYSCONFIG_PKI_SCHEMA);
    assert_eq!(attached.tier, 1);
    assert_eq!(attached.policy_oid, TIER1_DRIVER_OID);

    // Embedded symbol in strictly read-only libsysconfig.so .rodata must match byte-for-byte.
    let dso_bytes = fs::read(&paths.dso_path).unwrap();
    let inspected = inspect_libsysconfig_so(&dso_bytes).unwrap();
    assert!(!inspected.has_writable_segment);
    assert!(!inspected.has_executable_segment);
    let dso_pki_json = inspected
        .pki_bundle_json
        .expect("libsysconfig.so must export dinoforge_sysconfig_pki_bundle");
    let dso_bundle: SysConfigPkiBundle = serde_json::from_slice(&dso_pki_json).unwrap();
    assert_eq!(dso_bundle, attached);

    // Cross-verify our pure-Rust RFC 6979 ECDSA-SHA384 signature using OpenSSL CLI.
    let sig_raw = BASE64_STD
        .decode(attached.signature_der_b64.trim())
        .unwrap();
    fs::write(fix.dir.join("blob.raw"), decoded_blob.as_bytes()).unwrap();
    fs::write(fix.dir.join("blob.sig"), &sig_raw).unwrap();
    let pub_out = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&fix.tier1_leaf_crt_path)
        .args(["-pubkey", "-noout"])
        .output()
        .unwrap();
    assert!(pub_out.status.success());
    fs::write(fix.dir.join("leaf.pub"), &pub_out.stdout).unwrap();
    run_openssl(
        &[
            "dgst",
            "-sha384",
            "-verify",
            "leaf.pub",
            "-signature",
            "blob.sig",
            "blob.raw",
        ],
        &fix.dir,
    );

    // Also verify PKCS#8 private key format (`-----BEGIN PRIVATE KEY-----`) works identically.
    run_openssl(
        &[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            "tier1-sysconfig-signer.key",
            "-out",
            "tier1-pkcs8.key",
        ],
        &fix.dir,
    );
    let pkcs8_pem = fs::read(fix.dir.join("tier1-pkcs8.key")).unwrap();
    let pkcs8_bundle =
        sign_blob_tier1_p384(&decoded_blob, &fix.tier1_chain_pem, &pkcs8_pem, None).unwrap();
    assert!(matches!(
        verify_blob_tier1_pki(
            &decoded_blob,
            Some(&pkcs8_bundle),
            &PkiTrustAnchor::CustomRootPem(fix.root_pem.clone()),
            &[],
            &[],
            current_clock(),
            true,
        )
        .unwrap(),
        SysConfigPkiStatus::Verified {
            tier: PkiTier::Tier1Driver,
            ..
        }
    ));

    // Verify leaf-only chain works when Tier-1 intermediate CA is supplied separately.
    let mut leaf_only_bundle = pkcs8_bundle;
    leaf_only_bundle.cert_chain_pem = fs::read_to_string(&fix.tier1_leaf_crt_path).unwrap();
    assert!(matches!(
        verify_blob_tier1_pki(
            &decoded_blob,
            Some(&leaf_only_bundle),
            &PkiTrustAnchor::CustomRootPem(fix.root_pem.clone()),
            &[fix.tier1_ca_pem.as_str()],
            &[],
            current_clock(),
            true,
        )
        .unwrap(),
        SysConfigPkiStatus::Verified {
            tier: PkiTier::Tier1Driver,
            ..
        }
    ));

    // Verify CLI `dinocfgc --verify --require-tier1-pki` passes cleanly.
    let verify_out = run_dinocfgc_args(&[
        "dinocfgc".into(),
        "--root".into(),
        sys_root.to_string_lossy().into_owned(),
        "--pki-root-ca".into(),
        fix.dir.join("root-ca.crt").to_string_lossy().into_owned(),
        "--verify".into(),
        "--require-tier1-pki".into(),
    ])
    .unwrap();
    assert!(verify_out.contains("pki=Verified(tier=Tier1Driver"));

    let _ = fs::remove_dir_all(&fix.dir);
    let _ = fs::remove_dir_all(&sys_root);
}

#[test]
fn rejects_wrong_tier_certs_tampered_blob_revoked_crl_and_enforcing_unsigned() {
    let fix = setup_pki_fixture("rejections");
    let (sys_root, paths) = setup_profile_root("profile_reject", "qemu-x86_64.toml");
    let compiled = compile_and_stage(&paths, &CompileOptions::default()).unwrap();
    let blob = compiled.blob;
    let trust = PkiTrustAnchor::CustomRootPem(fix.root_pem.clone());
    let clock = current_clock();

    // 1. Unsigned blob fails in enforcing mode, and reports honest UnlockedDev in permissive dev mode.
    assert!(verify_blob_tier1_pki(&blob, None, &trust, &[], &[], clock, true).is_err());
    let dev_status = verify_blob_tier1_pki(&blob, None, &trust, &[], &[], clock, false).unwrap();
    assert!(matches!(dev_status, SysConfigPkiStatus::UnlockedDev { .. }));

    // Valid Tier-1 bundle for tamper & revocation tests.
    let valid_bundle =
        sign_blob_tier1_p384(&blob, &fix.tier1_chain_pem, &fix.tier1_key_pem, None).unwrap();

    // 2. 1-bit tamper in blob payload -> rejected!
    let mut tampered_blob = blob;
    tampered_blob.net.max_sockets ^= 1;
    assert!(verify_blob_tier1_pki(&tampered_blob, Some(&valid_bundle), &trust, &[], &[], clock, true).is_err());

    // 3. Recompute blob_sha384 on tampered blob WITHOUT re-signing ECDSA -> rejected!
    let mut sneaky_bundle = valid_bundle.clone();
    sneaky_bundle.blob_sha384 = blob_sha384_hex(&tampered_blob);
    assert!(verify_blob_tier1_pki(&tampered_blob, Some(&sneaky_bundle), &trust, &[], &[], clock, true).is_err());

    // 4. 1-bit tamper in ECDSA DER signature -> rejected!
    let mut bad_sig_bundle = valid_bundle.clone();
    let mut sig_bytes = BASE64_STD
        .decode(bad_sig_bundle.signature_der_b64.trim())
        .unwrap();
    let last = sig_bytes.len() - 1;
    sig_bytes[last] ^= 0x01;
    bad_sig_bundle.signature_der_b64 = BASE64_STD.encode(&sig_bytes);
    assert!(verify_blob_tier1_pki(&blob, Some(&bad_sig_bundle), &trust, &[], &[], clock, true).is_err());

    // 5. Revoked Tier-1 leaf cert in CRL -> rejected!
    let crl_pem = generate_ca_crl(
        &fix.dir,
        "tier1-ca.crt",
        "tier1-ca.key",
        Some("tier1-sysconfig-signer.crt"),
    );
    let rev_err = verify_blob_tier1_pki(
        &blob,
        Some(&valid_bundle),
        &trust,
        &[],
        &[crl_pem.as_str()],
        clock,
        true,
    )
    .unwrap_err();
    assert!(
        rev_err.to_string().contains("revoked"),
        "expected CRL revocation error, got: {rev_err}"
    );

    // 6. Tier-0, Tier-2, Tier-3, and Tier-4 certificates MUST all be rejected!
    for (idx, (tag, oid, is_tls)) in [
        ("tier0", OID_DINOFORGE_TIER_0, false),
        ("tier2", OID_DINOFORGE_TIER_2, false),
        ("tier3", OID_DINOFORGE_TIER_3, false),
        ("tier4", OID_DINOFORGE_TIER_4, true),
    ]
    .into_iter()
    .enumerate()
    {
        let eku = if is_tls {
            "serverAuth"
        } else {
            "codeSigning"
        };
        issue_p384_cert(
            &fix.dir,
            &format!("{tag}-ca"),
            &format!("DinoForgeOS {tag} CA"),
            &format!(
                "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nextendedKeyUsage = {eku}\ncertificatePolicies = {oid}\n"
            ),
            Some("root-ca.crt"),
            Some("root-ca.key"),
            &format!("0x2{idx}"),
        );
        issue_p384_cert(
            &fix.dir,
            &format!("{tag}-leaf"),
            &format!("DinoForgeOS {tag} Signer"),
            &format!(
                "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = {eku}\ncertificatePolicies = {oid}\n"
            ),
            Some(&format!("{tag}-ca.crt")),
            Some(&format!("{tag}-ca.key")),
            &format!("0x20{idx}"),
        );
        let ca_pem = fs::read_to_string(fix.dir.join(format!("{tag}-ca.crt"))).unwrap();
        let leaf_pem = fs::read_to_string(fix.dir.join(format!("{tag}-leaf.crt"))).unwrap();
        let leaf_key = fs::read(fix.dir.join(format!("{tag}-leaf.key"))).unwrap();
        let chain = format!("{leaf_pem}{ca_pem}");

        // Signer refuses non-Tier-1 cert.
        assert!(sign_blob_tier1_p384(&blob, &chain, &leaf_key, None).is_err());

        // Even a crafted SysConfigPkiBundle claiming tier=1 + Tier-1 OID with wrong-tier cert fails PkiVerifier!
        let scalar = dinocfgc::pki_tier1::parse_p384_private_key_pem_or_der(&leaf_key).unwrap();
        let forged_sig = dinocfgc::pki_tier1::sign_p384_sha384(&scalar, blob.as_bytes()).unwrap();
        let forged_bundle = SysConfigPkiBundle {
            schema: SYSCONFIG_PKI_SCHEMA.to_string(),
            tier: 1,
            policy_oid: TIER1_DRIVER_OID.to_string(),
            blob_sha384: blob_sha384_hex(&blob),
            signature_der_b64: BASE64_STD.encode(&forged_sig),
            cert_chain_pem: chain,
            crl_pem: None,
            merkle_log_index: None,
            leaf_hash: None,
        };
        assert!(
            verify_blob_tier1_pki(&blob, Some(&forged_bundle), &trust, &[], &[], clock, true)
                .is_err(),
            "{tag} ({oid}) certificate MUST NOT be accepted for Tier-1 SysConfig"
        );
    }

    let _ = fs::remove_dir_all(&fix.dir);
    let _ = fs::remove_dir_all(&sys_root);
}

#[test]
fn dinopkg_sign_oracle_tier1_interop_and_pinned_repo_ca_check() {
    let fix = setup_pki_fixture("oracle_interop");
    let (sys_root, paths) = setup_profile_root("profile_oracle", "qemu-aarch64.toml");

    // 1. Initial compile creates sysconfig.bin; emit SignRequest JSON via CLI.
    run_dinocfgc_args(&[
        "dinocfgc".into(),
        "--root".into(),
        sys_root.to_string_lossy().into_owned(),
        "--arch".into(),
        "aarch64".into(),
    ])
    .unwrap();
    let req_json = run_dinocfgc_args(&[
        "dinocfgc".into(),
        "--root".into(),
        sys_root.to_string_lossy().into_owned(),
        "--emit-oracle-request".into(),
        "--tag".into(),
        "v1.0.0".into(),
        "--repo".into(),
        "Geramy/DinoForgeOS".into(),
        "--run-id".into(),
        "gh-42".into(),
    ])
    .unwrap();
    assert!(req_json.contains("\"tier\": 1"));
    assert!(req_json.contains("\"sysconfig.bin\""));

    // 2. Simulate dinopkg-sign-oracle Tier-1 ECDSA-SHA384 response via OpenSSL.
    let (blob, _) = read_blob_and_pki_file(&paths.bin_path).unwrap();
    let expected_req = build_oracle_sign_request(&blob, "v1.0.0", "Geramy/DinoForgeOS", "gh-42", "sysconfig.bin");
    fs::write(fix.dir.join("blob.bin"), blob.as_bytes()).unwrap();
    run_openssl(
        &[
            "dgst",
            "-sha384",
            "-sign",
            "tier1-sysconfig-signer.key",
            "-out",
            "oracle.sig",
            "blob.bin",
        ],
        &fix.dir,
    );
    let sig_bytes = fs::read(fix.dir.join("oracle.sig")).unwrap();
    let oracle_resp = OracleSignResponse {
        repo: expected_req.repo,
        tag: expected_req.tag,
        run_id: expected_req.run_id,
        tier: 1,
        policy_oid: OID_DINOFORGE_TIER_1.to_string(),
        signatures: vec![OracleAssetSignature {
            file: "sysconfig.bin".to_string(),
            sha384: expected_req.digests[0].sha384.clone(),
            signature_b64: BASE64_STD.encode(&sig_bytes),
            signature_hex: sig_bytes.iter().map(|b| format!("{b:02x}")).collect(),
        }],
        cert_chain_pem: fix.tier1_chain_pem.clone(),
        merkle_log_index: 7,
        leaf_hash: "aa".repeat(32),
    };
    let resp_path = fix.dir.join("oracle_resp.json");
    fs::write(&resp_path, serde_json::to_vec(&oracle_resp).unwrap()).unwrap();

    // Wrong-tier oracle response (Tier 2) must be rejected cleanly.
    let mut bad_resp = oracle_resp.clone();
    bad_resp.tier = 2;
    bad_resp.policy_oid = OID_DINOFORGE_TIER_2.to_string();
    assert!(bundle_from_oracle_response(&blob, &bad_resp, "sysconfig.bin", None).is_err());

    // 3. Stage via CLI `--oracle-response` + `--attach-pki` + `--require-tier1-pki` and verify!
    let stage_out = run_dinocfgc_args(&[
        "dinocfgc".into(),
        "--root".into(),
        sys_root.to_string_lossy().into_owned(),
        "--arch".into(),
        "aarch64".into(),
        "--oracle-response".into(),
        resp_path.to_string_lossy().into_owned(),
        "--pki-root-ca".into(),
        fix.dir.join("root-ca.crt").to_string_lossy().into_owned(),
        "--attach-pki".into(),
        "--require-tier1-pki".into(),
    ])
    .unwrap();
    assert!(stage_out.contains("compiled & staged"));

    let verify_out = run_dinocfgc_args(&[
        "dinocfgc".into(),
        "--root".into(),
        sys_root.to_string_lossy().into_owned(),
        "--pki-root-ca".into(),
        fix.dir.join("root-ca.crt").to_string_lossy().into_owned(),
        "--verify".into(),
        "--require-tier1-pki".into(),
    ])
    .unwrap();
    assert!(verify_out.contains("pki=Verified(tier=Tier1Driver"));

    // 4. Verify real checked-in config/certs Tier-1 CA chains cleanly under pinned DinoForgeOS Root CA.
    let certs_dir = repo_root().join("config/certs");
    let root_bytes = fs::read(certs_dir.join("dinoforge-root-ca.crt")).unwrap();
    let repo_root_cert = X509Certificate::from_pem_or_der(&root_bytes).unwrap();
    let clock = ValidityClock::UnixTime(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .max(repo_root_cert.not_before + 60),
    );
    let mut pinned = PkiVerifier::with_pinned_root(clock).unwrap();
    let t1_ca = X509Certificate::from_pem_or_der(
        &fs::read(certs_dir.join("dinoforge-tier1-driver-ca.crt")).unwrap(),
    )
    .unwrap();
    pinned
        .add_tier_ca(PkiTier::Tier1Driver, t1_ca, clock)
        .unwrap();
    let t2_ca = X509Certificate::from_pem_or_der(
        &fs::read(certs_dir.join("dinoforge-tier2-system-ca.crt")).unwrap(),
    )
    .unwrap();
    assert!(pinned.add_tier_ca(PkiTier::Tier1Driver, t2_ca, clock).is_err());

    let _ = fs::remove_dir_all(&fix.dir);
    let _ = fs::remove_dir_all(&sys_root);
}
