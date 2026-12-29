use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use dinopkg_core::{
    OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3,
};
use dinopkg_oracle::sqlite_ffi::SqliteConnection;
use dinopkg_oracle::{
    OracleConfig, OracleError, SignResponse, handle_sign_request, smoke_check,
};
use openssl::sha::sha384;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempFixture {
    root: PathBuf,
}

impl TempFixture {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "dinopkg-oracle-test-{tag}-{}-{seq}",
            std::process::id()
        ));
        if root.exists() {
            let _ = fs::remove_dir_all(&root);
        }
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_openssl(args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .expect("openssl CLI must be installed for tests");
    assert!(
        out.status.success(),
        "openssl {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn generate_ephemeral_pki(pki_dir: &Path) {
    fs::create_dir_all(pki_dir).unwrap();
    let tmp = pki_dir.join("_work");
    fs::create_dir_all(&tmp).unwrap();

    // 1. Root CA (P-384)
    let root_key = tmp.join("root-ca.key");
    let root_crt = pki_dir.join("dinoforge-root-ca.crt");
    let root_ext = tmp.join("root.ext");
    fs::write(
        &root_ext,
        "[req]\ndistinguished_name = dn\n[dn]\n[v3_ca]\nbasicConstraints = critical, CA:TRUE, pathlen:1\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\n",
    )
    .unwrap();

    run_openssl(&[
        "ecparam",
        "-name",
        "secp384r1",
        "-genkey",
        "-noout",
        "-out",
        root_key.to_str().unwrap(),
    ]);
    run_openssl(&[
        "req",
        "-x509",
        "-new",
        "-sha384",
        "-nodes",
        "-key",
        root_key.to_str().unwrap(),
        "-subj",
        "/CN=DinoForgeOS Root CA/O=DinoForgeOS",
        "-days",
        "365",
        "-extensions",
        "v3_ca",
        "-config",
        root_ext.to_str().unwrap(),
        "-out",
        root_crt.to_str().unwrap(),
    ]);

    //Wait: openssl req -x509 with -extensions needs [req] section if -config is used without default.
    // Even cleaner: pass -addext directly or provide minimal [req] config.
    let _ = fs::remove_file(&root_ext);

    for (tier, name, oid) in [
        (0u8, "dinoforge-tier0-kernel-ca", OID_DINOFORGE_TIER_0),
        (1u8, "dinoforge-tier1-driver-ca", OID_DINOFORGE_TIER_1),
        (2u8, "dinoforge-tier2-system-ca", OID_DINOFORGE_TIER_2),
    ] {
        let tier_key = pki_dir.join(format!("{name}.key"));
        let tier_csr = tmp.join(format!("{name}.csr"));
        let tier_crt = pki_dir.join(format!("{name}.crt"));
        let tier_pub = pki_dir.join(format!("{name}.pub.pem"));
        let ext_file = tmp.join(format!("{name}.ext"));

        fs::write(
            &ext_file,
            format!(
                "basicConstraints = critical, CA:TRUE, pathlen:0\n\
                 keyUsage = critical, digitalSignature, keyCertSign, cRLSign\n\
                 extendedKeyUsage = codeSigning\n\
                 certificatePolicies = {oid}\n"
            ),
        )
        .unwrap();

        run_openssl(&[
            "ecparam",
            "-name",
            "secp384r1",
            "-genkey",
            "-noout",
            "-out",
            tier_key.to_str().unwrap(),
        ]);
        run_openssl(&[
            "req",
            "-new",
            "-sha384",
            "-key",
            tier_key.to_str().unwrap(),
            "-subj",
            &format!("/CN=DinoForgeOS Tier {tier} CI CA/O=DinoForgeOS"),
            "-out",
            tier_csr.to_str().unwrap(),
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-sha384",
            "-in",
            tier_csr.to_str().unwrap(),
            "-CA",
            root_crt.to_str().unwrap(),
            "-CAkey",
            root_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "30",
            "-extfile",
            ext_file.to_str().unwrap(),
            "-out",
            tier_crt.to_str().unwrap(),
        ]);

        let pub_out = Command::new("openssl")
            .args([
                "x509",
                "-in",
                tier_crt.to_str().unwrap(),
                "-pubkey",
                "-noout",
            ])
            .output()
            .unwrap();
        assert!(pub_out.status.success());
        fs::write(&tier_pub, &pub_out.stdout).unwrap();
    }

    // Remove root private key immediately so oracle PKI dir never contains Root CA private key!
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn signs_tier0_1_2_sha384_digests_verifiable_by_openssl_and_commits_wal_db() {
    let fix = TempFixture::new("pass");
    let pki_dir = fix.path().join("pki");
    let db_path = fix.path().join("db/dinopkg-hub.db");
    let assets_dir = fix.path().join("assets");
    fs::create_dir_all(&assets_dir).unwrap();

    generate_ephemeral_pki(&pki_dir);

    let cfg = OracleConfig {
        db_path: db_path.clone(),
        pki_dir: pki_dir.clone(),
        ssh_fp: "SHA256:testCiOperatorFingerprint123".to_owned(),
    };

    // Smoke check passes cleanly before signing.
    let smoke = smoke_check(&cfg).expect("smoke_check must pass");
    assert!(String::from_utf8_lossy(&smoke).contains("\"status\":\"ok\""));

    let test_cases = [
        (0u8, "dinoforge-qemu-aarch64-kernel.elf", &b"ELF-kernel-image-payload-v0.2.0"[..], OID_DINOFORGE_TIER_0, "dinoforge-tier0-kernel-ca.pub.pem"),
        (1u8, "dinoforge-amdgpu-driver.ko", &b"DinoForgeOS-driver-module-payload"[..], OID_DINOFORGE_TIER_1, "dinoforge-tier1-driver-ca.pub.pem"),
        (2u8, "dinopkg-daemon.elf", &b"DinoForgeOS-system-daemon-payload"[..], OID_DINOFORGE_TIER_2, "dinoforge-tier2-system-ca.pub.pem"),
    ];

    for (expected_idx, (tier, filename, payload, expected_oid, pub_name)) in
        test_cases.iter().enumerate()
    {
        let asset_path = assets_dir.join(filename);
        fs::write(&asset_path, payload).unwrap();

        let digest_bytes = sha384(payload);
        let digest_hex = hex::encode(digest_bytes);

        let req_json = serde_json::json!({
            "tag": "v0.2.0",
            "repo": "Geramy/DinoForgeOS",
            "run_id": format!("9900{tier}"),
            "tier": tier,
            "digests": [{
                "file": filename,
                "sha384": digest_hex,
            }]
        })
        .to_string();

        let resp: SignResponse =
            handle_sign_request(req_json.as_bytes(), &cfg).expect("tier signing must succeed");

        assert_eq!(resp.repo, "Geramy/DinoForgeOS");
        assert_eq!(resp.tag, "v0.2.0");
        assert_eq!(resp.tier, *tier);
        assert_eq!(resp.policy_oid, *expected_oid);
        assert_eq!(resp.merkle_log_index, expected_idx as u64);
        assert_eq!(resp.signatures.len(), 1);
        assert!(resp.cert_chain_pem.contains("BEGIN CERTIFICATE"));

        let sig_entry = &resp.signatures[0];
        assert_eq!(sig_entry.file, *filename);
        assert_eq!(sig_entry.sha384, digest_hex);

        let sig_bytes = BASE64_STD.decode(&sig_entry.signature_b64).unwrap();
        assert_eq!(hex::encode(&sig_bytes), sig_entry.signature_hex);

        let sig_file = assets_dir.join(format!("{filename}.sig"));
        fs::write(&sig_file, &sig_bytes).unwrap();

        // Verify with real `openssl dgst -sha384 -verify <tier-pubkey> -signature <asset>.sig <asset>`!
        let verify_out = Command::new("openssl")
            .args([
                "dgst",
                "-sha384",
                "-verify",
                pki_dir.join(pub_name).to_str().unwrap(),
                "-signature",
                sig_file.to_str().unwrap(),
                asset_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&verify_out.stdout);
        assert!(
            verify_out.status.success() && stdout.contains("Verified OK"),
            "openssl dgst verify failed for tier {tier}: stdout={stdout}, stderr={}",
            String::from_utf8_lossy(&verify_out.stderr)
        );
    }

    // Verify merkle_log and admin_audit_log rows in SQLite WAL DB cleanly!
    let conn = SqliteConnection::open(&db_path).unwrap();
    let merkle_count = conn
        .query_one_i64("SELECT COUNT(*) FROM merkle_log;", &[])
        .unwrap()
        .unwrap();
    assert_eq!(merkle_count, 3);

    let audit_count = conn
        .query_one_i64(
            "SELECT COUNT(*) FROM admin_audit_log
             WHERE action = 'ci_oracle_sign'
               AND actor = 'SHA256:testCiOperatorFingerprint123'
               AND target_type = 'release'
               AND target_id = 'Geramy/DinoForgeOS@v0.2.0';",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(audit_count, 3);

    let tier0_row = conn
        .query_one_i64(
            "SELECT log_index FROM merkle_log
             WHERE package_name = 'ci-release:Geramy/DinoForgeOS'
               AND version = 'v0.2.0'
               AND arch = 'tier0';",
            &[],
        )
        .unwrap();
    assert_eq!(tier0_row, Some(0));
}

#[test]
fn hard_rejects_tier3_tier4_bad_repo_traversal_and_bad_sha384_without_touching_db() {
    let fix = TempFixture::new("reject");
    let pki_dir = fix.path().join("pki_nonexistent");
    let db_path = fix.path().join("db/should_not_be_created.db");

    let cfg = OracleConfig {
        db_path: db_path.clone(),
        pki_dir,
        ssh_fp: "SHA256:testRejectFp".to_owned(),
    };

    let valid_sha384 = "aa".repeat(48);

    // 1. Tier 3 forbidden.
    let t3 = serde_json::json!({
        "tag": "v0.2.0",
        "repo": "Geramy/DinoForgeOS",
        "run_id": "1",
        "tier": 3,
        "digests": [{ "file": "app.dpk", "sha384": valid_sha384 }]
    })
    .to_string();
    assert!(matches!(
        handle_sign_request(t3.as_bytes(), &cfg),
        Err(OracleError::PolicyRejected(_))
    ));

    // 2. Tier 4 forbidden.
    let t4 = serde_json::json!({
        "tag": "v0.2.0",
        "repo": "Geramy/DinoForgeOS",
        "run_id": "1",
        "tier": 4,
        "digests": [{ "file": "tls.crt", "sha384": valid_sha384 }]
    })
    .to_string();
    assert!(matches!(
        handle_sign_request(t4.as_bytes(), &cfg),
        Err(OracleError::PolicyRejected(_))
    ));

    // 3. Unlisted repository forbidden.
    let bad_repo = serde_json::json!({
        "tag": "v0.2.0",
        "repo": "attacker/DinoForgeOS",
        "run_id": "1",
        "tier": 0,
        "digests": [{ "file": "kernel.elf", "sha384": valid_sha384 }]
    })
    .to_string();
    assert!(matches!(
        handle_sign_request(bad_repo.as_bytes(), &cfg),
        Err(OracleError::PolicyRejected(_))
    ));

    // 4. Path traversal / directory separator / dotfile in `file` rejected.
    for bad_file in ["../kernel.elf", "sub/kernel.elf", ".hidden", "bad name.elf"] {
        let req = serde_json::json!({
            "tag": "v0.2.0",
            "repo": "Geramy/DinoForge",
            "run_id": "1",
            "tier": 0,
            "digests": [{ "file": bad_file, "sha384": valid_sha384 }]
        })
        .to_string();
        assert!(
            matches!(
                handle_sign_request(req.as_bytes(), &cfg),
                Err(OracleError::Validation(_))
            ),
            "expected validation rejection for file '{bad_file}'"
        );
    }

    // 5. Bad SHA-384 length (64 hex chars / SHA-256 instead of 96 hex chars / SHA-384).
    let bad_sha = serde_json::json!({
        "tag": "v0.2.0",
        "repo": "Geramy/DinoForgeOS",
        "run_id": "1",
        "tier": 0,
        "digests": [{ "file": "kernel.elf", "sha384": "aa".repeat(32) }]
    })
    .to_string();
    assert!(matches!(
        handle_sign_request(bad_sha.as_bytes(), &cfg),
        Err(OracleError::Validation(_))
    ));

    // Neither DB file nor PKI dir was created or touched!
    assert!(!db_path.exists(), "rejected requests must never create or touch SQLite DB");
}

#[test]
fn rejects_mismatched_policy_oid_on_tier0_cert() {
    let fix = TempFixture::new("oid");
    let pki_dir = fix.path().join("pki");
    let db_path = fix.path().join("db/hub.db");
    generate_ephemeral_pki(&pki_dir);

    // Forge a cert with Tier-3 OID (`1.3.6.1.4.1.61337.1.3`) placed into Tier-0 path!
    let tmp = fix.path().join("bad_oid");
    fs::create_dir_all(&tmp).unwrap();
    let ext = tmp.join("bad.ext");
    fs::write(
        &ext,
        format!("basicConstraints = CA:TRUE\ncertificatePolicies = {OID_DINOFORGE_TIER_3}\n"),
    )
    .unwrap();
    let key = pki_dir.join("dinoforge-tier0-kernel-ca.key");
    let crt = pki_dir.join("dinoforge-tier0-kernel-ca.crt");
    run_openssl(&[
        "req",
        "-x509",
        "-new",
        "-sha384",
        "-key",
        key.to_str().unwrap(),
        "-subj",
        "/CN=Wrong Tier Cert",
        "-days",
        "10",
        "-out",
        crt.to_str().unwrap(),
    ]);
    // Re-sign self with Tier-3 extension via CSR -> x509 -extfile
    let csr = tmp.join("bad.csr");
    run_openssl(&[
        "req",
        "-new",
        "-sha384",
        "-key",
        key.to_str().unwrap(),
        "-subj",
        "/CN=Wrong Tier Cert",
        "-out",
        csr.to_str().unwrap(),
    ]);
    run_openssl(&[
        "x509",
        "-req",
        "-sha384",
        "-in",
        csr.to_str().unwrap(),
        "-signkey",
        key.to_str().unwrap(),
        "-days",
        "10",
        "-extfile",
        ext.to_str().unwrap(),
        "-out",
        crt.to_str().unwrap(),
    ]);

    let cfg = OracleConfig {
        db_path: db_path.clone(),
        pki_dir,
        ssh_fp: "SHA256:oidTest".to_owned(),
    };
    let req = serde_json::json!({
        "tag": "v0.2.0",
        "repo": "Geramy/DinoForgeOS",
        "run_id": "42",
        "tier": 0,
        "digests": [{ "file": "kernel.elf", "sha384": "bb".repeat(48) }]
    })
    .to_string();
    assert!(matches!(
        handle_sign_request(req.as_bytes(), &cfg),
        Err(OracleError::PolicyRejected(_))
    ));
    assert!(!db_path.exists());
}

#[test]
fn cli_binary_smoke_and_stdin_json_end_to_end() {
    let fix = TempFixture::new("cli");
    let pki_dir = fix.path().join("pki");
    let db_path = fix.path().join("db/hub.db");
    generate_ephemeral_pki(&pki_dir);

    let bin = env!("CARGO_BIN_EXE_dinopkg-sign-oracle");

    // 1. --smoke succeeds.
    let smoke_out = Command::new(bin)
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "--pki-dir",
            pki_dir.to_str().unwrap(),
            "--smoke",
        ])
        .output()
        .unwrap();
    assert!(smoke_out.status.success());
    assert!(String::from_utf8_lossy(&smoke_out.stdout).contains("\"status\":\"ok\""));

    // 2. Real stdin JSON signing via CLI with SSH_AUTH_INFO_0 fallback.
    let payload = b"cli-signed-driver-blob";
    let sha384_hex = hex::encode(sha384(payload));
    let req = serde_json::json!({
        "tag": "v0.3.0",
        "repo": "Geramy/DinoForge",
        "run_id": "55555",
        "tier": 1,
        "digests": [{ "file": "virtio-gpu.ko", "sha384": sha384_hex }]
    })
    .to_string();

    let mut child = Command::new(bin)
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "--pki-dir",
            pki_dir.to_str().unwrap(),
        ])
        .env("SSH_AUTH_INFO_0", "publickey ssh-ed25519 SHA256:cliFallbackFp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(req.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let resp: SignResponse = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(resp.tier, 1);
    assert_eq!(resp.policy_oid, OID_DINOFORGE_TIER_1);
    assert_eq!(resp.merkle_log_index, 0);

    // 3. Oversized stdin (> 1 MiB) is rejected by CLI cleanly with non-zero exit code.
    let mut big_child = Command::new(bin)
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "--pki-dir",
            pki_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let big_payload = vec![b' '; dinopkg_oracle::MAX_STDIN_BYTES + 128];
    big_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&big_payload)
        .unwrap();
    let big_out = big_child.wait_with_output().unwrap();
    assert!(!big_out.status.success());
    assert!(String::from_utf8_lossy(&big_out.stderr).contains("exceeds maximum"));
}
