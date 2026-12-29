use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use dinopkg_admin::sqlite_ffi::SqliteConn;
use dinopkg_admin::{App, HubDb, KeyEvent, TermSize, render_frame};
use dinopkg_core::x509_pki::{
    ArtifactClass, DINOFORGE_ROOT_CA_CN, OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_3,
    OID_DINOFORGE_TIER_4, PkiTier, PkiTrustStore, X509Certificate, X509Crl,
};
use dinopkg_core::{DinopkgError, generate_keypair, key_id_from_pubkey};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    dir: PathBuf,
    db_path: PathBuf,
    ca_gen_dir: PathBuf,
    pki_dir: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "dinopkg-admin-pki-test-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        let ca_gen_dir = dir.join("ca_gen");
        let pki_dir = dir.join("hub_pki");
        fs::create_dir_all(&ca_gen_dir).unwrap();
        fs::create_dir_all(&pki_dir).unwrap();
        let db_path = dir.join("hub.db");
        Self {
            dir,
            db_path,
            ca_gen_dir,
            pki_dir,
        }
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn run_openssl(args: &[&str], cwd: &Path) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("openssl CLI available");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn build_ca_fixture(ws: &TempWorkspace) -> X509Certificate {
    let d = &ws.ca_gen_dir;
    // Root CA
    run_openssl(
        &[
            "ecparam",
            "-name",
            "secp384r1",
            "-genkey",
            "-noout",
            "-out",
            "root-ca.key",
        ],
        d,
    );
    fs::write(
        d.join("root.ext"),
        "basicConstraints = critical, CA:TRUE, pathlen:1\nkeyUsage = critical, keyCertSign, cRLSign\n",
    )
    .unwrap();
    run_openssl(
        &[
            "req",
            "-new",
            "-sha384",
            "-key",
            "root-ca.key",
            "-subj",
            &format!("/O=DinoForgeOS/CN={DINOFORGE_ROOT_CA_CN}"),
            "-out",
            "root-ca.csr",
        ],
        d,
    );
    run_openssl(
        &[
            "x509",
            "-req",
            "-sha384",
            "-in",
            "root-ca.csr",
            "-signkey",
            "root-ca.key",
            "-set_serial",
            "0x01",
            "-days",
            "3650",
            "-extfile",
            "root.ext",
            "-out",
            "root-ca.crt",
        ],
        d,
    );

    // Tier-3 Package Issuing CA
    run_openssl(
        &[
            "ecparam",
            "-name",
            "secp384r1",
            "-genkey",
            "-noout",
            "-out",
            "dinoforge-tier3-pkg-ca.key",
        ],
        d,
    );
    fs::write(
        d.join("tier3.ext"),
        format!(
            "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\ncertificatePolicies = {OID_DINOFORGE_TIER_3}\n"
        ),
    )
    .unwrap();
    run_openssl(
        &[
            "req",
            "-new",
            "-sha384",
            "-key",
            "dinoforge-tier3-pkg-ca.key",
            "-subj",
            "/O=DinoForgeOS/CN=DinoForgeOS Tier 3 App CA",
            "-out",
            "tier3.csr",
        ],
        d,
    );
    run_openssl(
        &[
            "x509",
            "-req",
            "-sha384",
            "-in",
            "tier3.csr",
            "-CA",
            "root-ca.crt",
            "-CAkey",
            "root-ca.key",
            "-set_serial",
            "0x13",
            "-days",
            "1825",
            "-extfile",
            "tier3.ext",
            "-out",
            "dinoforge-tier3-pkg-ca.crt",
        ],
        d,
    );

    // Tier-0 & Tier-4 CAs (kept out of hub_pki; used for negative policy tests)
    for (name, oid, serial) in [
        ("tier0", OID_DINOFORGE_TIER_0, "0x10"),
        ("tier4", OID_DINOFORGE_TIER_4, "0x14"),
    ] {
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
            d,
        );
        fs::write(
            d.join(format!("{name}.ext")),
            format!(
                "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\ncertificatePolicies = {oid}\n"
            ),
        )
        .unwrap();
        run_openssl(
            &[
                "req",
                "-new",
                "-sha384",
                "-key",
                &format!("{name}.key"),
                "-subj",
                &format!("/O=DinoForgeOS/CN=DinoForgeOS {name} CA"),
                "-out",
                &format!("{name}.csr"),
            ],
            d,
        );
        run_openssl(
            &[
                "x509",
                "-req",
                "-sha384",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                "root-ca.crt",
                "-CAkey",
                "root-ca.key",
                "-set_serial",
                serial,
                "-days",
                "1825",
                "-extfile",
                &format!("{name}.ext"),
                "-out",
                &format!("{name}.crt"),
            ],
            d,
        );
    }

    // Copy ONLY Tier-3 CA cert+key into hub_pki (never Root or Tier 0/1/2/4!)
    fs::copy(
        d.join("dinoforge-tier3-pkg-ca.crt"),
        ws.pki_dir.join("dinoforge-tier3-pkg-ca.crt"),
    )
    .unwrap();
    fs::copy(
        d.join("dinoforge-tier3-pkg-ca.key"),
        ws.pki_dir.join("dinoforge-tier3-pkg-ca.key"),
    )
    .unwrap();

    X509Certificate::from_pem_or_der(&fs::read(d.join("root-ca.crt")).unwrap()).unwrap()
}

fn seed_publisher(db_path: &Path, publisher_id: &str) {
    let db = HubDb::open(db_path).unwrap();
    drop(db);
    let conn = SqliteConn::open_wal(db_path).unwrap();
    let (_, vk) = generate_keypair().unwrap();
    let pk_bytes = vk.to_bytes();
    let now_ms = (now_unix() as i64) * 1000;
    let mut s = conn
        .prepare(
            "INSERT INTO publishers (publisher_id, key_id, ed25519_pubkey, status, registered_at, updated_at)
             VALUES (?1, ?2, ?3, 'active', ?4, ?4)",
        )
        .unwrap();
    s.bind_text(1, publisher_id).unwrap();
    s.bind_text(2, &key_id_from_pubkey(&pk_bytes)).unwrap();
    s.bind_text(3, &hex::encode(pk_bytes)).unwrap();
    s.bind_i64(4, now_ms).unwrap();
    s.exec().unwrap();
}

#[test]
fn test_tui_issue_tier3_cert_and_revoke_with_crl_and_audit_log() {
    let ws = TempWorkspace::new("issue-revoke");
    let root_ca = build_ca_fixture(&ws);
    seed_publisher(&ws.db_path, "alice-dev");

    let fp = "SHA256:PkiOperatorKeyFP";
    let db = HubDb::open(&ws.db_path).unwrap();
    let mut app = App::load_with_pki(
        &db,
        ws.db_path.clone(),
        fp.to_owned(),
        ws.pki_dir.clone(),
    )
    .unwrap();

    // Navigate to Tab 3 (Signers) -> Enter drilldown on alice-dev
    app.handle_key(KeyEvent::Char('3'), &db).unwrap();
    app.handle_key(KeyEvent::Enter, &db).unwrap();

    let size = TermSize {
        cols: 120,
        rows: 36,
    };
    let before_frame = render_frame(&app, size);
    assert!(before_frame.contains("X.509 CERTIFICATES (0 issued)"));
    assert!(before_frame.contains("CRL #0"));

    // Press [c] -> Confirmation modal -> Press [y] to issue Tier-3 cert
    app.handle_key(KeyEvent::Char('c'), &db).unwrap();
    let modal_frame = render_frame(&app, size);
    assert!(modal_frame.contains("CONFIRM TIER-3 X.509 CERT ISSUANCE"));

    app.handle_key(KeyEvent::Char('y'), &db).unwrap();
    assert_eq!(app.snapshot.x509_certs.len(), 1);
    let cert_row = app.snapshot.x509_certs[0].clone();
    assert_eq!(cert_row.publisher_id, "alice-dev");
    assert_eq!(cert_row.tier, 3);
    assert_eq!(cert_row.policy_oid, OID_DINOFORGE_TIER_3);
    assert_eq!(cert_row.issued_by_fp.as_deref(), Some(fp));
    assert!(cert_row.revoked_at_ms.is_none());

    // Audit log recorded issue_x509_cert with operator SSH fingerprint
    assert_eq!(app.snapshot.audit_log.len(), 1);
    assert_eq!(app.snapshot.audit_log[0].action, "issue_x509_cert");
    assert_eq!(app.snapshot.audit_log[0].target_type, "x509_cert");
    assert_eq!(app.snapshot.audit_log[0].target_id, cert_row.serial_hex);
    assert_eq!(app.snapshot.audit_log[0].actor, fp);

    // Verify issued cert against PkiTrustStore for Tier-3 App signing (passes) & Tier-0 (rejects)
    let now = now_unix();
    let mut store = PkiTrustStore::new(root_ca.clone(), now).unwrap();
    let tier3_ca = X509Certificate::from_pem_or_der(
        &fs::read(ws.pki_dir.join("dinoforge-tier3-pkg-ca.crt")).unwrap(),
    )
    .unwrap();
    store.add_tier_ca(PkiTier::Tier3App, tier3_ca, now).unwrap();
    let leaf = X509Certificate::from_pem_or_der(cert_row.cert_pem.as_bytes()).unwrap();
    assert_eq!(leaf.serial_hex(), cert_row.serial_hex);
    assert!(leaf.has_code_signing_eku());
    store
        .verify_code_signing_chain(&leaf, &[], ArtifactClass::Tier3App, now)
        .expect("issued Tier-3 cert must verify under Root -> Tier-3 CA");
    assert!(matches!(
        store.verify_code_signing_chain(&leaf, &[], ArtifactClass::Tier0Kernel, now),
        Err(DinopkgError::PkiPolicyViolation(_))
    ));

    // Render TUI after issuance
    let after_issue_frame = render_frame(&app, size);
    assert!(after_issue_frame.contains("X.509 CERTIFICATES (1 issued)"));
    assert!(after_issue_frame.contains(&cert_row.serial_hex[..16]));
    assert!(after_issue_frame.contains("T3:1.3.6.1.4.1.61337.1.3"));
    assert!(after_issue_frame.contains("ACTIVE"));

    // Press [r] -> Confirmation modal -> Press [Enter] to revoke cert & regenerate CRL
    app.handle_key(KeyEvent::Char('r'), &db).unwrap();
    let rev_modal_frame = render_frame(&app, size);
    assert!(rev_modal_frame.contains("CONFIRM X.509 CERT REVOCATION & CRL"));

    app.handle_key(KeyEvent::Enter, &db).unwrap();
    assert!(app.snapshot.x509_certs[0].revoked_at_ms.is_some());

    // CRL regenerated into crl_state (id = 1, crl_number = 1)
    let crl_state = app
        .snapshot
        .crl_state
        .as_ref()
        .expect("crl_state populated after revocation");
    assert_eq!(crl_state.id, 1);
    assert_eq!(crl_state.crl_number, 1);
    assert!(crl_state.crl_pem.contains("-----BEGIN X509 CRL-----"));

    // Verify signed CRL against PkiTrustStore and confirm leaf is now rejected as revoked
    let parsed_crl = X509Crl::from_pem_or_der(crl_state.crl_pem.as_bytes()).unwrap();
    store.add_verified_crl(parsed_crl).unwrap();
    assert!(matches!(
        store.verify_code_signing_chain(&leaf, &[], ArtifactClass::Tier3App, now),
        Err(DinopkgError::CertificateRevoked(_))
    ));

    // Audit log recorded revoke_x509_cert with operator SSH fingerprint
    assert_eq!(app.snapshot.audit_log[0].action, "revoke_x509_cert");
    assert_eq!(app.snapshot.audit_log[0].target_type, "x509_cert");
    assert_eq!(app.snapshot.audit_log[0].target_id, cert_row.serial_hex);
    assert_eq!(app.snapshot.audit_log[0].actor, fp);

    // TUI reflects REVOKED + CRL #1
    let after_rev_frame = render_frame(&app, size);
    assert!(after_rev_frame.contains("CRL #1"));
    assert!(after_rev_frame.contains("1 revoked"));
    assert!(after_rev_frame.contains("REVOKED"));
}

#[test]
fn test_enforces_tier3_only_and_rejects_other_tiers() {
    let ws = TempWorkspace::new("tier3-only");
    let _root_ca = build_ca_fixture(&ws);
    seed_publisher(&ws.db_path, "bob-dev");

    let db = HubDb::open(&ws.db_path).unwrap();

    // 1. Direct issuance call for Tier 0, 1, 2, or 4 must be hard-rejected
    for forbidden_tier in [
        PkiTier::Tier0Kernel,
        PkiTier::Tier1Driver,
        PkiTier::Tier2System,
        PkiTier::Tier4Tls,
    ] {
        let err = db
            .issue_x509_cert_for_tier(&ws.pki_dir, "bob-dev", forbidden_tier, "SHA256:Op")
            .unwrap_err();
        assert!(
            err.to_string().contains("Tier-3"),
            "unexpected error for {forbidden_tier:?}: {err}"
        );
    }

    // 2. Replacing dinoforge-tier3-pkg-ca.{crt,key} with a Tier-0 or Tier-4 CA must be rejected
    for bad_ca in ["tier0", "tier4"] {
        let bad_dir = ws.dir.join(format!("bad_{bad_ca}"));
        fs::create_dir_all(&bad_dir).unwrap();
        fs::copy(
            ws.ca_gen_dir.join(format!("{bad_ca}.crt")),
            bad_dir.join("dinoforge-tier3-pkg-ca.crt"),
        )
        .unwrap();
        fs::copy(
            ws.ca_gen_dir.join(format!("{bad_ca}.key")),
            bad_dir.join("dinoforge-tier3-pkg-ca.key"),
        )
        .unwrap();
        let err = db
            .issue_tier3_x509_cert(&bad_dir, "bob-dev", "SHA256:Op")
            .unwrap_err();
        assert!(
            err.to_string().contains("non-Tier-3"),
            "expected non-Tier-3 rejection for {bad_ca}, got: {err}"
        );
    }

    // 3. Attempting to revoke a non-Tier-3 cert row must be rejected
    let conn = SqliteConn::open_wal(&ws.db_path).unwrap();
    let mut ins = conn
        .prepare(
            "INSERT INTO x509_certs
                (serial_hex, publisher_id, subject_cn, tier, policy_oid, spki_sha256,
                 cert_pem, chain_pem, issued_at_ms, expires_at_ms, revoked_at_ms, revoke_reason, issued_by_fp)
             VALUES ('deadbeef', 'bob-dev', 'sys-daemon', 2, '1.3.6.1.4.1.61337.1.2', '00', 'pem', 'chain', 1000, 2000, NULL, NULL, NULL)",
        )
        .unwrap();
    ins.exec().unwrap();
    drop(ins);
    drop(conn);

    let err = db
        .revoke_x509_cert_and_update_crl(&ws.pki_dir, "deadbeef", "test", "SHA256:Op")
        .unwrap_err();
    assert!(err.to_string().contains("Tier-3"));
}
