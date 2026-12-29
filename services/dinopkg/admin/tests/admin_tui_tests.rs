use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use dinopkg_admin::sqlite_ffi::SqliteConn;
use dinopkg_admin::{
    ActiveTab, App, DiagnosticSeverity, Drilldown, GateDiagnostic, GateEvent, HubDb, KeyEvent,
    TermSize, Theme, parse_key_sequence, render_frame, sanitize_terminal_text,
};
use dinopkg_core::{Checkpoint, MerkleTree, generate_keypair, hash_leaf, key_id_from_pubkey};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDbDir {
    dir: PathBuf,
    db_path: PathBuf,
}

impl TempDbDir {
    fn new(tag: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "dinopkg-admin-test-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("hub.db");
        Self { dir, db_path }
    }

    fn path(&self) -> &Path {
        &self.db_path
    }
}

impl Drop for TempDbDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn seed_realistic_hub_db(db_path: &Path) -> (String, String) {
    let db = HubDb::open(db_path).expect("open HubDb");
    drop(db);

    let conn = SqliteConn::open_wal(db_path).expect("open sqlite conn");
    let now = now_ms();

    let (alice_sk, alice_vk) = generate_keypair().expect("alice keypair");
    let alice_pk_bytes = alice_vk.to_bytes();
    let alice_pk_hex = hex::encode(alice_pk_bytes);
    let alice_key_id = key_id_from_pubkey(&alice_pk_bytes);
    let _ = alice_sk;

    let (_, bob_vk) = generate_keypair().expect("bob keypair");
    let bob_pk_bytes = bob_vk.to_bytes();
    let bob_pk_hex = hex::encode(bob_pk_bytes);
    let bob_key_id = key_id_from_pubkey(&bob_pk_bytes);

    let (reg_sk, _) = generate_keypair().expect("registry keypair");

    // 1. Publishers
    let mut s = conn
        .prepare(
            "INSERT INTO publishers (publisher_id, key_id, ed25519_pubkey, status, registered_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .unwrap();
    s.bind_text(1, "alice-dev").unwrap();
    s.bind_text(2, &alice_key_id).unwrap();
    s.bind_text(3, &alice_pk_hex).unwrap();
    s.bind_text(4, "active").unwrap();
    s.bind_i64(5, now - 86_400_000 * 5).unwrap();
    s.bind_i64(6, now - 86_400_000).unwrap();
    s.exec().unwrap();
    drop(s);

    let mut s = conn
        .prepare(
            "INSERT INTO publishers (publisher_id, key_id, ed25519_pubkey, status, registered_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .unwrap();
    s.bind_text(1, "bob-gpu").unwrap();
    s.bind_text(2, &bob_key_id).unwrap();
    s.bind_text(3, &bob_pk_hex).unwrap();
    s.bind_text(4, "suspended").unwrap();
    s.bind_i64(5, now - 86_400_000 * 3).unwrap();
    s.bind_i64(6, now - 3_600_000).unwrap();
    s.exec().unwrap();
    drop(s);

    // 2. Merkle Leaves & Checkpoint
    let leaf0 = hash_leaf(b"dino-shell@1.2.0:x86_64");
    let leaf1 = hash_leaf(b"dino-paint@0.9.1:aarch64");
    let leaf2 = hash_leaf(b"loom-bench@2.0.0:x86_64");
    let leaf0_hex = hex::encode(leaf0);
    let leaf1_hex = hex::encode(leaf1);
    let leaf2_hex = hex::encode(leaf2);

    let tree = MerkleTree::from_leaf_hashes(vec![leaf0, leaf1, leaf2]);
    let root = tree.root();
    let root_hex = hex::encode(root);
    let ckpt = Checkpoint::sign(
        "hub.dinoforgeos.org/log/v1",
        3,
        root,
        now as u64,
        "dinoforge-registry-v1",
        &reg_sk,
    )
    .expect("sign checkpoint");
    let ckpt_json = serde_json::to_string(&ckpt).unwrap();

    for (idx, (lh, name, ver, arch, pub_id)) in [
        (&leaf0_hex, "dino-shell", "1.2.0", "x86_64", "alice-dev"),
        (&leaf1_hex, "dino-paint", "0.9.1", "aarch64", "alice-dev"),
        (&leaf2_hex, "loom-bench", "2.0.0", "x86_64", "bob-gpu"),
    ]
    .iter()
    .enumerate()
    {
        let mut ms = conn
            .prepare(
                "INSERT INTO merkle_log (log_index, leaf_hash, package_name, version, arch, publisher_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .unwrap();
        ms.bind_i64(1, idx as i64).unwrap();
        ms.bind_text(2, lh).unwrap();
        ms.bind_text(3, name).unwrap();
        ms.bind_text(4, ver).unwrap();
        ms.bind_text(5, arch).unwrap();
        ms.bind_text(6, pub_id).unwrap();
        ms.bind_i64(7, now - 3_600_000 * (3 - idx as i64)).unwrap();
        ms.exec().unwrap();
    }

    let mut cs = conn
        .prepare(
            "INSERT INTO merkle_checkpoints (tree_size, root_hash, checkpoint_json, created_at)
             VALUES (?1, ?2, ?3, ?4)",
        )
        .unwrap();
    cs.bind_i64(1, 3).unwrap();
    cs.bind_text(2, &root_hex).unwrap();
    cs.bind_text(3, &ckpt_json).unwrap();
    cs.bind_i64(4, now - 1_000).unwrap();
    cs.exec().unwrap();
    drop(cs);

    // 3. Packages (alice-dev owns 2 distinct apps, bob-gpu owns 1)
    let env_json = serde_json::json!({
        "manifest_blake3": "11".repeat(32),
        "archive_blake3": "22".repeat(32),
        "log_leaf_hash": leaf0_hex,
        "publisher": {
            "publisher_key_id": alice_key_id,
            "ed25519_pubkey": alice_pk_hex,
            "sig": "aa".repeat(64)
        },
        "registry": {
            "registry_key_id": "dinoforge-registry-v1",
            "ed25519_pubkey": hex::encode(reg_sk.verifying_key().to_bytes()),
            "sig": "bb".repeat(64),
            "log_index": 0,
            "issued_at": now as u64
        }
    })
    .to_string();

    for (name, ver, arch, pub_id, log_idx, size) in [
        ("dino-shell", "1.2.0", "x86_64", "alice-dev", 0i64, 524_288i64),
        ("dino-shell", "1.1.0", "x86_64", "alice-dev", 0i64, 512_000i64),
        ("dino-paint", "0.9.1", "aarch64", "alice-dev", 1i64, 1_048_576i64),
        ("loom-bench", "2.0.0", "x86_64", "bob-gpu", 2i64, 262_144i64),
    ] {
        let mut ps = conn
            .prepare(
                "INSERT INTO packages
                    (name, version, arch, publisher_id, manifest_blake3, archive_blake3,
                     dpk_blake3, dpk_path, size_bytes, envelope_json, log_index, yanked, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12)",
            )
            .unwrap();
        ps.bind_text(1, name).unwrap();
        ps.bind_text(2, ver).unwrap();
        ps.bind_text(3, arch).unwrap();
        ps.bind_text(4, pub_id).unwrap();
        ps.bind_text(5, &"11".repeat(32)).unwrap();
        ps.bind_text(6, &"22".repeat(32)).unwrap();
        ps.bind_text(7, &"33".repeat(32)).unwrap();
        ps.bind_text(8, "/nonexistent/pkg.dpk").unwrap();
        ps.bind_i64(9, size).unwrap();
        ps.bind_text(10, &env_json).unwrap();
        ps.bind_i64(11, log_idx).unwrap();
        ps.bind_i64(12, now - 7_200_000 + log_idx * 1_000).unwrap();
        ps.exec().unwrap();
    }

    // 4. Downloads across 24h & 7d
    for (i, (name, ver, arch, age_ms)) in [
        ("dino-shell", "1.2.0", "x86_64", 1_800_000i64),
        ("dino-shell", "1.2.0", "x86_64", 7_200_000i64),
        ("dino-paint", "0.9.1", "aarch64", 3_600_000i64),
        ("loom-bench", "2.0.0", "x86_64", 3 * 86_400_000i64),
    ]
    .iter()
    .enumerate()
    {
        let mut ds = conn
            .prepare(
                "INSERT INTO downloads (artifact_kind, package_name, version, arch, artifact_blake3, bytes_sent, downloaded_at)
                 VALUES ('dpk', ?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .unwrap();
        ds.bind_text(1, name).unwrap();
        ds.bind_text(2, ver).unwrap();
        ds.bind_text(3, arch).unwrap();
        ds.bind_text(4, &"33".repeat(32)).unwrap();
        ds.bind_i64(5, 250_000 + (i as i64) * 10_000).unwrap();
        ds.bind_i64(6, now - age_ms).unwrap();
        ds.exec().unwrap();
    }

    // 5. Submissions with 6-Gate diagnostics & events (including elf_audit & loomc)
    let diags = vec![
        GateDiagnostic {
            gate: 2,
            file: "shaders/blur.loom".to_owned(),
            line: 12,
            column: Some(1),
            severity: DiagnosticSeverity::Info,
            code: "LOOMC_OK".to_owned(),
            message: "Compiled .loom shader for agx, rdna3, spirv".to_owned(),
        },
        GateDiagnostic {
            gate: 4,
            file: "bin/dino-shell.elf".to_owned(),
            line: 1,
            column: None,
            severity: DiagnosticSeverity::Info,
            code: "ELF_AUDIT_OK".to_owned(),
            message: "Verified elf_audit caps: CAP_GPU CAP_DISPLAY CAP_IPC".to_owned(),
        },
    ];
    let events = vec![
        GateEvent::Passed {
            submission_id: "sub-001".to_owned(),
            gate: 1,
            gate_name: "Ed25519 Signature".to_owned(),
            duration_ms: 4,
            summary: "Publisher signature verified".to_owned(),
            timestamp_ms: (now - 10_000) as u64,
        },
        GateEvent::Passed {
            submission_id: "sub-001".to_owned(),
            gate: 2,
            gate_name: "SAST & loomc".to_owned(),
            duration_ms: 42,
            summary: "No advisories; blur.loom compiled to agx/rdna3".to_owned(),
            timestamp_ms: (now - 9_000) as u64,
        },
        GateEvent::Passed {
            submission_id: "sub-001".to_owned(),
            gate: 4,
            gate_name: "elf_audit".to_owned(),
            duration_ms: 15,
            summary: "CAP_GPU CAP_DISPLAY CAP_IPC verified".to_owned(),
            timestamp_ms: (now - 7_000) as u64,
        },
        GateEvent::Passed {
            submission_id: "sub-001".to_owned(),
            gate: 6,
            gate_name: "Registry Counter-Sign".to_owned(),
            duration_ms: 6,
            summary: "Logged at Merkle index 0".to_owned(),
            timestamp_ms: (now - 5_000) as u64,
        },
    ];

    let mut ss = conn
        .prepare(
            "INSERT INTO submissions
                (submission_id, package_name, version, arch, publisher_id, status,
                 current_gate, diagnostics_json, events_json, package_blake3, error_message, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?12)",
        )
        .unwrap();
    ss.bind_text(1, "sub-001").unwrap();
    ss.bind_text(2, "dino-shell").unwrap();
    ss.bind_text(3, "1.2.0").unwrap();
    ss.bind_text(4, "x86_64").unwrap();
    ss.bind_text(5, "alice-dev").unwrap();
    ss.bind_text(6, "accepted").unwrap();
    ss.bind_i64(7, 6).unwrap();
    ss.bind_text(8, &serde_json::to_string(&diags).unwrap())
        .unwrap();
    ss.bind_text(9, &serde_json::to_string(&events).unwrap())
        .unwrap();
    ss.bind_text(10, &"33".repeat(32)).unwrap();
    ss.bind_i64(11, now - 12_000).unwrap();
    ss.bind_i64(12, now - 5_000).unwrap();
    ss.exec().unwrap();
    drop(ss);

    // A rejected submission by bob-gpu at Gate 4
    let rej_diags = vec![GateDiagnostic {
        gate: 4,
        file: "bin/bad.elf".to_owned(),
        line: 88,
        column: None,
        severity: DiagnosticSeverity::Error,
        code: "ELF_UNDECLARED_CAP".to_owned(),
        message: "Binary imports CAP_NET syscall without manifest permission".to_owned(),
    }];
    let rej_events = vec![GateEvent::Rejected {
        submission_id: "sub-002".to_owned(),
        gate: 4,
        gate_name: "elf_audit".to_owned(),
        reason: "Undeclared CAP_NET capability".to_owned(),
        diagnostics: rej_diags.clone(),
        timestamp_ms: (now - 2_000) as u64,
    }];
    let mut ss2 = conn
        .prepare(
            "INSERT INTO submissions
                (submission_id, package_name, version, arch, publisher_id, status,
                 current_gate, diagnostics_json, events_json, package_blake3, error_message, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11, ?12)",
        )
        .unwrap();
    ss2.bind_text(1, "sub-002").unwrap();
    ss2.bind_text(2, "loom-bench").unwrap();
    ss2.bind_text(3, "2.1.0").unwrap();
    ss2.bind_text(4, "x86_64").unwrap();
    ss2.bind_text(5, "bob-gpu").unwrap();
    ss2.bind_text(6, "rejected").unwrap();
    ss2.bind_i64(7, 4).unwrap();
    ss2.bind_text(8, &serde_json::to_string(&rej_diags).unwrap())
        .unwrap();
    ss2.bind_text(9, &serde_json::to_string(&rej_events).unwrap())
        .unwrap();
    ss2.bind_text(10, "Gate 4 elf_audit rejected undeclared CAP_NET")
        .unwrap();
    ss2.bind_i64(11, now - 3_000).unwrap();
    ss2.bind_i64(12, now - 2_000).unwrap();
    ss2.exec().unwrap();

    (alice_key_id, root_hex)
}

#[test]
fn test_all_six_tabs_render_and_box_art() {
    let tmp = TempDbDir::new("all-tabs");
    let (alice_key_id, root_hex) = seed_realistic_hub_db(tmp.path());

    let db = HubDb::open(tmp.path()).unwrap();
    let mut app = App::load(&db, tmp.path().to_path_buf(), "SHA256:TestOperatorKeyFP".to_owned())
        .unwrap();
    let size = TermSize {
        cols: 120,
        rows: 36,
    };

    // Tab 1: Dashboard
    let f1 = render_frame(&app, size);
    assert!(f1.contains("╔"));
    assert!(f1.contains("╚"));
    assert!(f1.contains("DINOPKG-ADMIN"));
    assert!(f1.contains("SHA256:TestOperatorKeyFP"));
    assert!(f1.contains("REGISTRY & DOWNLOADS"));
    assert!(f1.contains("6-GATE & MERKLE LOG"));
    assert!(f1.contains("VM HOST TELEMETRY"));
    assert!(f1.contains(&root_hex[..16]));
    assert!(f1.contains('▁') || f1.contains('█'));

    // Tab 2: Packages
    app.handle_key(KeyEvent::Char('2'), &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Packages);
    let f2 = render_frame(&app, size);
    assert!(f2.contains("APPS / PACKAGES"));
    assert!(f2.contains("dino-shell"));
    assert!(f2.contains("dino-paint"));
    assert!(f2.contains("loom-bench"));

    // Tab 3: Signers
    app.handle_key(KeyEvent::Char('3'), &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Signers);
    let f3 = render_frame(&app, size);
    assert!(f3.contains("ED25519 SIGNERS / PUBLISHERS"));
    assert!(f3.contains("alice-dev"));
    assert!(f3.contains(&alice_key_id[..12]));
    assert!(f3.contains("bob-gpu"));

    // Tab 4: Submissions
    app.handle_key(KeyEvent::Char('4'), &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Submissions);
    let f4 = render_frame(&app, size);
    assert!(f4.contains("SUBMISSIONS & 6-GATE VERIFICATION PIPELINE"));
    assert!(f4.contains("sub-001"));
    assert!(f4.contains("sub-002"));

    // Tab 5: Merkle Transparency Log
    app.handle_key(KeyEvent::Char('5'), &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Merkle);
    let f5 = render_frame(&app, size);
    assert!(f5.contains("RFC 6962 BLAKE3 MERKLE TRANSPARENCY LOG"));
    assert!(f5.contains("CHECKPOINT ROOT MATCH"));

    // Tab 6: Admin Audit Log
    app.handle_key(KeyEvent::Char('6'), &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Audit);
    let f6 = render_frame(&app, size);
    assert!(f6.contains("ADMIN AUDIT LOG"));
}

#[test]
fn test_search_filter_and_signer_owned_apps_drilldown() {
    let tmp = TempDbDir::new("drilldown");
    seed_realistic_hub_db(tmp.path());

    let db = HubDb::open(tmp.path()).unwrap();
    let mut app = App::load(&db, tmp.path().to_path_buf(), "SHA256:FpDrill".to_owned()).unwrap();
    let size = TermSize {
        cols: 120,
        rows: 36,
    };

    // Switch to Signers tab, filter for "alice" via `/` live search
    app.handle_key(KeyEvent::Char('3'), &db).unwrap();
    app.handle_key(KeyEvent::Char('/'), &db).unwrap();
    for ch in "alice".chars() {
        app.handle_key(KeyEvent::Char(ch), &db).unwrap();
    }
    app.handle_key(KeyEvent::Enter, &db).unwrap();

    assert_eq!(app.filtered_publishers().len(), 1);
    assert_eq!(app.filtered_publishers()[0].publisher_id, "alice-dev");

    // Press Enter on alice-dev to open Signer -> Owned Apps drilldown
    app.handle_key(KeyEvent::Enter, &db).unwrap();
    assert!(matches!(
        app.drilldown_stack.last(),
        Some(Drilldown::SignerDetail { publisher_id, .. }) if publisher_id == "alice-dev"
    ));

    let frame = render_frame(&app, size);
    assert!(frame.contains("SIGNER DRILLDOWN: alice-dev"));
    assert!(frame.contains("OWNED APPS (3 packages)"));
    assert!(frame.contains("dino-shell"));
    assert!(frame.contains("dino-paint"));
    assert!(!frame.contains("loom-bench")); // owned by bob-gpu, NOT alice-dev!
    assert!(frame.contains("RECENT SUBMISSIONS BY alice-dev"));
    assert!(frame.contains("sub-001"));

    // Press Enter on selected owned app to jump into Package Inspector
    app.handle_key(KeyEvent::Enter, &db).unwrap();
    assert!(matches!(
        app.drilldown_stack.last(),
        Some(Drilldown::PackageDetail(_))
    ));
    let pkg_frame = render_frame(&app, size);
    assert!(pkg_frame.contains("PACKAGE INSPECTOR:"));
    assert!(pkg_frame.contains("elf_audit Caps:"));
    assert!(pkg_frame.contains(".loom GPU ISAs:"));
    assert!(pkg_frame.contains("VERSION HISTORY"));

    // Back twice returns to list view
    app.handle_key(KeyEvent::Esc, &db).unwrap();
    assert!(matches!(
        app.drilldown_stack.last(),
        Some(Drilldown::SignerDetail { .. })
    ));
    app.handle_key(KeyEvent::Backspace, &db).unwrap();
    assert!(app.drilldown_stack.is_empty());
}

#[test]
fn test_mutations_require_confirm_and_write_audit_log() {
    let tmp = TempDbDir::new("mutations");
    seed_realistic_hub_db(tmp.path());

    let fp = "SHA256:AdminOperatorEd25519FP";
    let db = HubDb::open(tmp.path()).unwrap();
    let mut app = App::load(&db, tmp.path().to_path_buf(), fp.to_owned()).unwrap();

    // 1) Packages tab -> press 'y' to yank selected package, cancel with 'n' first
    app.handle_key(KeyEvent::Char('2'), &db).unwrap();
    let target_name = app.filtered_packages()[0].name.clone();
    app.handle_key(KeyEvent::Char('y'), &db).unwrap();
    assert!(app.modal.is_some());
    app.handle_key(KeyEvent::Char('n'), &db).unwrap();
    assert!(app.modal.is_none());
    assert!(!app.filtered_packages()[0].yanked);
    assert!(app.snapshot.audit_log.is_empty());

    // Now yank and confirm with 'y'
    app.handle_key(KeyEvent::Char('y'), &db).unwrap();
    app.handle_key(KeyEvent::Char('y'), &db).unwrap();
    assert!(app.filtered_packages()[0].yanked);
    assert_eq!(app.snapshot.audit_log.len(), 1);
    assert_eq!(app.snapshot.audit_log[0].actor, fp);
    assert_eq!(app.snapshot.audit_log[0].action, "yank_package");
    assert!(app.snapshot.audit_log[0].target_id.starts_with(&target_name));

    // 2) Signers tab -> suspend alice-dev, then verify alice-dev (validates Ed25519 key)
    app.handle_key(KeyEvent::Char('3'), &db).unwrap();
    let alice_idx = app
        .filtered_publishers()
        .iter()
        .position(|p| p.publisher_id == "alice-dev")
        .unwrap();
    app.pub_selected = alice_idx;

    app.handle_key(KeyEvent::Char('s'), &db).unwrap();
    app.handle_key(KeyEvent::Enter, &db).unwrap();
    assert_eq!(
        app.snapshot
            .publishers
            .iter()
            .find(|p| p.publisher_id == "alice-dev")
            .unwrap()
            .status,
        "suspended"
    );
    assert_eq!(app.snapshot.audit_log[0].action, "suspend_publisher");
    assert_eq!(app.snapshot.audit_log[0].actor, fp);

    // Verify (reactivate) alice-dev
    app.handle_key(KeyEvent::Char('v'), &db).unwrap();
    app.handle_key(KeyEvent::Char('Y'), &db).unwrap();
    assert_eq!(
        app.snapshot
            .publishers
            .iter()
            .find(|p| p.publisher_id == "alice-dev")
            .unwrap()
            .status,
        "active"
    );
    assert_eq!(app.snapshot.audit_log[0].action, "verify_publisher");

    // 3) Audit log tab renders all 3 recorded actions with fingerprint
    app.handle_key(KeyEvent::Char('6'), &db).unwrap();
    let audit_frame = render_frame(
        &app,
        TermSize {
            cols: 120,
            rows: 36,
        },
    );
    assert!(audit_frame.contains("SHA256:AdminOperatorEd25"));
    assert!(audit_frame.contains("verify_publisher"));
    assert!(audit_frame.contains("suspend_publisher"));
    assert!(audit_frame.contains("yank_package"));
}

#[test]
fn test_submission_six_gate_drilldown_and_merkle_live_verification() {
    let tmp = TempDbDir::new("merkle-gates");
    seed_realistic_hub_db(tmp.path());

    let db = HubDb::open(tmp.path()).unwrap();
    let mut app = App::load(&db, tmp.path().to_path_buf(), "SHA256:MerkleOp".to_owned()).unwrap();
    let size = TermSize {
        cols: 120,
        rows: 36,
    };

    // Tab 4 drilldown on sub-002 (rejected at Gate 4)
    app.handle_key(KeyEvent::Char('4'), &db).unwrap();
    let sub2_idx = app
        .filtered_submissions()
        .iter()
        .position(|s| s.submission_id == "sub-002")
        .unwrap();
    app.sub_selected = sub2_idx;
    app.handle_key(KeyEvent::Enter, &db).unwrap();

    let detail_frame = render_frame(&app, size);
    assert!(detail_frame.contains("6-GATE INSPECTOR: sub-002"));
    assert!(detail_frame.contains("[4:elf_audit:FAIL]"));
    assert!(detail_frame.contains("ELF_UNDECLARED_CAP"));

    // Tab 5 live Merkle verification [v]
    app.handle_key(KeyEvent::Char('5'), &db).unwrap();
    app.handle_key(KeyEvent::Char('v'), &db).unwrap();
    let report = app.merkle_report.as_ref().expect("merkle report");
    assert!(report.chain_intact);
    assert!(report.contiguous_indices);
    assert_eq!(report.checkpoint_sig_valid, Some(true));
    assert_eq!(report.entry_count, 3);

    let m_frame = render_frame(&app, size);
    assert!(m_frame.contains("VERIFICATION PASSED"));
    assert!(m_frame.contains("Ed25519-OK"));

    // Tamper with a merkle_log leaf hash directly in SQLite and verify detection!
    let conn = SqliteConn::open_wal(tmp.path()).unwrap();
    conn.exec_batch(&format!(
        "UPDATE merkle_log SET leaf_hash = '{}' WHERE log_index = 1;",
        "ff".repeat(32)
    ))
    .unwrap();
    drop(conn);

    app.handle_key(KeyEvent::Char('v'), &db).unwrap();
    let bad_report = app.merkle_report.as_ref().expect("bad report");
    assert!(!bad_report.chain_intact);
    assert!(!bad_report.errors.is_empty());
    let m_bad_frame = render_frame(&app, size);
    assert!(m_bad_frame.contains("VERIFICATION FAILED"));
}

#[test]
fn test_vt100_key_parser_and_ansi_sanitization() {
    assert_eq!(parse_key_sequence(b"\x1b[A"), Some((KeyEvent::Up, 3)));
    assert_eq!(parse_key_sequence(b"\x1b[B"), Some((KeyEvent::Down, 3)));
    assert_eq!(parse_key_sequence(b"\x1b[C"), Some((KeyEvent::Right, 3)));
    assert_eq!(parse_key_sequence(b"\x1b[D"), Some((KeyEvent::Left, 3)));
    assert_eq!(parse_key_sequence(b"\x1bOA"), Some((KeyEvent::Up, 3)));
    assert_eq!(parse_key_sequence(b"\x1bOC"), Some((KeyEvent::Right, 3)));
    assert_eq!(parse_key_sequence(b"\x1bOD"), Some((KeyEvent::Left, 3)));
    assert_eq!(parse_key_sequence(b"\x1b[5~"), Some((KeyEvent::PageUp, 4)));
    assert_eq!(
        parse_key_sequence(b"\x1b[6~"),
        Some((KeyEvent::PageDown, 4))
    );
    assert_eq!(parse_key_sequence(b"\r"), Some((KeyEvent::Enter, 1)));
    assert_eq!(parse_key_sequence(b"\x7f"), Some((KeyEvent::Backspace, 1)));
    assert_eq!(parse_key_sequence(b"\x03"), Some((KeyEvent::CtrlC, 1)));
    assert_eq!(parse_key_sequence(b"q"), Some((KeyEvent::Char('q'), 1)));

    // Ensure untrusted escape injections are stripped cleanly
    let malicious = "bad\x1b[31mRED\x1b[2Jpkg\nname";
    assert_eq!(sanitize_terminal_text(malicious), "badREDpkg name");
}

#[test]
fn test_cli_smoke_render_binary_all_tabs() {
    let tmp = TempDbDir::new("cli-smoke");
    seed_realistic_hub_db(tmp.path());

    let bin = env!("CARGO_BIN_EXE_dinopkg-admin");
    for tab in ["1", "2", "3", "4", "5", "6"] {
        let out = Command::new(bin)
            .args([
                "--db",
                tmp.path().to_str().unwrap(),
                "--audit-fp",
                "SHA256:SmokeCliFP",
                "--smoke-render",
                "--tab",
                tab,
                "--cols",
                "110",
                "--rows",
                "32",
            ])
            .output()
            .expect("run dinopkg-admin --smoke-render");
        assert!(
            out.status.success(),
            "tab {tab} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("DINOPKG-ADMIN"));
        assert!(stdout.contains("SHA256:SmokeCliFP"));
        assert!(stdout.contains("╔"));
        assert!(stdout.contains("╚"));
    }
}

#[test]
fn test_env_fingerprint_fallback_revoke_and_compact_terminal() {
    let tmp = TempDbDir::new("env-revoke");
    seed_realistic_hub_db(tmp.path());

    // 1) Verify DINOADMIN_KEY_FP env var is picked up when --audit-fp "" is passed (ForceCommand case)
    let bin = env!("CARGO_BIN_EXE_dinopkg-admin");
    let out = Command::new(bin)
        .env("DINOADMIN_KEY_FP", "SHA256:EnvForceCmdFP")
        .args([
            "--db",
            tmp.path().to_str().unwrap(),
            "--audit-fp",
            "",
            "--smoke-render",
            "--tab",
            "1",
            "--cols",
            "80",
            "--rows",
            "24",
        ])
        .output()
        .expect("run with DINOADMIN_KEY_FP");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SHA256:EnvForceCmdFP"));
    assert!(stdout.contains("REGISTRY:"));

    // 2) Verify revoke_package and revoke_publisher actions write to admin_audit_log
    let db = HubDb::open(tmp.path()).unwrap();
    let mut app = App::load(&db, tmp.path().to_path_buf(), "SHA256:RevokerFP".to_owned()).unwrap();

    app.handle_key(KeyEvent::Char('2'), &db).unwrap();
    app.handle_key(KeyEvent::Char('x'), &db).unwrap();
    app.handle_key(KeyEvent::Char('y'), &db).unwrap();
    assert_eq!(app.snapshot.audit_log[0].action, "revoke_package");
    assert_eq!(app.snapshot.audit_log[0].actor, "SHA256:RevokerFP");

    app.handle_key(KeyEvent::Char('3'), &db).unwrap();
    app.handle_key(KeyEvent::Char('x'), &db).unwrap();
    app.handle_key(KeyEvent::Char('y'), &db).unwrap();
    assert_eq!(app.snapshot.audit_log[0].action, "revoke_publisher");
    assert_eq!(app.snapshot.audit_log[0].actor, "SHA256:RevokerFP");
}

#[test]
fn test_theme_cycling_and_light_mode_terminal_contrast_safety() {
    let tmp = TempDbDir::new("theme-contrast");
    seed_realistic_hub_db(tmp.path());

    let db = HubDb::open(tmp.path()).unwrap();
    let mut app = App::load(&db, tmp.path().to_path_buf(), "SHA256:ThemeFP".to_owned()).unwrap();
    let size = TermSize {
        cols: 120,
        rows: 36,
    };

    assert_eq!(app.theme, Theme::Slate);

    // Cycle Slate -> Amber CRT -> Mono -> Slate and verify every tab under every theme
    for expected_theme in [Theme::Slate, Theme::AmberCrt, Theme::Mono] {
        assert_eq!(app.theme, expected_theme);
        for tab_key in ['1', '2', '3', '4', '5', '6'] {
            app.handle_key(KeyEvent::Char(tab_key), &db).unwrap();
            let frame = render_frame(&app, size);

            // NEVER emit bare SGR reset (\x1b[0m) or DIM (\x1b[2m) inside a rendered frame!
            assert!(
                !frame.contains("\x1b[0m"),
                "frame for {expected_theme:?} tab {tab_key} contained bare \\x1b[0m"
            );
            assert!(
                !frame.contains("\x1b[2m"),
                "frame for {expected_theme:?} tab {tab_key} contained unreadable DIM \\x1b[2m"
            );
            assert!(frame.contains("\x1b[K"));
            assert!(frame.contains("\x1b[J"));
            assert!(frame.contains(&format!("Theme:{}", expected_theme.label())));

            if expected_theme != Theme::Mono {
                assert!(
                    frame.contains("\x1b[48;5;233m"),
                    "missing explicit BG_CANVAS on {expected_theme:?}"
                );
            } else {
                assert!(
                    frame.contains("\x1b[7m") || frame.contains("\x1b[7;1m"),
                    "Mono theme must use reverse-video"
                );
            }
        }
        app.handle_key(KeyEvent::Char('t'), &db).unwrap();
    }
    assert_eq!(app.theme, Theme::Slate);
}

#[test]
fn test_left_right_arrows_cycle_tabs_without_hijacking_modal_search_or_signer_certs() {
    let tmp = TempDbDir::new("lr-tabs");
    seed_realistic_hub_db(tmp.path());

    let db = HubDb::open(tmp.path()).unwrap();
    let mut app = App::load(&db, tmp.path().to_path_buf(), "SHA256:ArrowFP".to_owned()).unwrap();
    let size = TermSize {
        cols: 120,
        rows: 36,
    };

    // 1. Top-level wraparound: Dashboard (1) -> Left -> Audit (6) -> Right -> Dashboard (1)
    assert_eq!(app.tab, ActiveTab::Dashboard);
    let f_dash = render_frame(&app, size);
    assert!(f_dash.contains("←/→:Tab"));

    app.handle_key(KeyEvent::Left, &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Audit);
    app.handle_key(KeyEvent::Right, &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Dashboard);
    app.handle_key(KeyEvent::Right, &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Packages);

    // 2. Does NOT hijack active search input
    app.handle_key(KeyEvent::Char('/'), &db).unwrap();
    assert!(app.search_active);
    app.handle_key(KeyEvent::Left, &db).unwrap();
    app.handle_key(KeyEvent::Right, &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Packages);
    app.handle_key(KeyEvent::Esc, &db).unwrap();

    // 3. Does NOT hijack active confirmation modal
    app.handle_key(KeyEvent::Char('y'), &db).unwrap();
    assert!(app.modal.is_some());
    app.handle_key(KeyEvent::Right, &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Packages);
    assert!(app.modal.is_some());
    app.handle_key(KeyEvent::Esc, &db).unwrap();

    // 4. Inside PackageDetail (doesn't use Left/Right), Left/Right switches tabs cleanly
    app.handle_key(KeyEvent::Enter, &db).unwrap();
    assert!(matches!(
        app.drilldown_stack.last(),
        Some(Drilldown::PackageDetail(_))
    ));
    app.handle_key(KeyEvent::Right, &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Signers);
    assert!(app.drilldown_stack.is_empty());

    // 5. Inside SignerDetail (uses Left/Right for X.509 cert selection), Left/Right stays in SignerDetail
    app.handle_key(KeyEvent::Enter, &db).unwrap();
    assert!(matches!(
        app.drilldown_stack.last(),
        Some(Drilldown::SignerDetail { .. })
    ));
    app.handle_key(KeyEvent::Right, &db).unwrap();
    app.handle_key(KeyEvent::Left, &db).unwrap();
    assert_eq!(app.tab, ActiveTab::Signers);
    assert!(matches!(
        app.drilldown_stack.last(),
        Some(Drilldown::SignerDetail { .. })
    ));
}
