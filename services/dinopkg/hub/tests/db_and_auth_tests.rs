mod common;

use dinopkg_core::{generate_keypair, hash_leaf};
use dinopkg_hub::{
    CheckpointResponse, MerkleProofResponse, PublisherRecord, RegisterPublisherRequest, RegistryDb,
    publisher_registration_transcript,
    sqlite_ffi::{SqlParam, SqliteConnection},
};

use common::{
    TempTestDir, TestServer, build_signed_dpk, http_request, make_dpk_submit_request,
    make_pipeline_dispatcher, now_ms, register_publisher_http,
};

#[tokio::test]
async fn sqlite_wal_mode_and_persistence_across_reopen() {
    let dir = TempTestDir::new("hub-wal");
    let (reg_sk, reg_vk) = generate_keypair().expect("reg keypair");
    let (pub_sk, _pub_vk) = generate_keypair().expect("pub keypair");

    {
        let db = RegistryDb::open(dir.path(), "hub.test/log/v1", reg_sk.clone()).expect("open db");
        assert_eq!(db.journal_mode().expect("journal mode").to_lowercase(), "wal");

        let (_pub_rec, created) = db
            .register_publisher("acme-dev", &pub_sk.verifying_key().to_bytes())
            .expect("register publisher");
        assert!(created);

        let (_manifest, dpk_bytes, envelope) = build_signed_dpk(
            "persist-pkg",
            "1.0.0",
            "aarch64",
            "acme-dev",
            &[("share/readme.txt", b"hello wal", false)],
            &pub_sk,
        );
        db.record_submission_and_nonce(
            "sub-1",
            "persist-pkg",
            "1.0.0",
            "aarch64",
            "acme-dev",
            "nonce-1",
            now_ms(),
        )
        .expect("record sub");
        let pkg = db
            .publish_verified_package(
                "sub-1",
                &dpk_bytes,
                Some(envelope),
                &pub_sk.verifying_key().to_bytes(),
                &[1u8; 64],
                None,
                &[],
            )
            .expect("publish");
        assert_eq!(pkg.log_index, 0);
    }

    let db2 = RegistryDb::open(dir.path(), "hub.test/log/v1", reg_sk).expect("reopen db");
    assert_eq!(db2.tree_len().expect("tree len"), 1);
    assert!(db2.get_publisher("acme-dev").expect("pub").is_some());
    assert!(
        db2.get_package("persist-pkg", "1.0.0", "aarch64")
            .expect("pkg")
            .is_some()
    );
    let ckpt = db2.current_checkpoint().expect("ckpt");
    ckpt.checkpoint
        .verify(&reg_vk.to_bytes())
        .expect("checkpoint sig valid after reopen");
}

#[tokio::test]
async fn publisher_registration_challenge_signature_and_anti_hijack() {
    let dir = TempTestDir::new("hub-pub-reg");
    let (reg_sk, _) = generate_keypair().unwrap();
    let db = RegistryDb::open(dir.path(), "hub.test/log/v1", reg_sk.clone()).unwrap();
    let dispatcher = make_pipeline_dispatcher(&db, reg_sk);
    let srv = TestServer::start(db, dispatcher, 16 * 1024 * 1024).await;

    let (pub_sk, _) = generate_keypair().unwrap();
    let (attacker_sk, _) = generate_keypair().unwrap();

    // Reject forged registration signature.
    let ts = now_ms();
    let pk = pub_sk.verifying_key().to_bytes();
    let transcript = publisher_registration_transcript("dev-one", &pk, "ch-forged", ts);
    let wrong_sig = attacker_sk.sign(&transcript).to_bytes();
    let forged_req = RegisterPublisherRequest {
        publisher_id: "dev-one".to_owned(),
        ed25519_pubkey: hex::encode(pk),
        challenge: "ch-forged".to_owned(),
        timestamp_ms: ts,
        signature: hex::encode(wrong_sig),
    };
    let resp = http_request(
        &srv,
        "POST",
        "/v1/publishers/register",
        &serde_json::to_vec(&forged_req).unwrap(),
    )
    .await;
    assert_eq!(resp.status, 401);

    // Valid challenge-response registration succeeds with 201 Created.
    let status = register_publisher_http(&srv, "dev-one", &pub_sk).await;
    assert_eq!(status, 201);

    // Idempotent re-registration with same key returns 200 OK.
    let status2 = register_publisher_http(&srv, "dev-one", &pub_sk).await;
    assert_eq!(status2, 200);

    // Attempting to hijack publisher_id with a different key returns 409 Conflict.
    let status3 = register_publisher_http(&srv, "dev-one", &attacker_sk).await;
    assert_eq!(status3, 409);

    // Confirm registered key_id and challenge replay rejection.
    let valid_pub = pub_sk.verifying_key().to_bytes();
    let expected_key_id = dinopkg_core::key_id_from_pubkey(&valid_pub);
    let ch_resp = http_request(
        &srv,
        "GET",
        "/v1/publishers/challenge?publisher_id=dev-two",
        &[],
    )
    .await;
    let ch: dinopkg_hub::ChallengeResponse = serde_json::from_slice(&ch_resp.body).unwrap();
    let ts2 = now_ms();
    let (sk2, _) = generate_keypair().unwrap();
    let pk2 = sk2.verifying_key().to_bytes();
    let sig2 = sk2
        .sign(&publisher_registration_transcript("dev-two", &pk2, &ch.challenge, ts2))
        .to_bytes();
    let reg2 = RegisterPublisherRequest {
        publisher_id: "dev-two".to_owned(),
        ed25519_pubkey: hex::encode(pk2),
        challenge: ch.challenge.clone(),
        timestamp_ms: ts2,
        signature: hex::encode(sig2),
    };
    let r2 = http_request(
        &srv,
        "POST",
        "/v1/publishers/register",
        &serde_json::to_vec(&reg2).unwrap(),
    )
    .await;
    assert_eq!(r2.status, 201);
    let rec: PublisherRecord = serde_json::from_slice(&r2.body).unwrap();
    assert_eq!(rec.publisher_id, "dev-two");
    assert_ne!(rec.key_id, expected_key_id);

    // Replaying the same challenge returns 409 Conflict.
    let r2_replay = http_request(
        &srv,
        "POST",
        "/v1/publishers/register",
        &serde_json::to_vec(&reg2).unwrap(),
    )
    .await;
    assert_eq!(r2_replay.status, 409);
}

#[tokio::test]
async fn signed_submission_intake_anti_replay_and_signature_checks() {
    let dir = TempTestDir::new("hub-intake");
    let (reg_sk, _) = generate_keypair().unwrap();
    let db = RegistryDb::open(dir.path(), "hub.test/log/v1", reg_sk.clone()).unwrap();
    let dispatcher = make_pipeline_dispatcher(&db, reg_sk);
    let srv = TestServer::start(db, dispatcher, 16 * 1024 * 1024).await;

    let (pub_sk, _) = generate_keypair().unwrap();
    let (other_sk, _) = generate_keypair().unwrap();
    assert_eq!(register_publisher_http(&srv, "intake-dev", &pub_sk).await, 201);

    let (manifest, dpk_bytes, envelope) = build_signed_dpk(
        "intake-app",
        "1.0.0",
        "x86_64",
        "intake-dev",
        &[("bin/app", b"hello", true)],
        &pub_sk,
    );

    let ts = now_ms();
    // 1. Bad submission signature -> 401
    let bad_req = make_dpk_submit_request(
        &manifest,
        &dpk_bytes,
        envelope.clone(),
        "nonce-bad",
        ts,
        &other_sk,
    );
    let resp = http_request(
        &srv,
        "POST",
        "/v1/submissions",
        &serde_json::to_vec(&bad_req).unwrap(),
    )
    .await;
    assert_eq!(resp.status, 401);

    // 2. Valid signed submission -> 202 Accepted immediately
    let good_req = make_dpk_submit_request(
        &manifest,
        &dpk_bytes,
        envelope,
        "nonce-good-1",
        ts,
        &pub_sk,
    );
    let body = serde_json::to_vec(&good_req).unwrap();
    let resp2 = http_request(&srv, "POST", "/v1/submissions", &body).await;
    assert_eq!(resp2.status, 202);
    let accepted: dinopkg_hub::AcceptedSubmissionResponse =
        serde_json::from_slice(&resp2.body).unwrap();
    assert!(!accepted.submission_id.is_empty());
    assert_eq!(accepted.status, "queued");

    // 3. Replaying the exact same nonce -> 409 Conflict
    let resp_replay = http_request(&srv, "POST", "/v1/submissions", &body).await;
    assert_eq!(resp_replay.status, 409);

    // 4. Verify RFC 6455 Sec-WebSocket-Accept test vector and /health endpoint
    assert_eq!(
        dinopkg_hub::compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    let health = http_request(&srv, "GET", "/health", &[]).await;
    assert_eq!(health.status, 200);
    let hv: serde_json::Value = serde_json::from_slice(&health.body).unwrap();
    assert_eq!(hv["status"], "ok");
}

#[tokio::test]
async fn external_wal_writer_merkle_log_syncs_checkpoint_and_inclusion_proof() {
    let dir = TempTestDir::new("hub-oracle-sync");
    let (reg_sk, reg_vk) = generate_keypair().unwrap();
    let reg_pubkey = reg_vk.to_bytes();
    let (pub_sk, _) = generate_keypair().unwrap();

    let db = RegistryDb::open(dir.path(), "hub.test/log/v1", reg_sk.clone()).unwrap();
    db.register_publisher("ci-oracle", &pub_sk.verifying_key().to_bytes())
        .unwrap();

    // Publish initial package at log_index 0.
    let (_m0, dpk0, env0) = build_signed_dpk(
        "base-kernel",
        "1.0.0",
        "aarch64",
        "ci-oracle",
        &[("boot/kernel", b"v1", true)],
        &pub_sk,
    );
    db.record_submission_and_nonce("sub-0", "base-kernel", "1.0.0", "aarch64", "ci-oracle", "n0", now_ms())
        .unwrap();
    let p0 = db
        .publish_verified_package(
            "sub-0",
            &dpk0,
            Some(env0),
            &pub_sk.verifying_key().to_bytes(),
            &[1u8; 64],
            None,
            &[],
        )
        .unwrap();
    assert_eq!(p0.log_index, 0);

    let dispatcher = make_pipeline_dispatcher(&db, reg_sk);
    assert_eq!(dispatcher.transparency_log_len(), 1);
    let srv = TestServer::start(db.clone(), dispatcher, 16 * 1024 * 1024).await;
    let first_ckpt: CheckpointResponse =
        serde_json::from_slice(&http_request(&srv, "GET", "/v1/log/checkpoint", &[]).await.body)
            .unwrap();
    assert_eq!(first_ckpt.tree_size, 1);

    // Simulate external SQLite WAL writer (`dinopkg-sign-oracle` over SSH ForceCommand)
    // committing a signed release directly into `merkle_log` + `admin_audit_log`.
    let oracle_leaf = hash_leaf(b"dinopkg-sign-oracle-ci-release-v1.0.1");
    let oracle_leaf_hex = hex::encode(oracle_leaf);
    let now_i64 = i64::try_from(now_ms()).unwrap();
    {
        let ext_conn = SqliteConnection::open(&dir.path().join("dinopkg-hub.db")).unwrap();
        ext_conn
            .execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")
            .unwrap();
        ext_conn
            .with_transaction(|c| {
                c.execute(
                    "INSERT INTO merkle_log (log_index, leaf_hash, package_name, version, arch, publisher_id, created_at)
                     VALUES (1, ?1, 'oracle-kernel', '1.0.1', 'aarch64', 'ci-oracle', ?2);",
                    &[SqlParam::Text(&oracle_leaf_hex), SqlParam::Int(now_i64)],
                )?;
                c.execute(
                    "INSERT INTO admin_audit_log (actor, action, target_type, target_id, details_json, created_at)
                     VALUES ('SHA256:dinoci-test-fp', 'oracle_sign', 'release', 'oracle-kernel@1.0.1', '{}', ?1);",
                    &[SqlParam::Int(now_i64)],
                )
            })
            .unwrap();
    }

    // Running RegistryDb + HTTP server detects external WAL commit and signs a fresh Checkpoint.
    let ckpt_resp = http_request(&srv, "GET", "/v1/log/checkpoint", &[]).await;
    assert_eq!(ckpt_resp.status, 200);
    let ckpt2: CheckpointResponse = serde_json::from_slice(&ckpt_resp.body).unwrap();
    assert_eq!(ckpt2.tree_size, 2);
    ckpt2.checkpoint.verify(&reg_pubkey).expect("synced checkpoint sig valid");

    let proof_resp = http_request(&srv, "GET", "/v1/log/proof/1?from_size=1", &[]).await;
    assert_eq!(proof_resp.status, 200);
    let proof: MerkleProofResponse = serde_json::from_slice(&proof_resp.body).unwrap();
    assert_eq!(proof.leaf_index, 1);
    assert_eq!(proof.leaf_hash, oracle_leaf_hex);
    proof
        .inclusion_proof
        .verify_inclusion_hash(&oracle_leaf, &proof.checkpoint.root_hash)
        .expect("oracle inclusion proof valid");
    proof
        .consistency_proof
        .verify_consistency(&first_ckpt.checkpoint.root_hash, &proof.checkpoint.root_hash)
        .expect("consistency proof valid across oracle commit");

    // Subsequent hub package publication advances to log_index 2 cleanly without collision.
    let (_m2, dpk2, env2) = build_signed_dpk(
        "base-kernel",
        "1.0.2",
        "aarch64",
        "ci-oracle",
        &[("boot/kernel", b"v2", true)],
        &pub_sk,
    );
    db.record_submission_and_nonce("sub-2", "base-kernel", "1.0.2", "aarch64", "ci-oracle", "n2", now_ms())
        .unwrap();
    let p2 = db
        .publish_verified_package(
            "sub-2",
            &dpk2,
            Some(env2),
            &pub_sk.verifying_key().to_bytes(),
            &[2u8; 64],
            None,
            &[],
        )
        .unwrap();
    assert_eq!(p2.log_index, 2);
    assert_eq!(db.tree_len().unwrap(), 3);
}
