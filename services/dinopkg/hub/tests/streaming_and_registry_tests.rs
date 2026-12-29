mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use dinopkg_core::{DeltaPatch, DpkArchive, PackageManifest, generate_keypair, hash_leaf};
use dinopkg_hub::sqlite_ffi::{SqlParam, SqliteConnection};
use dinopkg_hub::{
    AcceptedSubmissionResponse, BuildSpec, CheckpointResponse, GateEvent, GateEventSink,
    MerkleProofResponse, PayloadKind, PipelineDispatcher, RegistryDb, SubmissionInput,
    SubmissionPayload, SubmissionRecord, SubmitPackageRequest, VerificationDispatcher,
    VerificationOutcome, VerificationPipeline, VerifierConfig, sign_submission,
};
use serde_json::Value;

use common::{
    TempTestDir, TestServer, build_signed_dpk, build_synthetic_elf64, connect_sse_and_collect,
    connect_ws_and_collect, encode_source_files, http_request, make_dpk_submit_request,
    make_pipeline_dispatcher, now_ms, register_publisher_http,
};

struct SlowPipelineDispatcher(PipelineDispatcher);

impl VerificationDispatcher for SlowPipelineDispatcher {
    fn verify(
        &self,
        input: SubmissionInput,
        sink: &dyn GateEventSink,
    ) -> Result<VerificationOutcome, String> {
        // Emit staggered progress log before delegating to the real 6-gate verifier so
        // concurrent SSE and WebSocket clients observe live streaming in flight.
        sink.emit(GateEvent::Log {
            submission_id: input.submission_id.clone(),
            gate: 1,
            message: "streaming pipeline warmup".to_owned(),
            progress_pct: Some(5),
            timestamp_ms: now_ms(),
        });
        std::thread::sleep(Duration::from_millis(25));
        self.0.verify(input, sink)
    }
}

#[tokio::test]
async fn sse_and_websocket_live_streaming_packages_deltas_and_merkle_proofs() {
    let dir = TempTestDir::new("hub-e2e-stream");
    let (reg_sk, reg_vk) = generate_keypair().unwrap();
    let reg_pubkey = reg_vk.to_bytes();
    let db = RegistryDb::open(dir.path(), "hub.dinoforgeos.test/log/v1", reg_sk.clone()).unwrap();
    let inner = make_pipeline_dispatcher(&db, reg_sk);
    let srv = TestServer::start(db, SlowPipelineDispatcher(inner), 32 * 1024 * 1024).await;

    let (pub_sk, pub_vk) = generate_keypair().unwrap();
    let pub_pubkey = pub_vk.to_bytes();
    assert_eq!(register_publisher_http(&srv, "stream-dev", &pub_sk).await, 201);

    // Publish v1.0.0 and attach live SSE + WebSocket subscribers concurrently.
    let shared_payload = vec![0x41u8; 32 * 1024];
    let (m1, dpk1, env1) = build_signed_dpk(
        "hello-app",
        "1.0.0",
        "aarch64",
        "stream-dev",
        &[("bin/hello", &shared_payload, true)],
        &pub_sk,
    );
    let req1 = make_dpk_submit_request(&m1, &dpk1, env1, "n-v1", now_ms(), &pub_sk);
    let resp1 = http_request(
        &srv,
        "POST",
        "/v1/submissions",
        &serde_json::to_vec(&req1).unwrap(),
    )
    .await;
    assert_eq!(resp1.status, 202);
    let acc1: AcceptedSubmissionResponse = serde_json::from_slice(&resp1.body).unwrap();

    let sse_fut = connect_sse_and_collect(&srv, &acc1.stream_url);
    let ws_fut = connect_ws_and_collect(&srv, &acc1.ws_url);
    let ((sse_events, sse_done), ws_events) = tokio::join!(sse_fut, ws_fut);

    assert_eq!(sse_done, "accepted");
    assert!(sse_events.iter().any(|e| matches!(e, GateEvent::Started { gate: 1, .. })));
    assert!(sse_events.iter().any(|e| matches!(e, GateEvent::Passed { gate: 6, .. })));
    assert_eq!(sse_events.len(), ws_events.len());
    assert_eq!(sse_events, ws_events);

    // Poll GET /v1/submissions/:id
    let status_resp = http_request(&srv, "GET", &acc1.status_url, &[]).await;
    assert_eq!(status_resp.status, 200);
    let sub_rec: SubmissionRecord = serde_json::from_slice(&status_resp.body).unwrap();
    assert_eq!(sub_rec.status, "accepted");
    assert_eq!(sub_rec.current_gate, 6);
    assert!(sub_rec.package_blake3.is_some());

    // Download v1.0.0 .dpk & verify dual signature!
    let pkg_meta_resp = http_request(&srv, "GET", "/v1/packages/hello-app/1.0.0/aarch64", &[]).await;
    assert_eq!(pkg_meta_resp.status, 200);
    let pkg_meta: dinopkg_hub::PackageRecord = serde_json::from_slice(&pkg_meta_resp.body).unwrap();
    assert_eq!(pkg_meta.log_index, 0);

    let dpk1_dl = http_request(&srv, "GET", "/v1/packages/hello-app/1.0.0/aarch64.dpk", &[]).await;
    assert_eq!(dpk1_dl.status, 200);
    assert_eq!(dpk1_dl.body, dpk1);
    let archive1 = DpkArchive::from_dpk_bytes(&dpk1_dl.body).unwrap();
    pkg_meta
        .envelope
        .verify_dual(&archive1.manifest, &archive1.archive_blake3, &pub_pubkey, &reg_pubkey)
        .expect("dual signature valid");

    // Publish v1.1.0 with slight modification so a chunked zstd delta is generated.
    let mut updated_payload = shared_payload.clone();
    updated_payload[0..64].copy_from_slice(&[0x77u8; 64]);
    let (m2, dpk2, env2) = build_signed_dpk(
        "hello-app",
        "1.1.0",
        "aarch64",
        "stream-dev",
        &[("bin/hello", &updated_payload, true)],
        &pub_sk,
    );
    let req2 = make_dpk_submit_request(&m2, &dpk2, env2, "n-v2", now_ms(), &pub_sk);
    let resp2 = http_request(
        &srv,
        "POST",
        "/v1/submissions",
        &serde_json::to_vec(&req2).unwrap(),
    )
    .await;
    assert_eq!(resp2.status, 202);
    let acc2: AcceptedSubmissionResponse = serde_json::from_slice(&resp2.body).unwrap();
    let (_, sse_done2) = connect_sse_and_collect(&srv, &acc2.stream_url).await;
    assert_eq!(sse_done2, "accepted");

    // Fetch delta between v1.0.0 and v1.1.0 and apply it locally!
    let delta_resp = http_request(
        &srv,
        "GET",
        "/v1/deltas/hello-app@1.0.0:aarch64/hello-app@1.1.0:aarch64",
        &[],
    )
    .await;
    assert_eq!(delta_resp.status, 200);
    let patch = DeltaPatch::from_bytes(&delta_resp.body).expect("parse DeltaPatch");
    let reconstructed = patch.apply(&dpk1).expect("apply delta");
    assert_eq!(reconstructed, dpk2);

    // Verify GET /v1/packages index lists both versions.
    let list_resp = http_request(&srv, "GET", "/v1/packages?name=hello-app", &[]).await;
    assert_eq!(list_resp.status, 200);
    let list_val: Value = serde_json::from_slice(&list_resp.body).unwrap();
    assert_eq!(list_val["packages"].as_array().unwrap().len(), 2);

    // Verify Merkle Checkpoint, InclusionProof, and ConsistencyProof!
    let ckpt_resp = http_request(&srv, "GET", "/v1/log/checkpoint", &[]).await;
    assert_eq!(ckpt_resp.status, 200);
    let ckpt: CheckpointResponse = serde_json::from_slice(&ckpt_resp.body).unwrap();
    assert_eq!(ckpt.tree_size, 2);
    ckpt.checkpoint.verify(&reg_pubkey).expect("checkpoint sig valid");

    let proof0_resp = http_request(&srv, "GET", "/v1/log/proof/0?from_size=1", &[]).await;
    assert_eq!(proof0_resp.status, 200);
    let proof0: MerkleProofResponse = serde_json::from_slice(&proof0_resp.body).unwrap();
    let leaf0_bytes: [u8; 32] = hex::decode(&proof0.leaf_hash).unwrap().try_into().unwrap();
    proof0
        .inclusion_proof
        .verify_inclusion_hash(&leaf0_bytes, &proof0.checkpoint.root_hash)
        .expect("inclusion proof 0 valid");

    let proof1_resp = http_request(&srv, "GET", "/v1/log/proof/1?from_size=1", &[]).await;
    assert_eq!(proof1_resp.status, 200);
    let proof1: MerkleProofResponse = serde_json::from_slice(&proof1_resp.body).unwrap();
    let leaf1_bytes: [u8; 32] = hex::decode(&proof1.leaf_hash).unwrap().try_into().unwrap();
    proof1
        .inclusion_proof
        .verify_inclusion_hash(&leaf1_bytes, &proof1.checkpoint.root_hash)
        .expect("inclusion proof 1 valid");
    assert_eq!(proof1.consistency_proof.first_size, 1);
    assert_eq!(proof1.consistency_proof.second_size, 2);
    proof1
        .consistency_proof
        .verify_consistency(&leaf0_bytes, &proof1.checkpoint.root_hash)
        .expect("consistency proof valid");

    // Verify clean HTML browser endpoint GET /
    let html_resp = http_request(&srv, "GET", "/", &[]).await;
    assert_eq!(html_resp.status, 200);
    let html = String::from_utf8(html_resp.body).unwrap();
    assert!(html.contains("dinopkg-hub"));
    assert!(html.contains("hello-app"));
    assert!(html.contains("1.1.0"));
}

#[tokio::test]
async fn source_bundle_acceptance_monotonic_rejection_and_merkle_hydration_across_restart() {
    let dir = TempTestDir::new("hub-source-bundle");
    let (reg_sk, _) = generate_keypair().unwrap();
    let (pub_sk, _) = generate_keypair().unwrap();

    // Seed one external WAL leaf prior to hub startup to verify PipelineDispatcher hydrates
    // its TransparencyLog from SQLite `merkle_log` across restarts!
    {
        let db_seed = RegistryDb::open(dir.path(), "hub.dinoforgeos.test/log/v1", reg_sk.clone()).unwrap();
        drop(db_seed);
        let ext = SqliteConnection::open(&dir.path().join("dinopkg-hub.db")).unwrap();
        let leaf0 = hex::encode(hash_leaf(b"seed-leaf-0"));
        ext.execute(
            "INSERT INTO merkle_log (log_index, leaf_hash, package_name, version, arch, publisher_id, created_at)
             VALUES (0, ?1, 'seed', '0.1.0', 'aarch64', 'seed-pub', 1000);",
            &[SqlParam::Text(&leaf0)],
        )
        .unwrap();
    }

    let db = RegistryDb::open(dir.path(), "hub.dinoforgeos.test/log/v1", reg_sk.clone()).unwrap();
    let dispatcher = make_pipeline_dispatcher(&db, reg_sk);
    assert_eq!(dispatcher.transparency_log_len(), 1);
    let srv = TestServer::start(db, dispatcher, 32 * 1024 * 1024).await;

    assert_eq!(register_publisher_http(&srv, "bundle-dev", &pub_sk).await, 201);

    let toml_v2 = r#"
name = "bundle-app"
version = "2.0.0"
arch = "aarch64"
abi_version = 1
license = "MIT"
description = "Source bundle app"
publisher_id = "bundle-dev"
"#;
    let m2 = PackageManifest::parse_toml(toml_v2).unwrap();
    let mut files2 = BTreeMap::new();
    files2.insert("Package.toml".to_owned(), toml_v2.as_bytes().to_vec());
    files2.insert("share/hello.txt".to_owned(), b"hello v2".to_vec());
    let payload2 = SubmissionPayload::SourceBundle {
        files: files2.clone(),
        build: Some(BuildSpec::PrebuiltArtifacts),
    };
    let ts2 = now_ms();
    let sig2 = sign_submission(&m2, &payload2, "b-n1", ts2, &pub_sk).unwrap();
    let req2 = SubmitPackageRequest {
        package_name: "bundle-app".to_owned(),
        version: "2.0.0".to_owned(),
        arch: "aarch64".to_owned(),
        publisher_id: "bundle-dev".to_owned(),
        nonce: "b-n1".to_owned(),
        timestamp_ms: ts2,
        envelope: None,
        payload_kind: PayloadKind::SourceBundle,
        dpk_base64: None,
        source_files: Some(encode_source_files(files2)),
        build_spec: Some(BuildSpec::PrebuiltArtifacts),
        submission_signature: hex::encode(sig2),
        x509_cert_pem: None,
        x509_chain_pem: None,
        x509_signature: None,
        artifact_class: None,
    };
    let r2 = http_request(&srv, "POST", "/v1/submissions", &serde_json::to_vec(&req2).unwrap()).await;
    assert_eq!(r2.status, 202);
    let acc2: AcceptedSubmissionResponse = serde_json::from_slice(&r2.body).unwrap();
    let (ev2, done2) = connect_sse_and_collect(&srv, &acc2.stream_url).await;
    assert_eq!(done2, "accepted");
    // Verify Gate 6 Passed event reflects the hydrated log_index=1 (tree_size=2)!
    assert!(
        ev2.iter().any(|e| matches!(
            e,
            GateEvent::Passed { gate: 6, summary, .. } if summary.contains("log_index=1 (tree_size=2)")
        )),
        "Gate 6 summary must reflect hydrated log_index=1 (tree_size=2): {ev2:?}"
    );

    // Submit regressed version 1.5.0 -> Gate 1 rejects with diagnostic over SSE and pollable status
    let toml_v1 = r#"
name = "bundle-app"
version = "1.5.0"
arch = "aarch64"
abi_version = 1
license = "MIT"
description = "Regressed app"
publisher_id = "bundle-dev"
"#;
    let m1 = PackageManifest::parse_toml(toml_v1).unwrap();
    let mut files1 = BTreeMap::new();
    files1.insert("Package.toml".to_owned(), toml_v1.as_bytes().to_vec());
    files1.insert("share/hello.txt".to_owned(), b"hello v1".to_vec());
    let payload1 = SubmissionPayload::SourceBundle {
        files: files1.clone(),
        build: Some(BuildSpec::PrebuiltArtifacts),
    };
    let ts1 = now_ms();
    let sig1 = sign_submission(&m1, &payload1, "b-n2", ts1, &pub_sk).unwrap();
    let req1 = SubmitPackageRequest {
        package_name: "bundle-app".to_owned(),
        version: "1.5.0".to_owned(),
        arch: "aarch64".to_owned(),
        publisher_id: "bundle-dev".to_owned(),
        nonce: "b-n2".to_owned(),
        timestamp_ms: ts1,
        envelope: None,
        payload_kind: PayloadKind::SourceBundle,
        dpk_base64: None,
        source_files: Some(encode_source_files(files1)),
        build_spec: Some(BuildSpec::PrebuiltArtifacts),
        submission_signature: hex::encode(sig1),
        x509_cert_pem: None,
        x509_chain_pem: None,
        x509_signature: None,
        artifact_class: None,
    };
    let r1 = http_request(&srv, "POST", "/v1/submissions", &serde_json::to_vec(&req1).unwrap()).await;
    assert_eq!(r1.status, 202);
    let acc1: AcceptedSubmissionResponse = serde_json::from_slice(&r1.body).unwrap();
    let (ev1, done1) = connect_sse_and_collect(&srv, &acc1.stream_url).await;
    assert_eq!(done1, "rejected");
    assert!(ev1.iter().any(|e| matches!(e, GateEvent::Rejected { gate: 1, .. })));

    let sub1: SubmissionRecord =
        serde_json::from_slice(&http_request(&srv, "GET", &acc1.status_url, &[]).await.body)
            .unwrap();
    assert_eq!(sub1.status, "rejected");
    assert_eq!(sub1.current_gate, 1);
    assert!(!sub1.diagnostics.is_empty());
}

#[tokio::test]
async fn end_to_end_real_6_gate_verifier_accepts_and_rejects_with_diagnostics() {
    let dir = TempTestDir::new("hub-real-verifier");
    let (reg_sk, reg_vk) = generate_keypair().unwrap();
    let db = RegistryDb::open(dir.path(), "hub.dinoforgeos.test/log/v1", reg_sk.clone()).unwrap();

    let verifier_cfg = VerifierConfig {
        execute_host_smoke: false,
        registry_origin: "hub.dinoforgeos.test/log/v1".to_owned(),
        registry_key_id: db.registry_key_id().to_owned(),
        ..VerifierConfig::default()
    };
    let pipeline = VerificationPipeline::new(verifier_cfg, reg_sk);
    let dispatcher = PipelineDispatcher::with_db(pipeline, db.clone()).unwrap();

    let srv = TestServer::start(db, dispatcher, 32 * 1024 * 1024).await;

    let (pub_sk, _) = generate_keypair().unwrap();
    assert_eq!(register_publisher_http(&srv, "real-dev", &pub_sk).await, 201);

    // 1. Submit a valid SourceBundle with valid ELF64 (aarch64 EM_AARCH64 = 183, PF_R|PF_X = 5)
    let toml_ok = r#"
name = "dino-hello"
version = "1.0.0"
arch = "aarch64"
abi_version = 1
license = "MIT"
description = "Real 6-gate verified app"
publisher_id = "real-dev"

[[entrypoints]]
id = "main"
name = "Dino Hello"
exec = "bin/dino-hello"
"#;
    let manifest_ok = PackageManifest::parse_toml(toml_ok).unwrap();
    let elf_ok = build_synthetic_elf64(183, 5, &[0xC0, 0x03, 0x5F, 0xD6], b"dino-hello\0");
    let mut files_ok = BTreeMap::new();
    files_ok.insert("Package.toml".to_owned(), toml_ok.as_bytes().to_vec());
    files_ok.insert("bin/dino-hello".to_owned(), elf_ok);
    files_ok.insert(
        "src/lib.rs".to_owned(),
        b"pub fn ok() -> u32 { 42 }\n".to_vec(),
    );

    let payload_ok = SubmissionPayload::SourceBundle {
        files: files_ok.clone(),
        build: Some(BuildSpec::PrebuiltArtifacts),
    };
    let ts_ok = now_ms();
    let sig_ok = sign_submission(&manifest_ok, &payload_ok, "real-n1", ts_ok, &pub_sk).unwrap();
    let req_ok = SubmitPackageRequest {
        package_name: "dino-hello".to_owned(),
        version: "1.0.0".to_owned(),
        arch: "aarch64".to_owned(),
        publisher_id: "real-dev".to_owned(),
        nonce: "real-n1".to_owned(),
        timestamp_ms: ts_ok,
        envelope: None,
        payload_kind: PayloadKind::SourceBundle,
        dpk_base64: None,
        source_files: Some(encode_source_files(files_ok)),
        build_spec: Some(BuildSpec::PrebuiltArtifacts),
        submission_signature: hex::encode(sig_ok),
        x509_cert_pem: None,
        x509_chain_pem: None,
        x509_signature: None,
        artifact_class: None,
    };

    let resp_ok = http_request(
        &srv,
        "POST",
        "/v1/submissions",
        &serde_json::to_vec(&req_ok).unwrap(),
    )
    .await;
    assert_eq!(resp_ok.status, 202);
    let acc_ok: AcceptedSubmissionResponse = serde_json::from_slice(&resp_ok.body).unwrap();
    let (events_ok, done_ok) = connect_sse_and_collect(&srv, &acc_ok.stream_url).await;
    assert_eq!(done_ok, "accepted");
    for gate in 1..=6u8 {
        assert!(
            events_ok
                .iter()
                .any(|e| matches!(e, GateEvent::Passed { gate: g, .. } if *g == gate)),
            "expected Gate {gate} Passed event"
        );
    }

    // Confirm checkpoint verifies against hub's registry pubkey.
    let ckpt_resp = http_request(&srv, "GET", "/v1/log/checkpoint", &[]).await;
    let ckpt: CheckpointResponse = serde_json::from_slice(&ckpt_resp.body).unwrap();
    assert_eq!(ckpt.tree_size, 1);
    ckpt.checkpoint.verify(&reg_vk.to_bytes()).unwrap();

    // 2. Submit a W^X-violating ELF (PF_R|PF_W|PF_X = 7) and verify Gate 4 rejects with exact diagnostic!
    let toml_wx = r#"
name = "bad-wx"
version = "1.0.0"
arch = "aarch64"
abi_version = 1
license = "MIT"
description = "W^X violating app"
publisher_id = "real-dev"

[[entrypoints]]
id = "main"
name = "Bad WX"
exec = "bin/bad-wx"
"#;
    let manifest_wx = PackageManifest::parse_toml(toml_wx).unwrap();
    let elf_wx = build_synthetic_elf64(183, 7, &[0xC0, 0x03, 0x5F, 0xD6], b"bad\0");
    let mut files_wx = BTreeMap::new();
    files_wx.insert("Package.toml".to_owned(), toml_wx.as_bytes().to_vec());
    files_wx.insert("bin/bad-wx".to_owned(), elf_wx);

    let payload_wx = SubmissionPayload::SourceBundle {
        files: files_wx.clone(),
        build: Some(BuildSpec::PrebuiltArtifacts),
    };
    let ts_wx = now_ms();
    let sig_wx = sign_submission(&manifest_wx, &payload_wx, "real-n2", ts_wx, &pub_sk).unwrap();
    let req_wx = SubmitPackageRequest {
        package_name: "bad-wx".to_owned(),
        version: "1.0.0".to_owned(),
        arch: "aarch64".to_owned(),
        publisher_id: "real-dev".to_owned(),
        nonce: "real-n2".to_owned(),
        timestamp_ms: ts_wx,
        envelope: None,
        payload_kind: PayloadKind::SourceBundle,
        dpk_base64: None,
        source_files: Some(encode_source_files(files_wx)),
        build_spec: Some(BuildSpec::PrebuiltArtifacts),
        submission_signature: hex::encode(sig_wx),
        x509_cert_pem: None,
        x509_chain_pem: None,
        x509_signature: None,
        artifact_class: None,
    };
    let resp_wx = http_request(
        &srv,
        "POST",
        "/v1/submissions",
        &serde_json::to_vec(&req_wx).unwrap(),
    )
    .await;
    assert_eq!(resp_wx.status, 202);
    let acc_wx: AcceptedSubmissionResponse = serde_json::from_slice(&resp_wx.body).unwrap();
    let (events_wx, done_wx) = connect_sse_and_collect(&srv, &acc_wx.stream_url).await;
    assert_eq!(done_wx, "rejected");
    assert!(events_wx.iter().any(|e| matches!(e, GateEvent::Rejected { gate: 4, .. })));

    let sub_wx_resp = http_request(&srv, "GET", &acc_wx.status_url, &[]).await;
    let sub_wx: SubmissionRecord = serde_json::from_slice(&sub_wx_resp.body).unwrap();
    assert_eq!(sub_wx.status, "rejected");
    assert_eq!(sub_wx.current_gate, 4);
    assert!(!sub_wx.diagnostics.is_empty());
}
