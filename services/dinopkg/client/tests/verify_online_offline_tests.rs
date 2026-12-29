use std::fs;
use std::io::Cursor;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_client::{
    ClientError, HttpResponse, HttpTransport, OfflineBundle, PackageStore, TrustStore,
    apply_delta_and_verify, fetch_and_verify_from_hub_with, follow_submission_with,
    parse_http_response_wire, parse_sse_stream_wire, run_cli, submit_dpk_to_hub_with,
    verify_dpk_full,
};
use dinopkg_core::{
    Checkpoint, DeltaPatch, DpkArchive, DpkBuilder, MerkleTree, PackageArch, PackageManifest,
    PackageSignatureEnvelope, SigningKey, key_id_from_pubkey,
};

fn unique_temp_root(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinopkg_verify_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct SignedRelease {
    archive: DpkArchive,
    dpk_bytes: Vec<u8>,
    envelope: PackageSignatureEnvelope,
}

fn make_signed_release(
    name: &str,
    version: &str,
    payload: &[u8],
    pub_sk: &SigningKey,
    reg_sk: &SigningKey,
    tree: &mut MerkleTree,
    ts: u64,
) -> SignedRelease {
    let manifest = PackageManifest::parse_toml(&format!(
        r#"
name = "{name}"
version = "{version}"
arch = "aarch64"
abi_version = 1
license = "MIT"
description = "Signed test release {name} {version}"
publisher_id = "org.dinoforge"
"#
    ))
    .unwrap();

    let mut builder = DpkBuilder::new(manifest.clone()).unwrap();
    builder
        .add_file(format!("bin/{name}"), 0o755, true, payload.to_vec())
        .unwrap();
    let archive = builder.build().unwrap();
    let dpk_bytes = archive.to_dpk_bytes().unwrap();

    let pub_id = key_id_from_pubkey(&pub_sk.verifying_key().to_bytes());
    let reg_id = key_id_from_pubkey(&reg_sk.verifying_key().to_bytes());

    let mut envelope =
        PackageSignatureEnvelope::sign_publisher(&manifest, archive.archive_blake3, pub_id, pub_sk)
            .unwrap();
    let log_index = tree.append_leaf_hash(envelope.log_leaf_hash);
    envelope
        .countersign_registry(&manifest, reg_id, reg_sk, log_index, ts)
        .unwrap();

    SignedRelease {
        archive,
        dpk_bytes,
        envelope,
    }
}

struct WireMockHub {
    meta1_wire: Vec<u8>,
    proof1_wire: Vec<u8>,
    dpk1_wire: Vec<u8>,
    index_v2_wire: Vec<u8>,
    proof2_wire: Vec<u8>,
    delta_wire: Vec<u8>,
    submit_wire: Vec<u8>,
    sse_wire: Vec<u8>,
    status_wire: Vec<u8>,
    delta_served: AtomicBool,
}

fn http_wire(status: &str, ctype: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

impl HttpTransport for WireMockHub {
    fn request(
        &self,
        method: &str,
        url: &str,
        _headers: &[(&str, &str)],
        _body: Option<&[u8]>,
    ) -> dinopkg_client::Result<HttpResponse> {
        let path = url
            .split("://")
            .nth(1)
            .and_then(|s| s.find('/').map(|i| &s[i..]))
            .unwrap_or("/");
        let raw = match (method, path) {
            ("GET", "/v1/packages/dino-tool/1.0.0/aarch64") => &self.meta1_wire,
            ("GET", "/v1/log/proof/0") => &self.proof1_wire,
            ("GET", "/v1/packages/dino-tool/1.0.0/aarch64.dpk") => &self.dpk1_wire,
            ("GET", "/v1/packages?name=dino-tool") => &self.index_v2_wire,
            ("GET", "/v1/log/proof/1?from_size=1") => &self.proof2_wire,
            ("GET", p) if p.starts_with("/v1/deltas/") => {
                self.delta_served.store(true, Ordering::SeqCst);
                &self.delta_wire
            }
            ("POST", "/v1/submissions") => &self.submit_wire,
            ("GET", "/v1/submissions/sub-001") => &self.status_wire,
            _ => return Ok(parse_http_response_wire(&http_wire("404 Not Found", "application/json", b"{}"))?),
        };
        parse_http_response_wire(raw)
    }

    fn stream_sse<F>(&self, url: &str, on_data: F) -> dinopkg_client::Result<bool>
    where
        F: FnMut(&str) -> dinopkg_client::Result<ControlFlow<()>>,
    {
        if url.ends_with("/v1/submissions/sub-001/stream") {
            return parse_sse_stream_wire(Cursor::new(&self.sse_wire), on_data);
        }
        Ok(false)
    }
}

#[test]
fn offline_airgapped_bundle_verifies_and_rejects_tampering() {
    let root = unique_temp_root("offline_bundle");
    let pub_sk = SigningKey::from_bytes(&[0x12u8; 32]);
    let reg_sk = SigningKey::from_bytes(&[0x34u8; 32]);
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
    let rel = make_signed_release(
        "switch-demo",
        "1.0.0",
        b"\x7fELF-switch-nx-binary",
        &pub_sk,
        &reg_sk,
        &mut tree,
        1_767_000_000,
    );
    let proof = tree.inclusion_proof(0).unwrap();
    let checkpoint = Checkpoint::sign(
        "hub.dinoforge.org",
        tree.len(),
        tree.root(),
        1_767_000_001,
        &reg_id,
        &reg_sk,
    )
    .unwrap();

    let bundle_dir = root.join("sd_card_bundle");
    OfflineBundle {
        dpk_bytes: rel.dpk_bytes.clone(),
        envelope: rel.envelope.clone(),
        inclusion_proof: proof.clone(),
        checkpoint: checkpoint.clone(),
        consistency_proof: None,
    }
    .write_to_dir(&bundle_dir)
    .unwrap();

    let rc = run_cli(&[
        "dino".into(),
        "--root".into(),
        root.display().to_string(),
        "pkg".into(),
        "install".into(),
        "--bundle".into(),
        bundle_dir.display().to_string(),
    ])
    .unwrap();
    assert_eq!(rc, 0);

    let store = PackageStore::new(&root);
    assert_eq!(
        fs::read(store.current_link().join("bin/switch-demo")).unwrap(),
        b"\x7fELF-switch-nx-binary"
    );

    let mut no_countersig = rel.envelope.clone();
    no_countersig.registry = None;
    assert!(matches!(
        verify_dpk_full(&rel.dpk_bytes, &no_countersig, &proof, &checkpoint, None, &trust),
        Err(ClientError::Verification(_))
    ));

    let untrusted = TrustStore::default();
    assert!(verify_dpk_full(&rel.dpk_bytes, &rel.envelope, &proof, &checkpoint, None, &untrusted).is_err());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn online_mock_hub_delta_sync_merkle_consistency_and_publish_sse() {
    let root = unique_temp_root("online_hub");
    let pub_sk = SigningKey::from_bytes(&[0x41u8; 32]);
    let reg_sk = SigningKey::from_bytes(&[0x52u8; 32]);
    let pub_id = key_id_from_pubkey(&pub_sk.verifying_key().to_bytes());
    let reg_id = key_id_from_pubkey(&reg_sk.verifying_key().to_bytes());

    let mut trust = TrustStore::default();
    trust
        .add_publisher_key(&pub_id, &pub_sk.verifying_key().to_bytes())
        .unwrap();
    trust
        .add_registry_key(&reg_id, &reg_sk.verifying_key().to_bytes())
        .unwrap();

    let mut tree = MerkleTree::new();
    let mut blob_v1 = vec![0x42u8; 32 * 1024];
    blob_v1[..8].copy_from_slice(b"\x7fELFv1\0\0");
    let rel1 = make_signed_release(
        "dino-tool",
        "1.0.0",
        &blob_v1,
        &pub_sk,
        &reg_sk,
        &mut tree,
        1_767_000_010,
    );
    let cp1 = Checkpoint::sign(
        "hub.dinoforge.org",
        tree.len(),
        tree.root(),
        1_767_000_011,
        &reg_id,
        &reg_sk,
    )
    .unwrap();
    let proof1 = tree.inclusion_proof(0).unwrap();

    let mut blob_v2 = blob_v1.clone();
    blob_v2[..8].copy_from_slice(b"\x7fELFv2\0\0");
    blob_v2.extend_from_slice(b"EXTRA-V2-SECTION");
    let rel2 = make_signed_release(
        "dino-tool",
        "1.1.0",
        &blob_v2,
        &pub_sk,
        &reg_sk,
        &mut tree,
        1_767_000_020,
    );
    let cp2 = Checkpoint::sign(
        "hub.dinoforge.org",
        tree.len(),
        tree.root(),
        1_767_000_021,
        &reg_id,
        &reg_sk,
    )
    .unwrap();
    let proof2 = tree.inclusion_proof(1).unwrap();
    let cproof_1_2 = tree.consistency_proof(1, 2).unwrap();

    let delta_patch = DeltaPatch::create(&rel1.dpk_bytes, &rel2.dpk_bytes).unwrap();
    let delta_bytes = delta_patch.to_bytes().unwrap();

    let dpk1_b3 = hex::encode(blake3::hash(&rel1.dpk_bytes).as_bytes());
    let dpk2_b3 = hex::encode(blake3::hash(&rel2.dpk_bytes).as_bytes());

    let meta_v1 = serde_json::json!({
        "name": "dino-tool",
        "version": "1.0.0",
        "arch": "aarch64",
        "publisher_id": "org.dinoforge",
        "manifest_blake3": hex::encode(rel1.archive.manifest_blake3),
        "archive_blake3": hex::encode(rel1.archive.archive_blake3),
        "dpk_blake3": dpk1_b3,
        "size_bytes": rel1.dpk_bytes.len(),
        "envelope": rel1.envelope,
        "log_index": 0,
        "yanked": false,
        "created_at": 1_767_000_010u64,
        "download_url": "/v1/packages/dino-tool/1.0.0/aarch64.dpk"
    });
    let meta_v2 = serde_json::json!({
        "name": "dino-tool",
        "version": "1.1.0",
        "arch": "aarch64",
        "publisher_id": "org.dinoforge",
        "manifest_blake3": hex::encode(rel2.archive.manifest_blake3),
        "archive_blake3": hex::encode(rel2.archive.archive_blake3),
        "dpk_blake3": dpk2_b3,
        "size_bytes": rel2.dpk_bytes.len(),
        "envelope": rel2.envelope,
        "log_index": 1,
        "yanked": false,
        "created_at": 1_767_000_020u64,
        "download_url": "/v1/packages/dino-tool/1.1.0/aarch64.dpk"
    });

    let proof1_json = serde_json::to_vec(&serde_json::json!({
        "leaf_index": 0,
        "leaf_hash": hex::encode(rel1.envelope.log_leaf_hash),
        "checkpoint": cp1,
        "inclusion_proof": proof1,
        "consistency_proof": serde_json::Value::Null
    }))
    .unwrap();
    let proof2_json = serde_json::to_vec(&serde_json::json!({
        "leaf_index": 1,
        "leaf_hash": hex::encode(rel2.envelope.log_leaf_hash),
        "checkpoint": cp2,
        "inclusion_proof": proof2,
        "consistency_proof": cproof_1_2
    }))
    .unwrap();

    let sse_body = concat!(
        "data: {\"type\":\"started\",\"submission_id\":\"sub-001\",\"gate\":1,\"gate_name\":\"sig\"}\n\n",
        "data: {\"type\":\"passed\",\"submission_id\":\"sub-001\",\"gate\":6,\"gate_name\":\"countersign\"}\n\n"
    );

    let mock = WireMockHub {
        meta1_wire: http_wire("200 OK", "application/json", &serde_json::to_vec(&meta_v1).unwrap()),
        proof1_wire: http_wire("200 OK", "application/json", &proof1_json),
        dpk1_wire: http_wire("200 OK", "application/octet-stream", &rel1.dpk_bytes),
        index_v2_wire: http_wire(
            "200 OK",
            "application/json",
            &serde_json::to_vec(&serde_json::json!({ "packages": [meta_v2] })).unwrap(),
        ),
        proof2_wire: http_wire("200 OK", "application/json", &proof2_json),
        delta_wire: http_wire("200 OK", "application/octet-stream", &delta_bytes),
        submit_wire: http_wire(
            "202 Accepted",
            "application/json",
            br#"{"submission_id":"sub-001","status":"queued","stream_url":"/v1/submissions/sub-001/stream","status_url":"/v1/submissions/sub-001"}"#,
        ),
        sse_wire: http_wire("200 OK", "text/event-stream", sse_body.as_bytes()),
        status_wire: http_wire(
            "200 OK",
            "application/json",
            br#"{"submission_id":"sub-001","package_name":"dino-tool","version":"1.0.0","arch":"aarch64","publisher_id":"org.dinoforge","status":"accepted","current_gate":6,"diagnostics":[]}"#,
        ),
        delta_served: AtomicBool::new(false),
    };

    let hub_url = "http://mock.dinopkg.local";
    let store = PackageStore::new(&root);

    // 1. Install 1.0.0 from hub HTTP wire responses and pin cp1.
    let v1_verified = fetch_and_verify_from_hub_with(
        &mock,
        hub_url,
        &store,
        &trust,
        "dino-tool",
        Some("1.0.0"),
        PackageArch::Aarch64,
    )
    .unwrap();
    store
        .install_verified(
            &v1_verified.archive,
            Some(&v1_verified.raw_dpk_bytes),
            Some(&v1_verified.envelope),
            None,
        )
        .unwrap();
    trust.pinned_checkpoint = Some(v1_verified.checkpoint);

    // 2. Upgrade to 1.1.0 -> automatically downloads delta & verifies Merkle consistency cp1 -> cp2!
    let v2_verified = fetch_and_verify_from_hub_with(
        &mock,
        hub_url,
        &store,
        &trust,
        "dino-tool",
        None,
        PackageArch::Aarch64,
    )
    .unwrap();
    assert!(mock.delta_served.load(Ordering::SeqCst), "expected delta fetch!");
    assert_eq!(v2_verified.archive.manifest.version.to_string(), "1.1.0");
    assert_eq!(v2_verified.raw_dpk_bytes, rel2.dpk_bytes);

    // Reject tampered delta.
    let mut bad_delta = delta_bytes;
    bad_delta[50] ^= 0xFF;
    assert!(
        apply_delta_and_verify(
            &rel1.dpk_bytes,
            &bad_delta,
            &rel2.envelope,
            &proof2,
            &cp2,
            Some(&cproof_1_2),
            &trust
        )
        .is_err()
    );

    // 3. Submit via `submit_dpk_to_hub_with` + `follow_submission_with` SSE wire parser.
    let sub = submit_dpk_to_hub_with(
        &mock,
        hub_url,
        &rel1.archive.manifest,
        &rel1.dpk_bytes,
        rel1.envelope,
        &pub_sk,
    )
    .unwrap();
    assert_eq!(sub.submission_id, "sub-001");
    let mut seen_events = Vec::new();
    let final_st = follow_submission_with(
        &mock,
        hub_url,
        &sub.submission_id,
        sub.stream_url.as_deref(),
        |ev| {
            seen_events.push(ev.to_owned());
        },
    )
    .unwrap();
    assert_eq!(final_st.status, "accepted");
    assert_eq!(seen_events.len(), 2);

    let _ = fs::remove_dir_all(&root);
}
