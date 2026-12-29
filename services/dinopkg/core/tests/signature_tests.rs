use dinopkg_core::{
    DinopkgError, DpkBuilder, PackageManifest, PackageSignatureEnvelope, SigningKey,
    key_id_from_pubkey, verify_ed25519_strict,
};

fn build_signed_fixture() -> (
    PackageManifest,
    [u8; 32],
    SigningKey,
    SigningKey,
    PackageSignatureEnvelope,
) {
    let manifest = PackageManifest::parse_toml(
        r#"
name = "net-daemon"
version = "2.0.0"
arch = "aarch64"
abi_version = 1
license = "MIT"
description = "Signed DinoForgeOS package fixture"
publisher_id = "org.dinoforge"
"#,
    )
    .unwrap();

    let mut builder = DpkBuilder::new(manifest.clone()).unwrap();
    builder
        .add_file("bin/netd", 0o755, true, b"\x7fELFnetd".to_vec())
        .unwrap();
    let archive = builder.build().unwrap();

    let pub_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let reg_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let pub_id = key_id_from_pubkey(&pub_sk.verifying_key().to_bytes());
    let reg_id = key_id_from_pubkey(&reg_sk.verifying_key().to_bytes());

    let mut env =
        PackageSignatureEnvelope::sign_publisher(&manifest, archive.archive_blake3, pub_id, &pub_sk)
            .unwrap();
    env.countersign_registry(&manifest, reg_id, &reg_sk, 42, 1_767_000_000)
        .unwrap();

    (manifest, archive.archive_blake3, pub_sk, reg_sk, env)
}

#[test]
fn dual_signature_round_trip_and_json_serialization() {
    let (manifest, archive_b3, pub_sk, reg_sk, env) = build_signed_fixture();
    let pub_pk = pub_sk.verifying_key().to_bytes();
    let reg_pk = reg_sk.verifying_key().to_bytes();

    env.verify_dual(&manifest, &archive_b3, &pub_pk, &reg_pk)
        .expect("valid dual signature must verify");

    let json = serde_json::to_string_pretty(&env).unwrap();
    let decoded: PackageSignatureEnvelope = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, env);
    decoded
        .verify_dual(&manifest, &archive_b3, &pub_pk, &reg_pk)
        .expect("deserialized envelope must verify");
}

#[test]
fn rejects_missing_countersig_tampered_payload_wrong_keys_and_forged_sigs() {
    let (manifest, archive_b3, pub_sk, reg_sk, env) = build_signed_fixture();
    let pub_pk = pub_sk.verifying_key().to_bytes();
    let reg_pk = reg_sk.verifying_key().to_bytes();

    // 1. Missing registry counter-signature must be rejected by verify_dual().
    let mut missing_reg = env.clone();
    missing_reg.registry = None;
    assert!(matches!(
        missing_reg.verify_dual(&manifest, &archive_b3, &pub_pk, &reg_pk),
        Err(DinopkgError::MissingCounterSignature)
    ));

    // 2. Tampered manifest must be rejected.
    let mut tampered_manifest = manifest.clone();
    tampered_manifest.description = "Evil tampered description".to_owned();
    assert!(matches!(
        env.verify_dual(&tampered_manifest, &archive_b3, &pub_pk, &reg_pk),
        Err(DinopkgError::DigestMismatch { .. })
    ));

    // 3. Tampered archive digest must be rejected.
    let mut tampered_archive = archive_b3;
    tampered_archive[0] ^= 0x01;
    assert!(matches!(
        env.verify_dual(&manifest, &tampered_archive, &pub_pk, &reg_pk),
        Err(DinopkgError::DigestMismatch { .. })
    ));

    // 4. Tampered log_leaf_hash must be rejected.
    let mut tampered_leaf = env.clone();
    tampered_leaf.log_leaf_hash[5] ^= 0x80;
    assert!(matches!(
        tampered_leaf.verify_dual(&manifest, &archive_b3, &pub_pk, &reg_pk),
        Err(DinopkgError::DigestMismatch { .. })
    ));

    // 5. Wrong trusted publisher or registry key must be rejected.
    let other_pk = SigningKey::from_bytes(&[0x99u8; 32])
        .verifying_key()
        .to_bytes();
    assert!(env.verify_dual(&manifest, &archive_b3, &other_pk, &reg_pk).is_err());
    assert!(env.verify_dual(&manifest, &archive_b3, &pub_pk, &other_pk).is_err());

    // 6. Forged/corrupted publisher or registry signature bytes must be rejected.
    let mut forged_pub = env.clone();
    forged_pub.publisher.sig[10] ^= 0x01;
    assert!(forged_pub.verify_dual(&manifest, &archive_b3, &pub_pk, &reg_pk).is_err());

    let mut forged_reg = env.clone();
    forged_reg.registry.as_mut().unwrap().sig[20] ^= 0x01;
    assert!(forged_reg.verify_dual(&manifest, &archive_b3, &pub_pk, &reg_pk).is_err());

    // 7. Tampered log_index or issued_at invalidates registry counter-signature.
    let mut tampered_idx = env.clone();
    tampered_idx.registry.as_mut().unwrap().log_index += 1;
    assert!(tampered_idx.verify_dual(&manifest, &archive_b3, &pub_pk, &reg_pk).is_err());

    let mut tampered_ts = env;
    tampered_ts.registry.as_mut().unwrap().issued_at += 1;
    assert!(tampered_ts.verify_dual(&manifest, &archive_b3, &pub_pk, &reg_pk).is_err());
}

#[test]
fn rejects_weak_all_zero_and_non_canonical_ed25519_inputs() {
    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let msg = b"strict-ed25519-check";
    let valid_sig = sk.sign(msg).to_bytes();
    verify_ed25519_strict(&pk, msg, &valid_sig).unwrap();

    // All-zero key & signature rejected.
    assert!(verify_ed25519_strict(&[0u8; 32], msg, &valid_sig).is_err());
    assert!(verify_ed25519_strict(&pk, msg, &[0u8; 64]).is_err());

    // Small-order Ed25519 identity compressed point [1, 0, ..., 0] rejected.
    let mut identity_pk = [0u8; 32];
    identity_pk[0] = 1;
    assert!(verify_ed25519_strict(&identity_pk, msg, &valid_sig).is_err());

    // Non-canonical S (all 0xFF) rejected.
    let mut non_canon_sig = valid_sig;
    non_canon_sig[32..64].fill(0xFF);
    assert!(verify_ed25519_strict(&pk, msg, &non_canon_sig).is_err());
}
