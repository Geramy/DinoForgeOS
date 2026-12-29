use dinopkg_core::{ChunkingConfig, DeltaOp, DeltaPatch, DinopkgError};

fn make_deterministic_blob(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed;
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((state >> 32) as u8);
    }
    out
}

#[test]
fn chunked_zstd_delta_round_trip_reuses_unchanged_chunks() {
    let cfg = ChunkingConfig {
        min_chunk: 512,
        avg_chunk: 2048,
        max_chunk: 8192,
    };

    // Build a 128 KiB base blob and create a target with an inserted middle block + small tail edit.
    let base = make_deterministic_blob(128 * 1024, 0xCAFE_BABE);
    let mut target = Vec::with_capacity(base.len() + 4096);
    target.extend_from_slice(&base[..48 * 1024]);
    target.extend_from_slice(b"DINOPKG-DELTA-INSERTED-SECTION-");
    target.extend_from_slice(&make_deterministic_blob(2048, 0x1234_5678));
    target.extend_from_slice(&base[48 * 1024..120 * 1024]);
    target.extend_from_slice(b"UPDATED-FOOTER-PAYLOAD-V2");

    let patch = DeltaPatch::create_with_config(&base, &target, cfg).unwrap();
    let stats = patch.stats();
    assert!(
        stats.copy_ops > 0,
        "expected CopyFromBase chunk reuse, got {stats:?}"
    );
    assert!(
        stats.literal_ops > 0,
        "expected ZstdLiteral ops for modified regions, got {stats:?}"
    );
    assert!(
        stats.bytes_copied_from_base > 64 * 1024,
        "expected majority of unchanged bytes copied from base, got {stats:?}"
    );

    // Serialize and deserialize binary DPKD delta patch.
    let patch_bytes = patch.to_bytes().unwrap();
    assert_eq!(&patch_bytes[0..4], b"DPKD");
    let decoded_patch = DeltaPatch::from_bytes(&patch_bytes).unwrap();
    assert_eq!(decoded_patch, patch);

    // Verify bit-exact target reconstruction.
    let reconstructed = decoded_patch.apply(&base).unwrap();
    assert_eq!(reconstructed, target);
    assert_eq!(
        *blake3::hash(&reconstructed).as_bytes(),
        decoded_patch.target_blake3
    );
}

#[test]
fn delta_rejects_wrong_base_and_tampered_ops() {
    let base = make_deterministic_blob(32 * 1024, 0x1111);
    let mut target = base.clone();
    target[1000..1024].fill(0xAA);

    let patch = DeltaPatch::create(&base, &target).unwrap();

    // Wrong base must fail with DigestMismatch.
    let mut wrong_base = base.clone();
    wrong_base[0] ^= 0x01;
    assert!(matches!(
        patch.apply(&wrong_base),
        Err(DinopkgError::DigestMismatch { .. })
    ));

    // Tampered target_blake3 must fail.
    let mut bad_target_hash = patch.clone();
    bad_target_hash.target_blake3[0] ^= 0xFF;
    assert!(matches!(
        bad_target_hash.apply(&base),
        Err(DinopkgError::DigestMismatch { .. })
    ));

    // Tampered ZstdLiteral compressed bytes or chunk_blake3 must fail.
    let mut bad_literal = patch.clone();
    for op in &mut bad_literal.ops {
        if let DeltaOp::ZstdLiteral { zstd_data, .. } = op {
            zstd_data[0] ^= 0xFF;
            break;
        }
    }
    assert!(bad_literal.apply(&base).is_err());

    // Out-of-bounds CopyFromBase must fail cleanly.
    let mut bad_copy = patch;
    bad_copy.ops.push(DeltaOp::CopyFromBase {
        base_offset: base.len() as u64,
        len: 64,
        chunk_blake3: [0u8; 32],
    });
    assert!(bad_copy.apply(&base).is_err());
}

#[test]
fn delta_handles_identical_and_empty_blobs() {
    let empty: Vec<u8> = Vec::new();
    let p_empty = DeltaPatch::create(&empty, &empty).unwrap();
    assert_eq!(p_empty.apply(&empty).unwrap(), empty);

    let same = make_deterministic_blob(16 * 1024, 0x7777);
    let p_same = DeltaPatch::create(&same, &same).unwrap();
    assert_eq!(p_same.stats().literal_ops, 0);
    assert_eq!(p_same.apply(&same).unwrap(), same);
}
