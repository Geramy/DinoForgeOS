use dinopkg_core::{
    Checkpoint, ConsistencyProof, MerkleTree, SigningKey, hash_leaf, key_id_from_pubkey,
};

#[test]
fn inclusion_and_consistency_proofs_across_all_tree_sizes() {
    let max_leaves = 20usize;
    let leaves: Vec<Vec<u8>> = (0..max_leaves)
        .map(|i| format!("dinopkg-release-entry-{i}").into_bytes())
        .collect();

    let mut tree = MerkleTree::new();
    let mut roots = Vec::with_capacity(max_leaves + 1);
    roots.push(tree.root());

    for (idx, leaf) in leaves.iter().enumerate() {
        let log_index = tree.append(leaf);
        assert_eq!(log_index, idx as u64);
        let root = tree.root();
        roots.push(root);

        // Verify inclusion for every leaf inserted so far.
        for j in 0..=idx {
            let proof = tree.inclusion_proof(j as u64).unwrap();
            proof
                .verify_inclusion(&leaves[j], &root)
                .unwrap_or_else(|e| panic!("inclusion failed for j={j}, n={}: {e}", idx + 1));
            proof
                .verify_inclusion_hash(&hash_leaf(&leaves[j]), &root)
                .unwrap();
        }
    }

    // Verify RFC 6962 consistency proofs for every pair 1 <= m <= n <= max_leaves.
    for m in 1..=max_leaves {
        for n in m..=max_leaves {
            let cproof = tree.consistency_proof(m as u64, n as u64).unwrap();
            cproof
                .verify_consistency(&roots[m], &roots[n])
                .unwrap_or_else(|e| panic!("consistency failed for m={m}, n={n}: {e}"));
        }
    }
}

#[test]
fn rejects_tampered_inclusion_and_equivocating_consistency_proofs() {
    let leaves: Vec<Vec<u8>> = (0..9)
        .map(|i| format!("pkg-v{i}").into_bytes())
        .collect();
    let tree = MerkleTree::from_raw_leaves(leaves.iter().map(Vec::as_slice));
    let root9 = tree.root();
    let root4 = tree.root_at(4).unwrap();

    // Tampered leaf data fails inclusion.
    let inc = tree.inclusion_proof(5).unwrap();
    assert!(inc.verify_inclusion(b"pkg-v5-tampered", &root9).is_err());

    // Wrong leaf_index fails inclusion.
    let mut wrong_idx = inc.clone();
    wrong_idx.leaf_index = 4;
    assert!(wrong_idx.verify_inclusion(&leaves[5], &root9).is_err());

    // Flipping a proof hash fails inclusion.
    let mut bad_hash = inc;
    bad_hash.hashes[0][0] ^= 0x40;
    assert!(bad_hash.verify_inclusion(&leaves[5], &root9).is_err());

    // Equivocating tree (same prefix modified) fails consistency proof.
    let mut alt_leaves = leaves.clone();
    alt_leaves[2] = b"pkg-v2-equivocated".to_vec();
    let alt_tree = MerkleTree::from_raw_leaves(alt_leaves.iter().map(Vec::as_slice));
    let alt_root9 = alt_tree.root();

    let cp = tree.consistency_proof(4, 9).unwrap();
    cp.verify_consistency(&root4, &root9).unwrap();
    assert!(cp.verify_consistency(&root4, &alt_root9).is_err());

    // Non-monotonic sizes rejected.
    let non_mono = ConsistencyProof {
        first_size: 9,
        second_size: 4,
        hashes: vec![],
    };
    assert!(non_mono.verify_consistency(&root9, &root4).is_err());
}

#[test]
fn signed_checkpoints_and_extension_verification() {
    let reg_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let reg_pk = reg_sk.verifying_key().to_bytes();
    let reg_id = key_id_from_pubkey(&reg_pk);

    let mut tree = MerkleTree::new();
    for i in 0..5 {
        tree.append(format!("release-{i}").as_bytes());
    }
    let cp1 = Checkpoint::sign(
        "dinopkg.dinoforge.dev",
        tree.len(),
        tree.root(),
        1_767_000_100,
        reg_id.clone(),
        &reg_sk,
    )
    .unwrap();
    cp1.verify(&reg_pk).unwrap();

    for i in 5..12 {
        tree.append(format!("release-{i}").as_bytes());
    }
    let cp2 = Checkpoint::sign(
        "dinopkg.dinoforge.dev",
        tree.len(),
        tree.root(),
        1_767_000_200,
        reg_id,
        &reg_sk,
    )
    .unwrap();
    let cproof = tree.consistency_proof(cp1.tree_size, cp2.tree_size).unwrap();
    cp1.verify_extension(&cp2, &cproof, &reg_pk).unwrap();

    // Tampered checkpoint root or wrong origin fails extension verification.
    let mut bad_cp2 = cp2.clone();
    bad_cp2.root_hash[0] ^= 0x01;
    assert!(cp1.verify_extension(&bad_cp2, &cproof, &reg_pk).is_err());

    let mut wrong_origin = cp2;
    wrong_origin.origin = "evil.example".to_owned();
    assert!(cp1.verify_extension(&wrong_origin, &cproof, &reg_pk).is_err());
}
