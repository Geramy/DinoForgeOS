use serde::{Deserialize, Serialize};

use crate::error::{DinopkgError, Result};
use crate::merkle::{empty_tree_root, hash_leaf, hash_node, largest_power_of_two_lt};
use crate::signature::{SigningKey, parse_verifying_key, serde_hex, verify_ed25519_strict};

mod serde_hex_vec {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        items: &[[u8; 32]],
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        let encoded: Vec<String> = items.iter().map(hex::encode).collect();
        encoded.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Vec<[u8; 32]>, D::Error> {
        let encoded = Vec::<String>::deserialize(deserializer)?;
        let mut out = Vec::with_capacity(encoded.len());
        for s in encoded {
            let bytes = hex::decode(s.trim()).map_err(serde::de::Error::custom)?;
            let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
                serde::de::Error::custom(format!("expected 32-byte hash, got {}", v.len()))
            })?;
            out.push(arr);
        }
        Ok(out)
    }
}

/// RFC 6962 Merkle inclusion proof for `leaf_index` in a tree of `tree_size` leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    #[serde(with = "serde_hex_vec")]
    pub hashes: Vec<[u8; 32]>,
}

impl InclusionProof {
    /// Verifies that raw `leaf_data` (`HashLeaf(0x00 || leaf_data)`) is included at `leaf_index`
    /// under `expected_root`.
    pub fn verify_inclusion(&self, leaf_data: &[u8], expected_root: &[u8; 32]) -> Result<()> {
        let leaf_hash = hash_leaf(leaf_data);
        self.verify_inclusion_hash(&leaf_hash, expected_root)
    }

    /// Verifies that an already domain-separated `leaf_hash` is included at `leaf_index`
    /// under `expected_root`.
    pub fn verify_inclusion_hash(
        &self,
        leaf_hash: &[u8; 32],
        expected_root: &[u8; 32],
    ) -> Result<()> {
        if self.tree_size == 0 || self.leaf_index >= self.tree_size {
            return Err(DinopkgError::Merkle(format!(
                "invalid inclusion bounds: leaf_index={} tree_size={}",
                self.leaf_index, self.tree_size
            )));
        }
        let computed = eval_inclusion(self.leaf_index, self.tree_size, *leaf_hash, &self.hashes)?;
        if &computed != expected_root {
            return Err(DinopkgError::Merkle(format!(
                "inclusion proof root mismatch: expected {}, computed {}",
                hex::encode(expected_root),
                hex::encode(computed)
            )));
        }
        Ok(())
    }
}

/// RFC 6962 §2.1.2 consistency proof proving append-only monotonicity (`first_size <= second_size`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyProof {
    pub first_size: u64,
    pub second_size: u64,
    #[serde(with = "serde_hex_vec")]
    pub hashes: Vec<[u8; 32]>,
}

impl ConsistencyProof {
    /// Verifies that `second_root` at `second_size` is an append-only extension of `first_root`
    /// at `first_size`.
    pub fn verify_consistency(
        &self,
        first_root: &[u8; 32],
        second_root: &[u8; 32],
    ) -> Result<()> {
        if self.first_size == 0 {
            if !self.hashes.is_empty() {
                return Err(DinopkgError::Merkle(
                    "consistency proof from empty tree must have no hashes".to_owned(),
                ));
            }
            if first_root != &empty_tree_root() {
                return Err(DinopkgError::Merkle(
                    "first_size == 0 requires empty tree root".to_owned(),
                ));
            }
            return Ok(());
        }
        if self.first_size > self.second_size {
            return Err(DinopkgError::Merkle(format!(
                "non-monotonic tree sizes: {} > {}",
                self.first_size, self.second_size
            )));
        }
        if self.first_size == self.second_size {
            if !self.hashes.is_empty() {
                return Err(DinopkgError::Merkle(
                    "equal-size consistency proof must have empty hash list".to_owned(),
                ));
            }
            if first_root != second_root {
                return Err(DinopkgError::Merkle(
                    "equivocation detected: equal tree size with different roots".to_owned(),
                ));
            }
            return Ok(());
        }

        let (computed_first, computed_second) = eval_consistency(
            self.first_size,
            self.second_size,
            true,
            *first_root,
            &self.hashes,
        )?;
        if &computed_first != first_root || &computed_second != second_root {
            return Err(DinopkgError::Merkle(
                "consistency proof failed root verification (possible log equivocation)".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Signed transparency log checkpoint anchoring `tree_size` and `root_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub origin: String,
    pub tree_size: u64,
    #[serde(with = "serde_hex")]
    pub root_hash: [u8; 32],
    pub timestamp: u64,
    pub registry_key_id: String,
    #[serde(with = "serde_hex")]
    pub ed25519_pubkey: [u8; 32],
    #[serde(with = "serde_hex")]
    pub registry_sig: [u8; 64],
}

impl Checkpoint {
    /// Produces the canonical domain-separated transcript signed by the transparency log key.
    pub fn signing_transcript(
        origin: &str,
        tree_size: u64,
        root_hash: &[u8; 32],
        timestamp: u64,
        registry_key_id: &str,
        ed25519_pubkey: &[u8; 32],
    ) -> Vec<u8> {
        let mut msg = Vec::with_capacity(160);
        msg.extend_from_slice(b"DINOPKG-LOG-CHECKPOINT-V1\0");
        msg.extend_from_slice(&(origin.len() as u32).to_le_bytes());
        msg.extend_from_slice(origin.as_bytes());
        msg.extend_from_slice(&tree_size.to_le_bytes());
        msg.extend_from_slice(root_hash);
        msg.extend_from_slice(&timestamp.to_le_bytes());
        msg.extend_from_slice(&(registry_key_id.len() as u32).to_le_bytes());
        msg.extend_from_slice(registry_key_id.as_bytes());
        msg.extend_from_slice(ed25519_pubkey);
        msg
    }

    /// Creates and signs a new transparency log [`Checkpoint`].
    pub fn sign(
        origin: impl Into<String>,
        tree_size: u64,
        root_hash: [u8; 32],
        timestamp: u64,
        registry_key_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<Self> {
        let origin = origin.into();
        let registry_key_id = registry_key_id.into();
        if origin.trim().is_empty() || registry_key_id.trim().is_empty() {
            return Err(DinopkgError::Merkle(
                "checkpoint origin and registry_key_id must not be empty".to_owned(),
            ));
        }
        let ed25519_pubkey = signing_key.verifying_key().to_bytes();
        let _ = parse_verifying_key(&ed25519_pubkey)?;
        let msg = Self::signing_transcript(
            &origin,
            tree_size,
            &root_hash,
            timestamp,
            &registry_key_id,
            &ed25519_pubkey,
        );
        let registry_sig = signing_key.sign(&msg).to_bytes();
        Ok(Self {
            origin,
            tree_size,
            root_hash,
            timestamp,
            registry_key_id,
            ed25519_pubkey,
            registry_sig,
        })
    }

    /// Verifies the checkpoint's Ed25519 signature against `trusted_registry_pubkey`.
    pub fn verify(&self, trusted_registry_pubkey: &[u8; 32]) -> Result<()> {
        if self.origin.trim().is_empty() || self.registry_key_id.trim().is_empty() {
            return Err(DinopkgError::Merkle(
                "checkpoint missing origin or registry_key_id".to_owned(),
            ));
        }
        if &self.ed25519_pubkey != trusted_registry_pubkey {
            return Err(DinopkgError::Signature(
                "checkpoint key does not match trusted registry key".to_owned(),
            ));
        }
        let msg = Self::signing_transcript(
            &self.origin,
            self.tree_size,
            &self.root_hash,
            self.timestamp,
            &self.registry_key_id,
            &self.ed25519_pubkey,
        );
        verify_ed25519_strict(&self.ed25519_pubkey, &msg, &self.registry_sig)
    }

    /// Verifies both checkpoints' signatures, matching origin, and append-only consistency proof.
    pub fn verify_extension(
        &self,
        newer: &Checkpoint,
        proof: &ConsistencyProof,
        trusted_registry_pubkey: &[u8; 32],
    ) -> Result<()> {
        self.verify(trusted_registry_pubkey)?;
        newer.verify(trusted_registry_pubkey)?;
        if self.origin != newer.origin {
            return Err(DinopkgError::Merkle(format!(
                "checkpoint origin mismatch: '{}' vs '{}'",
                self.origin, newer.origin
            )));
        }
        if proof.first_size != self.tree_size || proof.second_size != newer.tree_size {
            return Err(DinopkgError::Merkle(
                "consistency proof tree sizes do not match checkpoints".to_owned(),
            ));
        }
        proof.verify_consistency(&self.root_hash, &newer.root_hash)
    }
}

fn eval_inclusion(
    index: u64,
    size: u64,
    leaf_hash: [u8; 32],
    proof: &[[u8; 32]],
) -> Result<[u8; 32]> {
    if size == 1 {
        if !proof.is_empty() {
            return Err(DinopkgError::Merkle(
                "unexpected trailing hashes in inclusion proof".to_owned(),
            ));
        }
        return Ok(leaf_hash);
    }
    let Some((sibling, rest)) = proof.split_last() else {
        return Err(DinopkgError::Merkle(
            "truncated inclusion proof hashes".to_owned(),
        ));
    };
    let k = largest_power_of_two_lt(size);
    if index < k {
        let left = eval_inclusion(index, k, leaf_hash, rest)?;
        Ok(hash_node(&left, sibling))
    } else {
        let right = eval_inclusion(index - k, size - k, leaf_hash, rest)?;
        Ok(hash_node(sibling, &right))
    }
}

fn eval_consistency(
    m: u64,
    n: u64,
    complete: bool,
    first_root: [u8; 32],
    proof: &[[u8; 32]],
) -> Result<([u8; 32], [u8; 32])> {
    if m == n {
        if complete {
            if !proof.is_empty() {
                return Err(DinopkgError::Merkle(
                    "unexpected trailing hashes in consistency proof".to_owned(),
                ));
            }
            return Ok((first_root, first_root));
        }
        if proof.len() != 1 {
            return Err(DinopkgError::Merkle(format!(
                "expected 1 subtree hash at consistency leaf, got {}",
                proof.len()
            )));
        }
        return Ok((proof[0], proof[0]));
    }

    let Some((sibling, rest)) = proof.split_last() else {
        return Err(DinopkgError::Merkle(
            "truncated consistency proof hashes".to_owned(),
        ));
    };
    let k = largest_power_of_two_lt(n);
    if m <= k {
        let (first_h, second_h) = eval_consistency(m, k, complete, first_root, rest)?;
        Ok((first_h, hash_node(&second_h, sibling)))
    } else {
        let (first_h, second_h) = eval_consistency(m - k, n - k, false, first_root, rest)?;
        Ok((hash_node(sibling, &first_h), hash_node(sibling, &second_h)))
    }
}
