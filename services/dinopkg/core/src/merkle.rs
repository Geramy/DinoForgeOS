use crate::error::{DinopkgError, Result};
pub use crate::merkle_proofs::{Checkpoint, ConsistencyProof, InclusionProof};

/// RFC 6962 domain-separated BLAKE3 leaf hash: `BLAKE3(0x00 || leaf)`.
pub fn hash_leaf(leaf: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(leaf);
    *hasher.finalize().as_bytes()
}

/// RFC 6962 domain-separated BLAKE3 interior node hash: `BLAKE3(0x01 || left || right)`.
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Canonical root hash of an empty Merkle log (`BLAKE3("")`).
pub fn empty_tree_root() -> [u8; 32] {
    *blake3::hash(b"").as_bytes()
}

/// Append-only RFC 6962 BLAKE3 Merkle transparency log.
#[derive(Debug, Clone, Default)]
pub struct MerkleTree {
    leaf_hashes: Vec<[u8; 32]>,
}

impl MerkleTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Constructs a [`MerkleTree`] from raw leaf payloads (`HashLeaf(0x00 || data)`).
    pub fn from_raw_leaves<'a>(leaves: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let leaf_hashes = leaves.into_iter().map(hash_leaf).collect();
        Self { leaf_hashes }
    }

    /// Constructs a [`MerkleTree`] from pre-hashed RFC 6962 leaf hashes.
    pub fn from_leaf_hashes(leaf_hashes: Vec<[u8; 32]>) -> Self {
        Self { leaf_hashes }
    }

    pub fn len(&self) -> u64 {
        self.leaf_hashes.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.leaf_hashes.is_empty()
    }

    /// Appends raw `leaf_data` (`HashLeaf(0x00 || leaf_data)`) and returns its 0-based `log_index`.
    pub fn append(&mut self, leaf_data: &[u8]) -> u64 {
        self.append_leaf_hash(hash_leaf(leaf_data))
    }

    /// Appends a pre-computed RFC 6962 `leaf_hash` and returns its 0-based `log_index`.
    pub fn append_leaf_hash(&mut self, leaf_hash: [u8; 32]) -> u64 {
        let idx = self.leaf_hashes.len() as u64;
        self.leaf_hashes.push(leaf_hash);
        idx
    }

    /// Computes the current Merkle tree root hash.
    pub fn root(&self) -> [u8; 32] {
        mth(&self.leaf_hashes)
    }

    /// Computes the historical Merkle root hash for the prefix `0..tree_size`.
    pub fn root_at(&self, tree_size: u64) -> Result<[u8; 32]> {
        let n = usize::try_from(tree_size)
            .map_err(|_| DinopkgError::Merkle("tree_size overflow".to_owned()))?;
        if n > self.leaf_hashes.len() {
            return Err(DinopkgError::Merkle(format!(
                "requested tree_size {n} exceeds log len {}",
                self.leaf_hashes.len()
            )));
        }
        Ok(mth(&self.leaf_hashes[..n]))
    }

    /// Generates an RFC 6962 inclusion proof for `leaf_index` against the current tree size.
    pub fn inclusion_proof(&self, leaf_index: u64) -> Result<InclusionProof> {
        self.inclusion_proof_at(leaf_index, self.len())
    }

    /// Generates an RFC 6962 inclusion proof for `leaf_index` at historical `tree_size`.
    pub fn inclusion_proof_at(&self, leaf_index: u64, tree_size: u64) -> Result<InclusionProof> {
        let n = usize::try_from(tree_size)
            .map_err(|_| DinopkgError::Merkle("tree_size overflow".to_owned()))?;
        let m = usize::try_from(leaf_index)
            .map_err(|_| DinopkgError::Merkle("leaf_index overflow".to_owned()))?;
        if n == 0 || n > self.leaf_hashes.len() || m >= n {
            return Err(DinopkgError::Merkle(format!(
                "invalid inclusion proof request: leaf_index={m}, tree_size={n}, log_len={}",
                self.leaf_hashes.len()
            )));
        }
        let hashes = build_inclusion_path(m, &self.leaf_hashes[..n]);
        Ok(InclusionProof {
            leaf_index,
            tree_size,
            hashes,
        })
    }

    /// Generates an RFC 6962 §2.1.2 consistency proof between `first_size` and `second_size`.
    pub fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<ConsistencyProof> {
        let m = usize::try_from(first_size)
            .map_err(|_| DinopkgError::Merkle("first_size overflow".to_owned()))?;
        let n = usize::try_from(second_size)
            .map_err(|_| DinopkgError::Merkle("second_size overflow".to_owned()))?;
        if m > n || n > self.leaf_hashes.len() {
            return Err(DinopkgError::Merkle(format!(
                "invalid consistency proof sizes: first={m}, second={n}, log_len={}",
                self.leaf_hashes.len()
            )));
        }
        if m == 0 || m == n {
            return Ok(ConsistencyProof {
                first_size,
                second_size,
                hashes: Vec::new(),
            });
        }
        let hashes = build_subproof(m, &self.leaf_hashes[..n], true);
        Ok(ConsistencyProof {
            first_size,
            second_size,
            hashes,
        })
    }
}

pub(crate) fn largest_power_of_two_lt(n: u64) -> u64 {
    debug_assert!(n > 1);
    1u64 << (63 - (n - 1).leading_zeros())
}

fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => empty_tree_root(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_lt(n as u64) as usize;
            let left = mth(&leaves[..k]);
            let right = mth(&leaves[k..]);
            hash_node(&left, &right)
        }
    }
}

fn build_inclusion_path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let k = largest_power_of_two_lt(leaves.len() as u64) as usize;
    if m < k {
        let mut path = build_inclusion_path(m, &leaves[..k]);
        path.push(mth(&leaves[k..]));
        path
    } else {
        let mut path = build_inclusion_path(m - k, &leaves[k..]);
        path.push(mth(&leaves[..k]));
        path
    }
}

fn build_subproof(m: usize, leaves: &[[u8; 32]], complete: bool) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if m == n {
        if complete {
            return Vec::new();
        }
        return vec![mth(leaves)];
    }
    let k = largest_power_of_two_lt(n as u64) as usize;
    if m <= k {
        let mut proof = build_subproof(m, &leaves[..k], complete);
        proof.push(mth(&leaves[k..]));
        proof
    } else {
        let mut proof = build_subproof(m - k, &leaves[k..], false);
        proof.push(mth(&leaves[..k]));
        proof
    }
}
