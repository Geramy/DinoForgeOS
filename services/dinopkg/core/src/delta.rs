use std::collections::HashMap;

use crate::delta_codec::{decode_delta_bytes, encode_delta_bytes};
use crate::error::{DinopkgError, Result};
use crate::zstd_ffi::{compress_zstd, decompress_zstd};

pub const DELTA_MAGIC: [u8; 4] = *b"DPKD";
pub const DELTA_FORMAT_VERSION: u16 = 1;
pub const MAX_DELTA_TARGET_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_DELTA_OPS: usize = 2_000_000;

const GEAR_TABLE: [u64; 256] = generate_gear_table();

const fn generate_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut z = (i as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
}

/// Content-defined chunking (CDC) configuration for binary delta generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkingConfig {
    pub min_chunk: usize,
    pub avg_chunk: usize,
    pub max_chunk: usize,
}

impl Default for ChunkingConfig {
    fn default() -> Self {
        Self {
            min_chunk: 2048,
            avg_chunk: 8192,
            max_chunk: 32768,
        }
    }
}

impl ChunkingConfig {
    pub fn validate(&self) -> Result<()> {
        if self.min_chunk < 64 {
            return Err(DinopkgError::Delta(
                "min_chunk must be >= 64 bytes".to_owned(),
            ));
        }
        if self.min_chunk > self.avg_chunk || self.avg_chunk > self.max_chunk {
            return Err(DinopkgError::Delta(
                "chunk sizes must satisfy min_chunk <= avg_chunk <= max_chunk".to_owned(),
            ));
        }
        if !self.avg_chunk.is_power_of_two() {
            return Err(DinopkgError::Delta(
                "avg_chunk must be a power of two".to_owned(),
            ));
        }
        if self.max_chunk > 16 * 1024 * 1024 {
            return Err(DinopkgError::Delta(
                "max_chunk must be <= 16 MiB".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Single reconstruction instruction inside a chunked Zstd binary delta patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaOp {
    CopyFromBase {
        base_offset: u64,
        len: u32,
        chunk_blake3: [u8; 32],
    },
    ZstdLiteral {
        raw_len: u32,
        chunk_blake3: [u8; 32],
        zstd_data: Vec<u8>,
    },
}

/// Summary statistics for a [`DeltaPatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaStats {
    pub copy_ops: usize,
    pub literal_ops: usize,
    pub bytes_copied_from_base: u64,
    pub literal_raw_bytes: u64,
    pub literal_zstd_bytes: u64,
}

/// Chunked Zstd binary delta patch transforming `base` into `target` with full BLAKE3 verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaPatch {
    pub format_version: u16,
    pub base_blake3: [u8; 32],
    pub target_blake3: [u8; 32],
    pub target_size: u64,
    pub ops: Vec<DeltaOp>,
}

impl DeltaPatch {
    /// Creates a CDC + Zstd binary delta patch from `base` to `target` using default chunk sizes.
    pub fn create(base: &[u8], target: &[u8]) -> Result<Self> {
        Self::create_with_config(base, target, ChunkingConfig::default())
    }

    /// Creates a CDC + Zstd binary delta patch using an explicit [`ChunkingConfig`].
    pub fn create_with_config(base: &[u8], target: &[u8], cfg: ChunkingConfig) -> Result<Self> {
        cfg.validate()?;
        let base_blake3 = *blake3::hash(base).as_bytes();
        let target_blake3 = *blake3::hash(target).as_bytes();
        let target_size = u64::try_from(target.len())
            .map_err(|_| DinopkgError::Delta("target exceeds u64 size".to_owned()))?;

        let base_chunks = cdc_chunks(base, cfg);
        let mut base_index: HashMap<[u8; 32], (usize, usize)> =
            HashMap::with_capacity(base_chunks.len());
        for (offset, len) in base_chunks {
            let b3 = *blake3::hash(&base[offset..offset + len]).as_bytes();
            base_index.entry(b3).or_insert((offset, len));
        }

        let target_chunks = cdc_chunks(target, cfg);
        let mut ops = Vec::with_capacity(target_chunks.len());
        for (offset, len) in target_chunks {
            let slice = &target[offset..offset + len];
            let chunk_blake3 = *blake3::hash(slice).as_bytes();
            let len_u32 = u32::try_from(len)
                .map_err(|_| DinopkgError::Delta("chunk exceeds u32 length".to_owned()))?;

            if let Some(&(base_off, base_len)) = base_index.get(&chunk_blake3)
                && base_len == len
                && &base[base_off..base_off + base_len] == slice
            {
                ops.push(DeltaOp::CopyFromBase {
                    base_offset: base_off as u64,
                    len: len_u32,
                    chunk_blake3,
                });
            } else {
                let zstd_data = compress_zstd(slice)?;
                ops.push(DeltaOp::ZstdLiteral {
                    raw_len: len_u32,
                    chunk_blake3,
                    zstd_data,
                });
            }
        }

        Ok(Self {
            format_version: DELTA_FORMAT_VERSION,
            base_blake3,
            target_blake3,
            target_size,
            ops,
        })
    }

    /// Applies this delta patch to `base`, verifying base digest, every chunk digest, and exact target BLAKE3.
    pub fn apply(&self, base: &[u8]) -> Result<Vec<u8>> {
        if self.format_version != DELTA_FORMAT_VERSION {
            return Err(DinopkgError::Delta(format!(
                "unsupported delta version {}",
                self.format_version
            )));
        }

        let actual_base_b3 = *blake3::hash(base).as_bytes();
        if actual_base_b3 != self.base_blake3 {
            return Err(DinopkgError::DigestMismatch {
                expected: hex::encode(self.base_blake3),
                actual: hex::encode(actual_base_b3),
            });
        }

        let target_usize = usize::try_from(self.target_size)
            .map_err(|_| DinopkgError::Delta("target size exceeds address space".to_owned()))?;
        if target_usize > MAX_DELTA_TARGET_BYTES {
            return Err(DinopkgError::Delta(format!(
                "target size {target_usize} exceeds max {MAX_DELTA_TARGET_BYTES}"
            )));
        }

        let mut out = Vec::with_capacity(target_usize);
        for (idx, op) in self.ops.iter().enumerate() {
            match op {
                DeltaOp::CopyFromBase {
                    base_offset,
                    len,
                    chunk_blake3,
                } => {
                    let start = usize::try_from(*base_offset).map_err(|_| {
                        DinopkgError::Delta(format!("op {idx}: base_offset overflow"))
                    })?;
                    let len_usize = *len as usize;
                    let end = start.checked_add(len_usize).ok_or_else(|| {
                        DinopkgError::Delta(format!("op {idx}: base range overflow"))
                    })?;
                    if end > base.len() {
                        return Err(DinopkgError::Delta(format!(
                            "op {idx}: copy range {start}..{end} out of bounds for base len {}",
                            base.len()
                        )));
                    }
                    if out.len().saturating_add(len_usize) > target_usize {
                        return Err(DinopkgError::Delta(format!(
                            "op {idx}: reconstructed output exceeds declared target_size"
                        )));
                    }
                    let slice = &base[start..end];
                    let actual_chunk_b3 = *blake3::hash(slice).as_bytes();
                    if actual_chunk_b3 != *chunk_blake3 {
                        return Err(DinopkgError::DigestMismatch {
                            expected: hex::encode(chunk_blake3),
                            actual: hex::encode(actual_chunk_b3),
                        });
                    }
                    out.extend_from_slice(slice);
                }
                DeltaOp::ZstdLiteral {
                    raw_len,
                    chunk_blake3,
                    zstd_data,
                } => {
                    let expected_len = *raw_len as usize;
                    if out.len().saturating_add(expected_len) > target_usize {
                        return Err(DinopkgError::Delta(format!(
                            "op {idx}: literal exceeds declared target_size"
                        )));
                    }
                    let raw = decompress_zstd(zstd_data, expected_len)?;
                    if raw.len() != expected_len {
                        return Err(DinopkgError::Delta(format!(
                            "op {idx}: zstd literal decompressed to {} bytes, expected {expected_len}",
                            raw.len()
                        )));
                    }
                    let actual_chunk_b3 = *blake3::hash(&raw).as_bytes();
                    if actual_chunk_b3 != *chunk_blake3 {
                        return Err(DinopkgError::DigestMismatch {
                            expected: hex::encode(chunk_blake3),
                            actual: hex::encode(actual_chunk_b3),
                        });
                    }
                    out.extend_from_slice(&raw);
                }
            }
        }

        if out.len() != target_usize {
            return Err(DinopkgError::Delta(format!(
                "reconstructed size {} does not match declared target_size {}",
                out.len(),
                self.target_size
            )));
        }

        let actual_target_b3 = *blake3::hash(&out).as_bytes();
        if actual_target_b3 != self.target_blake3 {
            return Err(DinopkgError::DigestMismatch {
                expected: hex::encode(self.target_blake3),
                actual: hex::encode(actual_target_b3),
            });
        }

        Ok(out)
    }

    /// Returns deduplication and compression statistics for this patch.
    pub fn stats(&self) -> DeltaStats {
        let mut s = DeltaStats {
            copy_ops: 0,
            literal_ops: 0,
            bytes_copied_from_base: 0,
            literal_raw_bytes: 0,
            literal_zstd_bytes: 0,
        };
        for op in &self.ops {
            match op {
                DeltaOp::CopyFromBase { len, .. } => {
                    s.copy_ops += 1;
                    s.bytes_copied_from_base += u64::from(*len);
                }
                DeltaOp::ZstdLiteral {
                    raw_len, zstd_data, ..
                } => {
                    s.literal_ops += 1;
                    s.literal_raw_bytes += u64::from(*raw_len);
                    s.literal_zstd_bytes += zstd_data.len() as u64;
                }
            }
        }
        s
    }

    /// Serializes this delta patch into a canonical binary `DPKD` frame.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_delta_bytes(self)
    }

    /// Parses a binary `DPKD` delta patch.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        decode_delta_bytes(bytes)
    }
}

/// Partitions `data` into content-defined `(offset, len)` chunks using a Gear rolling hash.
pub fn cdc_chunks(data: &[u8], cfg: ChunkingConfig) -> Vec<(usize, usize)> {
    if data.is_empty() {
        return Vec::new();
    }
    let mask = (cfg.avg_chunk as u64) - 1;
    let mut chunks = Vec::new();
    let mut start = 0usize;

    while start < data.len() {
        let remaining = data.len() - start;
        if remaining <= cfg.min_chunk {
            chunks.push((start, remaining));
            break;
        }
        let max_end = start + remaining.min(cfg.max_chunk);
        let mut idx = start + cfg.min_chunk;
        let mut hash = 0u64;
        while idx < max_end {
            hash = (hash << 1).wrapping_add(GEAR_TABLE[data[idx] as usize]);
            idx += 1;
            if (hash & mask) == 0 {
                break;
            }
        }
        chunks.push((start, idx - start));
        start = idx;
    }

    chunks
}
