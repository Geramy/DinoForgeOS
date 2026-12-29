use alloc::vec;
use alloc::vec::Vec;

use super::table::{GNU_HASH_HEADER_SIZE, GnuHashError, gnu_hash};

/// Fast builder for spec-compliant ELF64 `DT_GNU_HASH` export tables.
#[derive(Debug, Clone)]
pub struct GnuHashBuilder {
    symoffset: u32,
    nbuckets: u32,
    bloom_size: u32,
    bloom_shift: u32,
}

/// Serialized `DT_GNU_HASH` output produced by [`GnuHashBuilder::build`].
#[derive(Debug, Clone)]
pub struct BuiltGnuHash {
    /// Raw little-endian `DT_GNU_HASH` section bytes.
    pub section_bytes: Vec<u8>,
    /// Indices into the caller's input slice ordered by bucket.
    pub ordered_indices: Vec<usize>,
}

impl GnuHashBuilder {
    /// Creates a builder with explicit table parameters.
    pub fn new(
        symoffset: u32,
        nbuckets: u32,
        bloom_size: u32,
        bloom_shift: u32,
    ) -> Result<Self, GnuHashError> {
        if nbuckets == 0 || bloom_size == 0 || bloom_shift >= 64 {
            return Err(GnuHashError::InvalidHeader);
        }
        Ok(Self {
            symoffset,
            nbuckets,
            bloom_size,
            bloom_shift,
        })
    }

    /// Creates a builder with automatically tuned bucket and 64-bit Bloom filter
    /// dimensions for `export_count` exported symbols (~8-16 bits per symbol).
    pub fn tuned(symoffset: u32, export_count: usize) -> Self {
        let nbuckets = (export_count.max(1) as u32).next_power_of_two();
        let bloom_words = export_count.max(1).div_ceil(4).next_power_of_two() as u32;
        Self {
            symoffset,
            nbuckets,
            bloom_size: bloom_words.max(1),
            bloom_shift: 6,
        }
    }

    /// Builds a spec-compliant `DT_GNU_HASH` section for the given exported symbol names.
    pub fn build(&self, exported_names: &[&str]) -> BuiltGnuHash {
        let mut entries: Vec<(usize, u32, u32)> = exported_names
            .iter()
            .enumerate()
            .map(|(idx, name)| {
                let h = gnu_hash(name.as_bytes());
                let bucket = h % self.nbuckets;
                (idx, h, bucket)
            })
            .collect();

        entries.sort_by_key(|&(_, _, bucket)| bucket);

        let mut bloom = vec![0u64; self.bloom_size as usize];
        let mut buckets = vec![0u32; self.nbuckets as usize];
        let mut chains = Vec::with_capacity(entries.len());
        let mut ordered_indices = Vec::with_capacity(entries.len());

        for (pos, &(orig_idx, h, bucket)) in entries.iter().enumerate() {
            let sym_idx = self.symoffset + pos as u32;
            if buckets[bucket as usize] == 0 {
                buckets[bucket as usize] = sym_idx;
            }

            let word_idx = ((h as usize) / 64) % (self.bloom_size as usize);
            let bit1 = h & 63;
            let bit2 = (h >> self.bloom_shift) & 63;
            bloom[word_idx] |= (1u64 << bit1) | (1u64 << bit2);

            let is_last_in_bucket = entries
                .get(pos + 1)
                .is_none_or(|&(_, _, next_bucket)| next_bucket != bucket);

            let chain_word = if is_last_in_bucket { h | 1 } else { h & !1 };
            chains.push(chain_word);
            ordered_indices.push(orig_idx);
        }

        let total_bytes =
            GNU_HASH_HEADER_SIZE + bloom.len() * 8 + buckets.len() * 4 + chains.len() * 4;
        let mut section_bytes = Vec::with_capacity(total_bytes);
        section_bytes.extend_from_slice(&self.nbuckets.to_le_bytes());
        section_bytes.extend_from_slice(&self.symoffset.to_le_bytes());
        section_bytes.extend_from_slice(&self.bloom_size.to_le_bytes());
        section_bytes.extend_from_slice(&self.bloom_shift.to_le_bytes());

        for word in bloom {
            section_bytes.extend_from_slice(&word.to_le_bytes());
        }
        for b in buckets {
            section_bytes.extend_from_slice(&b.to_le_bytes());
        }
        for c in chains {
            section_bytes.extend_from_slice(&c.to_le_bytes());
        }

        BuiltGnuHash {
            section_bytes,
            ordered_indices,
        }
    }
}
