use alloc::vec::Vec;

use crate::elf64::ELF64_RELR_SIZE;

use super::types::RelocError;

/// Compact `DT_RELR` encoder converting sorted 8-byte-aligned relative relocation
/// virtual addresses into packed ELF64 `DT_RELR` address + 63-bit bitmap words.
pub struct RelrEncoder;

impl RelrEncoder {
    /// Encodes `offsets` (automatically sorted and deduplicated) into `DT_RELR` `u64` words.
    pub fn encode(offsets: &[u64]) -> Result<Vec<u64>, RelocError> {
        if offsets.is_empty() {
            return Ok(Vec::new());
        }

        let mut sorted: Vec<u64> = offsets.to_vec();
        sorted.sort_unstable();
        sorted.dedup();

        let mut words: Vec<u64> = Vec::new();
        let mut idx = 0usize;

        while idx < sorted.len() {
            let addr = sorted[idx];
            if (addr & 1) != 0 {
                return Err(RelocError::InvalidRelrTable);
            }
            words.push(addr);
            idx += 1;

            let mut where_addr = addr.checked_add(8).ok_or(RelocError::Overflow)?;

            while idx < sorted.len() {
                let mut bitmap = 0u64;
                let window_end = where_addr.checked_add(63 * 8).ok_or(RelocError::Overflow)?;

                let mut scan = idx;
                while scan < sorted.len() && sorted[scan] < window_end {
                    let delta = sorted[scan] - where_addr;
                    if !delta.is_multiple_of(8) {
                        break;
                    }
                    let bit = delta / 8;
                    bitmap |= 1u64 << bit;
                    scan += 1;
                }

                if bitmap == 0 {
                    break;
                }

                words.push((bitmap << 1) | 1);
                idx = scan;
                where_addr = window_end;
            }
        }

        Ok(words)
    }

    /// Serializes `DT_RELR` words to raw little-endian section bytes.
    pub fn encode_bytes(offsets: &[u64]) -> Result<Vec<u8>, RelocError> {
        let words = Self::encode(offsets)?;
        let mut bytes = Vec::with_capacity(words.len() * ELF64_RELR_SIZE);
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        Ok(bytes)
    }
}
