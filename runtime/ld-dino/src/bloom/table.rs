use alloc::vec::Vec;

use crate::elf64::{ELF64_SYM_SIZE, Elf64Sym, cstr_from_table, read_u32_le, read_u64_le};

/// Size of the `DT_GNU_HASH` header in bytes (`4 * sizeof(u32)`).
pub const GNU_HASH_HEADER_SIZE: usize = 16;

/// Standard DJB2-variant GNU ELF symbol hash (`gnu_hash`).
#[inline]
pub const fn gnu_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    let mut i = 0;
    while i < name.len() {
        h = h.wrapping_shl(5).wrapping_add(h).wrapping_add(name[i] as u32);
        i += 1;
    }
    h
}

/// Errors returned while parsing or building a `DT_GNU_HASH` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GnuHashError {
    /// Table buffer is shorter than required by header counts.
    Truncated,
    /// `nbuckets` or `bloom_size` is zero, or `bloom_shift >= 64`.
    InvalidHeader,
    /// Table byte sizes overflowed pointer arithmetic.
    Overflow,
    /// Symbol entry stride is smaller than `sizeof(Elf64_Sym)`.
    InvalidSymEnt,
}

/// Parsed `DT_GNU_HASH` header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnuHashHeader {
    pub nbuckets: u32,
    pub symoffset: u32,
    pub bloom_size: u32,
    pub bloom_shift: u32,
}

/// Matched symbol record returned by [`GnuHashTable::lookup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolMatch {
    /// Index of the symbol inside `.dynsym`.
    pub sym_index: u32,
    /// Parsed `Elf64_Sym` entry.
    pub sym: Elf64Sym,
}

/// Detailed result of a GNU hash lookup, distinguishing O(1) Bloom rejections
/// from chain misses for linker telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GnuHashLookup {
    /// Symbol matched an exported definition in this DSO.
    Found(SymbolMatch),
    /// Symbol was rejected immediately by the 64-bit Bloom filter (0 chain probes).
    BloomRejected,
    /// Bloom filter bits matched, but the bucket was empty or the chain had no exact match.
    ChainMiss,
}

impl GnuHashLookup {
    #[inline]
    pub const fn into_match(self) -> Option<SymbolMatch> {
        match self {
            Self::Found(m) => Some(m),
            Self::BloomRejected | Self::ChainMiss => None,
        }
    }
}

/// Parsed, owned 64-bit `DT_GNU_HASH` lookup structure coupled with `.dynsym`
/// and `.dynstr` slices (zero `dyn` dispatch, O(1) Bloom rejection).
#[derive(Debug, Clone)]
pub struct GnuHashTable {
    header: GnuHashHeader,
    bloom: Vec<u64>,
    buckets: Vec<u32>,
    chains: Vec<u32>,
    symtab: Vec<u8>,
    syment: usize,
    strtab: Vec<u8>,
}

impl GnuHashTable {
    /// Parses a 64-bit `DT_GNU_HASH` section along with its backing `.dynsym`
    /// and `.dynstr` tables.
    pub fn parse(
        gnu_hash_bytes: &[u8],
        symtab_bytes: &[u8],
        syment: usize,
        strtab_bytes: &[u8],
    ) -> Result<Self, GnuHashError> {
        if syment < ELF64_SYM_SIZE {
            return Err(GnuHashError::InvalidSymEnt);
        }
        if gnu_hash_bytes.len() < GNU_HASH_HEADER_SIZE {
            return Err(GnuHashError::Truncated);
        }

        let header = GnuHashHeader {
            nbuckets: read_u32_le(gnu_hash_bytes, 0).ok_or(GnuHashError::Truncated)?,
            symoffset: read_u32_le(gnu_hash_bytes, 4).ok_or(GnuHashError::Truncated)?,
            bloom_size: read_u32_le(gnu_hash_bytes, 8).ok_or(GnuHashError::Truncated)?,
            bloom_shift: read_u32_le(gnu_hash_bytes, 12).ok_or(GnuHashError::Truncated)?,
        };

        if header.nbuckets == 0 || header.bloom_size == 0 || header.bloom_shift >= 64 {
            return Err(GnuHashError::InvalidHeader);
        }

        let bloom_bytes_len = (header.bloom_size as usize)
            .checked_mul(8)
            .ok_or(GnuHashError::Overflow)?;
        let buckets_bytes_len = (header.nbuckets as usize)
            .checked_mul(4)
            .ok_or(GnuHashError::Overflow)?;

        let bloom_off = GNU_HASH_HEADER_SIZE;
        let buckets_off = bloom_off
            .checked_add(bloom_bytes_len)
            .ok_or(GnuHashError::Overflow)?;
        let chains_off = buckets_off
            .checked_add(buckets_bytes_len)
            .ok_or(GnuHashError::Overflow)?;

        if chains_off > gnu_hash_bytes.len() {
            return Err(GnuHashError::Truncated);
        }

        let mut bloom = Vec::with_capacity(header.bloom_size as usize);
        for i in 0..header.bloom_size as usize {
            let word =
                read_u64_le(gnu_hash_bytes, bloom_off + i * 8).ok_or(GnuHashError::Truncated)?;
            bloom.push(word);
        }

        let mut buckets = Vec::with_capacity(header.nbuckets as usize);
        let mut max_bucket_sym = 0u32;
        for i in 0..header.nbuckets as usize {
            let sym_idx =
                read_u32_le(gnu_hash_bytes, buckets_off + i * 4).ok_or(GnuHashError::Truncated)?;
            if sym_idx > max_bucket_sym {
                max_bucket_sym = sym_idx;
            }
            buckets.push(sym_idx);
        }

        let remaining_chain_words = (gnu_hash_bytes.len() - chains_off) / 4;
        let mut chain_count = 0usize;
        if max_bucket_sym >= header.symoffset {
            let mut idx = (max_bucket_sym - header.symoffset) as usize;
            loop {
                if idx >= remaining_chain_words {
                    return Err(GnuHashError::Truncated);
                }
                let word = read_u32_le(gnu_hash_bytes, chains_off + idx * 4)
                    .ok_or(GnuHashError::Truncated)?;
                idx += 1;
                if (word & 1) != 0 {
                    chain_count = idx;
                    break;
                }
            }
        }

        let mut chains = Vec::with_capacity(chain_count);
        for i in 0..chain_count {
            let word =
                read_u32_le(gnu_hash_bytes, chains_off + i * 4).ok_or(GnuHashError::Truncated)?;
            chains.push(word);
        }

        let needed_syms = (header.symoffset as usize)
            .checked_add(chain_count)
            .ok_or(GnuHashError::Overflow)?;
        let needed_symtab_bytes = needed_syms
            .checked_mul(syment)
            .ok_or(GnuHashError::Overflow)?;
        let copy_len = needed_symtab_bytes.min(symtab_bytes.len());

        Ok(Self {
            header,
            bloom,
            buckets,
            chains,
            symtab: symtab_bytes[..copy_len].to_vec(),
            syment,
            strtab: strtab_bytes.to_vec(),
        })
    }

    /// Returns the parsed `DT_GNU_HASH` header.
    #[inline]
    pub const fn header(&self) -> GnuHashHeader {
        self.header
    }

    /// Returns the 64-bit Bloom filter words.
    #[inline]
    pub fn bloom_words(&self) -> &[u64] {
        &self.bloom
    }

    /// Returns the number of hashed symbols covered by this table.
    #[inline]
    pub fn hashed_symbol_count(&self) -> usize {
        self.chains.len()
    }

    /// Performs an O(1) Bloom-filtered symbol lookup with a precomputed `gnu_hash`.
    #[inline]
    pub fn lookup_with_hash(&self, name: &str, hash: u32) -> GnuHashLookup {
        let word_idx = ((hash as usize) / 64) % self.bloom.len();
        let bit1 = hash & 63;
        let bit2 = (hash >> self.header.bloom_shift) & 63;
        let mask = (1u64 << bit1) | (1u64 << bit2);
        if (self.bloom[word_idx] & mask) != mask {
            return GnuHashLookup::BloomRejected;
        }

        let bucket_idx = (hash as usize) % self.buckets.len();
        let mut sym_idx = self.buckets[bucket_idx];
        if sym_idx < self.header.symoffset {
            return GnuHashLookup::ChainMiss;
        }

        let mut chain_pos = (sym_idx - self.header.symoffset) as usize;
        let target_hash_masked = hash | 1;
        while let Some(&chain_val) = self.chains.get(chain_pos) {
            if (chain_val | 1) == target_hash_masked
                && let Some(sym) = self.read_sym(sym_idx)
                && sym.is_exported()
                && let Some(sym_name) = cstr_from_table(&self.strtab, sym.st_name as usize)
                && sym_name == name
            {
                return GnuHashLookup::Found(SymbolMatch {
                    sym_index: sym_idx,
                    sym,
                });
            }
            if (chain_val & 1) != 0 {
                break;
            }
            sym_idx = sym_idx.wrapping_add(1);
            chain_pos += 1;
        }

        GnuHashLookup::ChainMiss
    }

    /// Performs an O(1) Bloom-filtered symbol lookup by symbol name.
    #[inline]
    pub fn lookup(&self, name: &str) -> GnuHashLookup {
        self.lookup_with_hash(name, gnu_hash(name.as_bytes()))
    }

    /// Finds the exported symbol whose link-time `st_value` is closest to `<= link_vaddr` (`dladdr`).
    pub fn find_nearest_symbol(&self, link_vaddr: u64) -> Option<(&str, u64)> {
        let mut best: Option<(&str, u64)> = None;
        let total_syms = self.symtab.len() / self.syment;
        for sym_idx in (self.header.symoffset as usize)..total_syms {
            if let Some(sym) = self.read_sym(sym_idx as u32)
                && sym.is_exported()
                && sym.st_value != 0
                && sym.st_value <= link_vaddr
                && (sym.st_size == 0 || link_vaddr < sym.st_value.saturating_add(sym.st_size))
                && let Some(name) = cstr_from_table(&self.strtab, sym.st_name as usize)
            {
                match best {
                    None => best = Some((name, sym.st_value)),
                    Some((_, prev_val)) if sym.st_value > prev_val => {
                        best = Some((name, sym.st_value));
                    }
                    _ => {}
                }
            }
        }
        best
    }

    #[inline]
    fn read_sym(&self, sym_index: u32) -> Option<Elf64Sym> {
        let off = (sym_index as usize).checked_mul(self.syment)?;
        let slice = self.symtab.get(off..off + ELF64_SYM_SIZE)?;
        Elf64Sym::parse(slice)
    }
}
