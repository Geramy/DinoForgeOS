use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::elf64::PAGE_SIZE;

use super::types::SharedVmoId;

/// Content-addressed registry of zero-copy shared read-only VMO segments (`.text`/`.rodata`).
#[derive(Debug, Default, Clone)]
pub struct SharedVmoRegistry {
    next_id: u64,
    by_key: BTreeMap<([u8; 32], u64, u32), SharedVmoId>,
    entries: BTreeMap<SharedVmoId, SharedVmoEntry>,
}

#[derive(Debug, Clone)]
struct SharedVmoEntry {
    key: ([u8; 32], u64, u32),
    page_count: u64,
    refcount: usize,
    bytes: Vec<u8>,
}

impl SharedVmoRegistry {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            by_key: BTreeMap::new(),
            entries: BTreeMap::new(),
        }
    }

    /// Acquires or creates a shared read-only VMO for the given page-aligned segment image.
    pub fn acquire_or_insert(
        &mut self,
        segment_bytes: Vec<u8>,
        elf_flags: u32,
    ) -> (SharedVmoId, bool, u64) {
        let digest = sha256(&segment_bytes);
        let page_count = (segment_bytes.len() as u64) / PAGE_SIZE;
        self.acquire_or_insert_with_span(digest, segment_bytes, page_count, elf_flags)
    }

    /// Acquires or creates a demand-paged shared read-only VMO covering `total_virtual_bytes`
    /// while storing only `file_prefix_bytes` in memory.
    pub fn acquire_or_insert_demand(
        &mut self,
        file_prefix_bytes: Vec<u8>,
        total_virtual_bytes: u64,
        elf_flags: u32,
    ) -> (SharedVmoId, bool, u64) {
        let mut hash_input = Vec::with_capacity(file_prefix_bytes.len() + 12);
        hash_input.extend_from_slice(&file_prefix_bytes);
        hash_input.extend_from_slice(&total_virtual_bytes.to_le_bytes());
        hash_input.extend_from_slice(&elf_flags.to_le_bytes());
        let digest = sha256(&hash_input);
        let page_count = total_virtual_bytes / PAGE_SIZE;
        self.acquire_or_insert_with_span(digest, file_prefix_bytes, page_count, elf_flags)
    }

    fn acquire_or_insert_with_span(
        &mut self,
        digest: [u8; 32],
        segment_bytes: Vec<u8>,
        page_count: u64,
        elf_flags: u32,
    ) -> (SharedVmoId, bool, u64) {
        let key = (digest, page_count.saturating_mul(PAGE_SIZE), elf_flags);

        if let Some(&existing_id) = self.by_key.get(&key)
            && let Some(entry) = self.entries.get_mut(&existing_id)
            && entry.bytes == segment_bytes
        {
            entry.refcount += 1;
            return (existing_id, true, entry.page_count);
        }

        let id = SharedVmoId(self.next_id);
        self.next_id += 1;
        self.by_key.insert(key, id);
        self.entries.insert(
            id,
            SharedVmoEntry {
                key,
                page_count,
                refcount: 1,
                bytes: segment_bytes,
            },
        );
        (id, false, page_count)
    }

    pub fn release(&mut self, id: SharedVmoId) {
        let should_remove = if let Some(entry) = self.entries.get_mut(&id) {
            entry.refcount = entry.refcount.saturating_sub(1);
            entry.refcount == 0
        } else {
            false
        };
        if should_remove
            && let Some(removed) = self.entries.remove(&id)
        {
            self.by_key.remove(&removed.key);
        }
    }

    #[inline]
    pub fn bytes(&self, id: SharedVmoId) -> Option<&[u8]> {
        self.entries.get(&id).map(|e| e.bytes.as_slice())
    }

    #[inline]
    pub fn refcount(&self, id: SharedVmoId) -> usize {
        self.entries.get(&id).map_or(0, |e| e.refcount)
    }

    #[inline]
    pub fn active_vmo_count(&self) -> usize {
        self.entries.len()
    }
}

/// Pure `#![no_std]` SHA-256 implementation for content-addressed shared VMO deduplication.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut w = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (i, chunk) in words.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
