use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Number of slots (`2^11 = 2048`) in the lock-free per-thread dynamic TLS cache.
pub const TLSDESC_CACHE_LEN: usize = 2048;
/// Bitmask (`2047`) for fast open-addressed indexing into [`__LD_DINO_TLSDESC_CACHE`].
pub const TLSDESC_CACHE_MASK: usize = TLSDESC_CACHE_LEN - 1;
const TLSDESC_HASH_MUL: u64 = 0x9E37_79B9_7F4A_7C15;

/// Computes the primary hash index in `[0, TLSDESC_CACHE_LEN)` for `(tp, mod_id)`.
#[inline]
pub const fn tlsdesc_cache_hash(tp: u64, mod_id: u64) -> usize {
    (((tp >> 4).wrapping_mul(TLSDESC_HASH_MUL)) ^ mod_id) as usize & TLSDESC_CACHE_MASK
}

/// Single 32-byte lock-free cache entry published once (`ready: 0 -> 1` with Release).
#[repr(C, align(32))]
pub struct TlsDescCacheEntry {
    pub ready: AtomicU64,
    pub tp: AtomicU64,
    pub mod_id: AtomicU64,
    pub block_va: AtomicU64,
}

impl TlsDescCacheEntry {
    pub const fn new() -> Self {
        Self {
            ready: AtomicU64::new(0),
            tp: AtomicU64::new(0),
            mod_id: AtomicU64::new(0),
            block_va: AtomicU64::new(0),
        }
    }
}

/// Lock-free open-addressed per-thread dynamic TLS block cache (`64 KiB` in `.bss`).
#[repr(C, align(32))]
pub struct TlsDescCache {
    entries: [TlsDescCacheEntry; TLSDESC_CACHE_LEN],
    write_lock: AtomicBool,
}

impl Default for TlsDescCache {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsDescCache {
    pub const fn new() -> Self {
        const EMPTY: TlsDescCacheEntry = TlsDescCacheEntry::new();
        Self {
            entries: [EMPTY; TLSDESC_CACHE_LEN],
            write_lock: AtomicBool::new(false),
        }
    }

    /// Lock-free lookup of `(tp, mod_id)` returning `Some(block_va)` on hit.
    #[inline]
    pub fn lookup(&self, tp: u64, mod_id: u64) -> Option<u64> {
        if tp == 0 || mod_id == 0 {
            return None;
        }
        let start = tlsdesc_cache_hash(tp, mod_id);
        for probe in 0..TLSDESC_CACHE_LEN {
            let e = &self.entries[(start + probe) & TLSDESC_CACHE_MASK];
            if e.ready.load(Ordering::Acquire) == 0 {
                return None;
            }
            if e.tp.load(Ordering::Relaxed) == tp && e.mod_id.load(Ordering::Relaxed) == mod_id {
                return Some(e.block_va.load(Ordering::Relaxed));
            }
        }
        None
    }

    /// Publishes `(tp, mod_id) -> block_va` under a tiny dedicated leaf spinlock.
    pub fn insert(&self, tp: u64, mod_id: u64, block_va: u64) -> bool {
        if tp == 0 || mod_id == 0 || block_va == 0 {
            return false;
        }
        while self
            .write_lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let start = tlsdesc_cache_hash(tp, mod_id);
        let mut inserted = false;
        for probe in 0..TLSDESC_CACHE_LEN {
            let e = &self.entries[(start + probe) & TLSDESC_CACHE_MASK];
            if e.ready.load(Ordering::Relaxed) == 0 {
                e.tp.store(tp, Ordering::Relaxed);
                e.mod_id.store(mod_id, Ordering::Relaxed);
                e.block_va.store(block_va, Ordering::Relaxed);
                e.ready.store(1, Ordering::Release);
                inserted = true;
                break;
            }
            if e.tp.load(Ordering::Relaxed) == tp && e.mod_id.load(Ordering::Relaxed) == mod_id {
                inserted = true;
                break;
            }
        }
        self.write_lock.store(false, Ordering::Release);
        inserted
    }
}

/// Process-wide lock-free per-thread dynamic TLS cache probed directly by
/// AArch64 `__ld_dino_tlsdesc_dynamic` and `cabi_tlsdesc_dynamic_resolve`.
#[unsafe(no_mangle)]
pub static __LD_DINO_TLSDESC_CACHE: TlsDescCache = TlsDescCache::new();

pub(crate) static TLSDESC_STATIC_FN: AtomicU64 = AtomicU64::new(0);
pub(crate) static TLSDESC_DYNAMIC_FN: AtomicU64 = AtomicU64::new(0);

/// Registers the architecture-specific TLSDESC trampolines provided by `bin/ld_dino.rs`.
pub fn register_tlsdesc_trampolines(static_fn: u64, dynamic_fn: u64) {
    TLSDESC_STATIC_FN.store(static_fn, Ordering::Release);
    TLSDESC_DYNAMIC_FN.store(dynamic_fn, Ordering::Release);
}
