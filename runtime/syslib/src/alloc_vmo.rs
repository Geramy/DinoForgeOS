//! Ring-3 / EL0 VMO-Backed Global Allocator (`VmoAllocator`) for DinoForgeOS.
//!
//! Pure `#![no_std]`, spin-guarded, address-sorted free-list allocator with immediate
//! bidirectional coalescing and arbitrary power-of-2 alignment support. Grows dynamically
//! in 64 KiB capability-backed `Vmo::create` + `Vmo::map` arenas on demand, with a 64 KiB
//! `.bss` static fallback arena for deterministic testing or VMO-exhausted recovery.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::proc::Vmo;

/// Default VMO growth granularity (64 KiB per on-demand VMO arena).
pub const VMO_ARENA_SIZE: usize = 64 * 1024;
/// Size of the built-in static `.bss` fallback arena (64 KiB).
pub const FALLBACK_ARENA_SIZE: usize = 64 * 1024;

#[repr(C, align(16))]
struct FreeNode {
    size: usize,
    next: *mut FreeNode,
}

const MIN_BLOCK: usize = core::mem::size_of::<FreeNode>();
const _: () = assert!(MIN_BLOCK == 16);
const _: () = assert!(MIN_BLOCK.is_power_of_two());

#[repr(C, align(16))]
struct FallbackArena([u8; FALLBACK_ARENA_SIZE]);

/// Runtime diagnostics snapshot returned by [`VmoAllocator::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmoAllocStats {
    pub vmo_arenas: usize,
    pub vmo_bytes: usize,
    pub fallback_seeded: bool,
    pub free_blocks: usize,
    pub free_bytes: usize,
}

struct AllocInner {
    head: *mut FreeNode,
    use_vmo: bool,
    fallback_seeded: bool,
    vmo_arenas: usize,
    vmo_bytes: usize,
}

impl AllocInner {
    const fn new(use_vmo: bool) -> Self {
        Self {
            head: ptr::null_mut(),
            use_vmo,
            fallback_seeded: false,
            vmo_arenas: 0,
            vmo_bytes: 0,
        }
    }

    /// Inserts `[base, base + len)` into the address-sorted free list and coalesces
    /// any immediately adjacent free blocks.
    unsafe fn insert_free_region(&mut self, base: *mut u8, len: usize) {
        let addr = base as usize;
        let Some(aligned) = align_up(addr, MIN_BLOCK) else {
            return;
        };
        let pad = aligned - addr;
        if len <= pad {
            return;
        }
        let usable = (len - pad) & !(MIN_BLOCK - 1);
        if usable < MIN_BLOCK {
            return;
        }

        let new_node = unsafe { base.add(pad) }.cast::<FreeNode>();
        let new_addr = new_node as usize;

        let mut prev: *mut FreeNode = ptr::null_mut();
        let mut curr: *mut FreeNode = self.head;
        while !curr.is_null() && (curr as usize) < new_addr {
            prev = curr;
            curr = unsafe { (*curr).next };
        }

        unsafe {
            new_node.write(FreeNode {
                size: usable,
                next: curr,
            });
        }

        if prev.is_null() {
            self.head = new_node;
        } else {
            unsafe {
                (*prev).next = new_node;
            }
        }

        // Coalesce forward with `curr` if contiguous.
        if !curr.is_null() && new_addr.checked_add(unsafe { (*new_node).size }) == Some(curr as usize)
        {
            unsafe {
                (*new_node).size += (*curr).size;
                (*new_node).next = (*curr).next;
            }
        }

        // Coalesce backward with `prev` if contiguous.
        if !prev.is_null()
            && (prev as usize).checked_add(unsafe { (*prev).size }) == Some(new_addr)
        {
            unsafe {
                (*prev).size += (*new_node).size;
                (*prev).next = (*new_node).next;
            }
        }
    }

    /// First-fit search supporting arbitrary power-of-2 alignments without wasting splinters.
    unsafe fn try_alloc(&mut self, alloc_size: usize, align: usize) -> *mut u8 {
        let mut prev_link: *mut *mut FreeNode = &mut self.head;
        while !unsafe { *prev_link }.is_null() {
            let node = unsafe { *prev_link };
            let node_addr = node as usize;
            let node_size = unsafe { (*node).size };
            let node_end = node_addr + node_size;

            let Some(aligned_start) = align_up(node_addr, align) else {
                prev_link = unsafe { &mut (*node).next };
                continue;
            };
            let Some(alloc_end) = aligned_start.checked_add(alloc_size) else {
                prev_link = unsafe { &mut (*node).next };
                continue;
            };

            if alloc_end <= node_end {
                let next_node = unsafe { (*node).next };
                let front_size = aligned_start - node_addr;
                let back_size = node_end - alloc_end;

                // Both `front_size` and `back_size` are exact multiples of `MIN_BLOCK`.
                let after_alloc = if back_size >= MIN_BLOCK {
                    let back_ptr = unsafe { node.cast::<u8>().add(alloc_end - node_addr) }
                        .cast::<FreeNode>();
                    unsafe {
                        back_ptr.write(FreeNode {
                            size: back_size,
                            next: next_node,
                        });
                    }
                    back_ptr
                } else {
                    next_node
                };

                if front_size >= MIN_BLOCK {
                    unsafe {
                        (*node).size = front_size;
                        (*node).next = after_alloc;
                    }
                } else {
                    unsafe {
                        *prev_link = after_alloc;
                    }
                }

                return unsafe { node.cast::<u8>().add(front_size) };
            }

            prev_link = unsafe { &mut (*node).next };
        }
        ptr::null_mut()
    }
}

/// Capability-backed Ring-3 `GlobalAlloc` backed by on-demand 64 KiB `Vmo` arenas
/// (`Vmo::create` + `Vmo::map`) with a 64 KiB static fallback arena.
pub struct VmoAllocator {
    lock: AtomicBool,
    inner: UnsafeCell<AllocInner>,
    fallback: UnsafeCell<FallbackArena>,
}

// SAFETY: All interior mutable state is strictly serialized by `self.lock`.
unsafe impl Sync for VmoAllocator {}

struct SpinGuard<'a>(&'a AtomicBool);

impl Drop for SpinGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl VmoAllocator {
    /// Creates a Ring-3 VMO-backed global allocator (grows via `Vmo::create` + `Vmo::map`,
    /// falling back to the 64 KiB static arena if VMO syscalls are unavailable).
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(AllocInner::new(true)),
            fallback: UnsafeCell::new(FallbackArena([0u8; FALLBACK_ARENA_SIZE])),
        }
    }

    /// Creates a deterministic allocator backed strictly by the 64 KiB static fallback arena
    /// without issuing kernel VMO syscalls (ideal for host unit testing).
    pub const fn new_static_fallback() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(AllocInner::new(false)),
            fallback: UnsafeCell::new(FallbackArena([0u8; FALLBACK_ARENA_SIZE])),
        }
    }

    #[inline]
    fn acquire(&self) -> SpinGuard<'_> {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        SpinGuard(&self.lock)
    }

    /// Returns a snapshot of VMO arena growth and free-list state.
    pub fn stats(&self) -> VmoAllocStats {
        let _guard = self.acquire();
        let inner = unsafe { &*self.inner.get() };
        let mut free_blocks = 0usize;
        let mut free_bytes = 0usize;
        let mut curr = inner.head;
        while !curr.is_null() {
            free_blocks += 1;
            free_bytes += unsafe { (*curr).size };
            curr = unsafe { (*curr).next };
        }
        VmoAllocStats {
            vmo_arenas: inner.vmo_arenas,
            vmo_bytes: inner.vmo_bytes,
            fallback_seeded: inner.fallback_seeded,
            free_blocks,
            free_bytes,
        }
    }
}

impl Default for VmoAllocator {
    fn default() -> Self {
        Self::new()
    }
}

unsafe impl GlobalAlloc for VmoAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return ptr::without_provenance_mut(layout.align());
        }

        let align = layout.align().max(MIN_BLOCK);
        let Some(alloc_size) = align_up(layout.size().max(MIN_BLOCK), MIN_BLOCK) else {
            return ptr::null_mut();
        };

        let _guard = self.acquire();
        let inner = unsafe { &mut *self.inner.get() };

        let ptr = unsafe { inner.try_alloc(alloc_size, align) };
        if !ptr.is_null() {
            return ptr;
        }

        // 1. Try growing on demand with a new 64 KiB-multiple VMO arena via `Vmo::create` + `Vmo::map`.
        if inner.use_vmo {
            let min_needed = alloc_size.saturating_add(align.saturating_sub(MIN_BLOCK));
            if let Some(arena_size) = align_up(min_needed.max(VMO_ARENA_SIZE), VMO_ARENA_SIZE)
                && let Ok(vmo) = Vmo::create(arena_size as u64)
                && let Ok(mapped) = vmo.map()
                && !mapped.is_null()
            {
                // Persist VMO mapping for the lifetime of the arena.
                core::mem::forget(vmo);
                inner.vmo_arenas += 1;
                inner.vmo_bytes += arena_size;
                unsafe { inner.insert_free_region(mapped, arena_size) };
                let p = unsafe { inner.try_alloc(alloc_size, align) };
                if !p.is_null() {
                    return p;
                }
            }
        }

        // 2. Fallback to the built-in 64 KiB static arena if not yet seeded.
        if !inner.fallback_seeded {
            inner.fallback_seeded = true;
            let fb_ptr = unsafe { (*self.fallback.get()).0.as_mut_ptr() };
            unsafe { inner.insert_free_region(fb_ptr, FALLBACK_ARENA_SIZE) };
            return unsafe { inner.try_alloc(alloc_size, align) };
        }

        ptr::null_mut()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }
        let Some(alloc_size) = align_up(layout.size().max(MIN_BLOCK), MIN_BLOCK) else {
            return;
        };

        let _guard = self.acquire();
        let inner = unsafe { &mut *self.inner.get() };
        unsafe { inner.insert_free_region(ptr, alloc_size) };
    }
}

#[inline]
const fn align_up(val: usize, align: usize) -> Option<usize> {
    let mask = align - 1;
    match val.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}
