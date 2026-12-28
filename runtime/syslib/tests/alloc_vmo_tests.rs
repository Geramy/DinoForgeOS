use core::alloc::{GlobalAlloc, Layout};
use runtime_syslib::alloc_vmo::{FALLBACK_ARENA_SIZE, VmoAllocator};

#[test]
fn vmo_allocator_fallback_handles_alignment_reuse_and_coalescing() {
    let alloc = VmoAllocator::new_static_fallback();

    unsafe {
        // 1. Allocate blocks with various alignments (1, 8, 16, 64, 256, 4096)
        let layouts = [
            Layout::from_size_align(1, 1).unwrap(),
            Layout::from_size_align(24, 8).unwrap(),
            Layout::from_size_align(128, 64).unwrap(),
            Layout::from_size_align(512, 256).unwrap(),
            Layout::from_size_align(4096, 4096).unwrap(),
        ];
        let mut ptrs = [core::ptr::null_mut(); 5];
        for (i, &layout) in layouts.iter().enumerate() {
            let p = alloc.alloc(layout);
            assert!(!p.is_null(), "allocation {i} failed");
            assert_eq!(
                (p as usize) % layout.align(),
                0,
                "allocation {i} misaligned for align={}",
                layout.align()
            );
            // Write distinct byte pattern to ensure zero overlap
            core::ptr::write_bytes(p, (0xA0 + i) as u8, layout.size());
            ptrs[i] = p;
        }

        // Verify byte patterns survived all allocations intact
        for (i, &layout) in layouts.iter().enumerate() {
            let slice = core::slice::from_raw_parts(ptrs[i], layout.size());
            assert!(slice.iter().all(|&b| b == (0xA0 + i) as u8));
        }

        // 2. Deallocate in non-monotonic order to exercise bidirectional coalescing
        alloc.dealloc(ptrs[2], layouts[2]);
        alloc.dealloc(ptrs[0], layouts[0]);
        alloc.dealloc(ptrs[4], layouts[4]);
        alloc.dealloc(ptrs[1], layouts[1]);
        alloc.dealloc(ptrs[3], layouts[3]);

        // After freeing all blocks, the entire 64 KiB fallback arena must coalesce back into 1 block!
        let st = alloc.stats();
        assert!(st.fallback_seeded);
        assert_eq!(st.vmo_arenas, 0);
        assert_eq!(st.free_blocks, 1);
        assert_eq!(st.free_bytes, FALLBACK_ARENA_SIZE);

        // 3. Reallocate the entire 64 KiB arena in a single request (proving zero fragmentation)
        let full_layout = Layout::from_size_align(FALLBACK_ARENA_SIZE, 16).unwrap();
        let big = alloc.alloc(full_layout);
        assert!(!big.is_null());
        assert_eq!(alloc.stats().free_bytes, 0);

        // Requesting more than available cleanly returns null (OOM)
        let oom = alloc.alloc(Layout::from_size_align(32, 8).unwrap());
        assert!(oom.is_null());

        alloc.dealloc(big, full_layout);
        assert_eq!(alloc.stats().free_bytes, FALLBACK_ARENA_SIZE);
    }
}

#[test]
fn vmo_allocator_handles_many_small_alloc_dealloc_cycles() {
    let alloc = VmoAllocator::new_static_fallback();
    let layout = Layout::from_size_align(1024, 16).unwrap();

    unsafe {
        // 500 cycles of 1 KiB allocations > 64 KiB total proves free-list reuse works continuously
        for cycle in 0..500u32 {
            let p = alloc.alloc(layout);
            assert!(!p.is_null(), "failed on cycle {cycle}");
            core::ptr::write(p.cast::<u32>(), cycle);
            assert_eq!(core::ptr::read(p.cast::<u32>()), cycle);
            alloc.dealloc(p, layout);
        }
        let st = alloc.stats();
        assert_eq!(st.free_blocks, 1);
        assert_eq!(st.free_bytes, FALLBACK_ARENA_SIZE);
    }
}
