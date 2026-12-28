//! Integration tests for `dinoforge-loom-py` (VmoTensor, LoomAiRuntime, KernelCache, C FFI).

use dinoforge_loom_py::ffi::{
    DF_DTYPE_F32, DF_LOOM_ACCEL_ACTIVE, DF_LOOM_ACCEL_AMD_RDNA35, DF_LOOM_ACCEL_AMD_XDNA2_NPU,
    DF_LOOM_ACCEL_APPLE_M5_AGX, DF_LOOM_ACCEL_APPLE_M5_ANE, DF_LOOM_ACCEL_NVIDIA_MAXWELL_GM20B,
    DF_LOOM_ACCEL_QCOM_ADRENO8XX, DF_LOOM_ERR_NULL, DF_LOOM_OK, DfDmaDescriptor, DfLoomStats,
    df_loom_compile_cached, df_loom_dispatch_matmul, df_loom_dispatch_relu,
    df_loom_dispatch_softmax, df_loom_rt_create, df_loom_rt_destroy, df_loom_rt_set_accelerator,
    df_loom_rt_stats, df_loom_tensor_alloc, df_loom_tensor_data, df_loom_tensor_dma_desc,
    df_loom_tensor_free, df_loom_tensor_view,
};
use dinoforge_loom_py::{
    CommandBatch, CommandOp, CommandPacket, DMA_FLAG_COHERENT_UNIFIED, DType, LBIN_MAGIC,
    LBIN_VERSION, LoomAccelerator, LoomAiRuntime, MemoryPathKind, TensorError, VMO_ALIGN,
    VmoTensor, add_f32, bf16_to_f32, crc32c, f16_to_f32, f32_to_bf16, f32_to_f16, matmul_f32,
    mul_f32, relu_f32, softmax_f32,
};

#[test]
fn vmo_tensor_64_byte_alignment_across_dtypes_and_shapes() {
    let dtypes = [DType::F32, DType::F16, DType::Bf16, DType::I8, DType::U8];
    let shapes: &[&[usize]] = &[&[1], &[3, 7], &[17, 19], &[2, 3, 5, 7], &[0]];

    for &dtype in &dtypes {
        for &shape in shapes {
            let t = VmoTensor::new(shape, dtype, MemoryPathKind::ZeroCopyUnified)
                .expect("tensor alloc");
            assert!(t.is_aligned_64(), "base pointer must be 64-byte aligned");
            assert_eq!((t.as_raw_ptr() as usize) % VMO_ALIGN, 0);
            assert_eq!(t.dtype(), dtype);
            assert_eq!(t.shape(), shape);

            let dma = t.export_dma_descriptor();
            assert_eq!(dma.align_bytes, VMO_ALIGN as u32);
            assert_eq!(dma.path_kind, MemoryPathKind::ZeroCopyUnified as u32);
            assert_ne!(dma.flags & DMA_FLAG_COHERENT_UNIFIED, 0);
            assert_eq!(dma.byte_len, t.nbytes() as u64);
        }
    }
}

#[test]
fn zero_copy_views_slices_reshapes_and_transpose() {
    let data: Vec<f32> = (0..12).map(|v| v as f32).collect();
    let base = VmoTensor::from_f32_slice(&[3, 4], &data, MemoryPathKind::ZeroCopyUnified)
        .expect("base tensor");

    let view = base.view();
    assert!(base.shares_storage_with(&view));
    assert_eq!(base.as_raw_ptr(), view.as_raw_ptr());
    assert_eq!(base.vmo_id(), view.vmo_id());

    let reshaped = base.reshape(&[2, 2, 3]).expect("reshape");
    assert!(base.shares_storage_with(&reshaped));
    assert_eq!(reshaped.shape(), &[2, 2, 3]);
    assert_eq!(reshaped.strides(), &[6, 3, 1]);
    assert_eq!(reshaped.as_f32_slice().expect("slice"), data.as_slice());

    let sliced = base.slice_dim0(1, 3).expect("slice_dim0");
    assert!(base.shares_storage_with(&sliced));
    assert_eq!(sliced.shape(), &[2, 4]);
    assert_eq!(sliced.byte_offset(), 4 * 4);
    assert_eq!(
        sliced.as_f32_slice().expect("slice"),
        &[4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0]
    );
    let sliced_dma = sliced.export_dma_descriptor();
    assert_eq!(sliced_dma.vmo_id, base.vmo_id());
    assert_eq!(sliced_dma.byte_offset, 16);
    assert_eq!(sliced_dma.byte_len, 32);

    let transposed = base.transpose_2d().expect("transpose_2d");
    assert!(base.shares_storage_with(&transposed));
    assert_eq!(transposed.shape(), &[4, 3]);
    assert_eq!(transposed.strides(), &[1, 4]);
    assert!(!transposed.is_contiguous());
    assert_eq!(transposed.get_2d_f32(2, 1).expect("elem"), 6.0);

    // Mutating a shared VMO through safe Rust requires unique ownership.
    let mut base_mut = base;
    assert_eq!(
        base_mut.as_f32_slice_mut().unwrap_err(),
        TensorError::SharedViewImmutable
    );
}

#[test]
fn ieee_f16_and_bf16_conversions() {
    let samples = [0.0_f32, 1.0, -2.5, 3.5, 65504.0, -0.125];
    for &x in &samples {
        let h = f32_to_f16(x);
        let back = f16_to_f32(h);
        assert!(
            (back - x).abs() <= 1e-3 * x.abs().max(1.0),
            "f16 mismatch for {x}: got {back}"
        );

        let b = f32_to_bf16(x);
        let back_bf = bf16_to_f32(b);
        assert!(
            (back_bf - x).abs() <= 1e-2 * x.abs().max(1.0),
            "bf16 mismatch for {x}: got {back_bf}"
        );
    }
}

#[test]
fn kernel_cache_hits_misses_eviction_across_all_gpu_and_npu_targets() {
    let mut rt = LoomAiRuntime::with_cache_capacity(LoomAccelerator::AmdRdna35, 16);
    let all_targets = [
        LoomAccelerator::AmdRdna35,
        LoomAccelerator::AmdXdna2Npu,
        LoomAccelerator::AppleM5Agx,
        LoomAccelerator::AppleM5Ane,
        LoomAccelerator::QcomAdreno8xx,
        LoomAccelerator::QcomHexagonNpu,
        LoomAccelerator::NvidiaMaxwellGm20b,
        LoomAccelerator::CpuSimd,
    ];

    let kernel_src = "@loom.kernel fn attention_qkv(q: vmo<f16>, k: vmo<f16>, v: vmo<f16>) {}";
    let mut ids = Vec::new();

    for &target in &all_targets {
        let (id1, hit1) = rt
            .compile_cached_for(kernel_src, target)
            .expect("first compile");
        assert!(!hit1, "first compile for {:?} must miss", target);

        let (id2, hit2) = rt
            .compile_cached_for(kernel_src, target)
            .expect("second compile");
        assert!(hit2, "second compile for {:?} must hit cache", target);
        assert_eq!(id1, id2);

        let compiled = rt.get_cached_kernel(id1).expect("cached kernel metadata");
        assert_eq!(compiled.header.magic, LBIN_MAGIC);
        assert_eq!(compiled.header.version, LBIN_VERSION);
        assert_eq!(compiled.header.accelerator_id, target as u32);
        assert_eq!(compiled.header.crc32c, crc32c(&compiled.bytecode));
        ids.push(id1);
    }

    // All 8 ISA targets produce distinct compiled kernel entries.
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), all_targets.len());

    let stats = rt.stats();
    assert_eq!(stats.cache_misses, 8);
    assert_eq!(stats.cache_hits, 8);
    assert_eq!(stats.cached_kernels, 8);

    // Verify bounded LRU eviction.
    let mut small = LoomAiRuntime::with_cache_capacity(LoomAccelerator::AppleM5Ane, 2);
    let _ = small.compile_cached("fn k1() {}").unwrap();
    let _ = small.compile_cached("fn k2() {}").unwrap();
    let _ = small.compile_cached("fn k3() {}").unwrap();
    assert_eq!(small.cache().len(), 2);
    assert_eq!(small.cache().evictions(), 1);
}

#[test]
fn matmul_relu_softmax_and_elementwise_numerical_accuracy() {
    // A: [2, 3], B: [3, 2] -> Out: [2, 2]
    let a = VmoTensor::from_f32_slice(
        &[2, 3],
        &[1.0, 2.0, 3.0, -4.0, 5.0, -6.0],
        MemoryPathKind::ZeroCopyUnified,
    )
    .unwrap();
    let b = VmoTensor::from_f32_slice(
        &[3, 2],
        &[7.0, -8.0, 9.0, 10.0, -11.0, 12.0],
        MemoryPathKind::ZeroCopyUnified,
    )
    .unwrap();
    let mut mm = VmoTensor::new(&[2, 2], DType::F32, MemoryPathKind::ZeroCopyUnified).unwrap();
    matmul_f32(&a, &b, &mut mm).unwrap();
    // Row 0: [1*7 + 2*9 + 3*(-11), 1*(-8) + 2*10 + 3*12] = [-8, 48]
    // Row 1: [-4*7 + 5*9 + -6*(-11), -4*(-8) + 5*10 + -6*12] = [83, 10]
    assert_eq!(mm.as_f32_slice().unwrap(), &[-8.0, 48.0, 83.0, 10.0]);

    // Verify zero-copy transposed B also computes accurately without copying.
    let b_t_src = VmoTensor::from_f32_slice(
        &[2, 3],
        &[7.0, 9.0, -11.0, -8.0, 10.0, 12.0],
        MemoryPathKind::ZeroCopyUnified,
    )
    .unwrap();
    let b_t = b_t_src.transpose_2d().unwrap();
    let mut mm_t = VmoTensor::new(&[2, 2], DType::F32, MemoryPathKind::ZeroCopyUnified).unwrap();
    matmul_f32(&a, &b_t, &mut mm_t).unwrap();
    assert_eq!(mm_t.as_f32_slice().unwrap(), &[-8.0, 48.0, 83.0, 10.0]);

    // ReLU on mm
    let mut relu_out =
        VmoTensor::new(&[2, 2], DType::F32, MemoryPathKind::ZeroCopyUnified).unwrap();
    relu_f32(&mm, &mut relu_out).unwrap();
    assert_eq!(relu_out.as_f32_slice().unwrap(), &[0.0, 48.0, 83.0, 10.0]);

    // Elementwise add & mul
    let mut sum = VmoTensor::new(&[2, 2], DType::F32, MemoryPathKind::ZeroCopyUnified).unwrap();
    let mut prod = VmoTensor::new(&[2, 2], DType::F32, MemoryPathKind::ZeroCopyUnified).unwrap();
    add_f32(&mm, &relu_out, &mut sum).unwrap();
    mul_f32(&mm, &relu_out, &mut prod).unwrap();
    assert_eq!(sum.as_f32_slice().unwrap(), &[-8.0, 96.0, 166.0, 20.0]);
    assert_eq!(prod.as_f32_slice().unwrap(), &[0.0, 2304.0, 6889.0, 100.0]);

    // Numerically stable Softmax with large logits
    let logits = VmoTensor::from_f32_slice(
        &[2, 3],
        &[1000.0, 1001.0, 1002.0, 0.0, 0.0, 0.0],
        MemoryPathKind::ZeroCopyUnified,
    )
    .unwrap();
    let mut probs = VmoTensor::new(&[2, 3], DType::F32, MemoryPathKind::ZeroCopyUnified).unwrap();
    softmax_f32(&logits, &mut probs).unwrap();
    let p = probs.as_f32_slice().unwrap();

    let row0_sum = p[0] + p[1] + p[2];
    let row1_sum = p[3] + p[4] + p[5];
    assert!((row0_sum - 1.0).abs() < 1e-5, "row0_sum={row0_sum}");
    assert!((row1_sum - 1.0).abs() < 1e-5, "row1_sum={row1_sum}");
    assert!((p[0] - 0.090_030_57).abs() < 1e-4, "p[0]={}", p[0]);
    assert!((p[1] - 0.244_728_48).abs() < 1e-4, "p[1]={}", p[1]);
    assert!((p[2] - 0.665_240_94).abs() < 1e-4, "p[2]={}", p[2]);
    assert!((p[3] - (1.0 / 3.0)).abs() < 1e-5);
}

#[test]
fn async_command_batch_submission_and_runtime_dispatch() {
    let mut rt = LoomAiRuntime::new(LoomAccelerator::AppleM5Agx);
    let a = rt.alloc_tensor(&[2, 2], DType::F32).unwrap();
    let mut b = rt.alloc_tensor(&[2, 2], DType::F32).unwrap();
    b.as_f32_slice_mut()
        .unwrap()
        .copy_from_slice(&[1.0, 0.0, 0.0, 1.0]);
    let mut out = rt.alloc_tensor(&[2, 2], DType::F32).unwrap();

    let r1 = rt.dispatch_matmul(&a, &b, &mut out).unwrap();
    assert_eq!(r1.fence_value, 1);
    let r2 = rt.dispatch_matmul(&a, &b, &mut out).unwrap();
    assert_eq!(r2.fence_value, 2);
    assert_eq!(r1.kernel_id, r2.kernel_id); // Second dispatch hits kernel cache!

    // Submit a custom multi-packet command batch.
    let (kid, _) = rt
        .compile_cached("@loom.kernel fn fused_layernorm() {}")
        .unwrap();
    let desc = out.export_dma_descriptor();
    let mut batch = CommandBatch::new();
    for _ in 0..3 {
        batch.push(CommandPacket {
            packet_magic: rt.accelerator().isa_opcode_magic(),
            accelerator_id: rt.accelerator() as u32,
            op: CommandOp::CustomKernel as u32,
            input_count: 1,
            kernel_id: kid,
            grid_dims: [4, 1, 1],
            _pad: 0,
            inputs: [desc, desc],
            output: desc,
        });
    }
    let r3 = rt.submit_batch(&batch).unwrap();
    assert_eq!(r3.packet_count, 3);
    assert_eq!(r3.fence_value, 3);

    let stats = rt.stats();
    assert_eq!(stats.dispatches, 5);
    assert_eq!(stats.batches_submitted, 3);
    assert_eq!(stats.cache_hits, 1);
    assert!(stats.zero_copy_bytes >= 3 * 16);
}

#[test]
fn c_ffi_round_trip_and_error_handling() {
    unsafe {
        // Null / invalid checks
        assert!(df_loom_rt_create(999).is_null());
        assert_eq!(
            df_loom_rt_stats(core::ptr::null(), core::ptr::null_mut()),
            DF_LOOM_ERR_NULL
        );

        let rt = df_loom_rt_create(DF_LOOM_ACCEL_AMD_RDNA35);
        assert!(!rt.is_null());

        let shape_a = [2usize, 3usize];
        let shape_b = [3usize, 2usize];
        let shape_out = [2usize, 2usize];

        let ta = df_loom_tensor_alloc(rt, shape_a.as_ptr(), shape_a.len(), DF_DTYPE_F32);
        let tb = df_loom_tensor_alloc(rt, shape_b.as_ptr(), shape_b.len(), DF_DTYPE_F32);
        let tout = df_loom_tensor_alloc(rt, shape_out.as_ptr(), shape_out.len(), DF_DTYPE_F32);
        let trelu = df_loom_tensor_alloc(rt, shape_out.as_ptr(), shape_out.len(), DF_DTYPE_F32);
        let tsoft = df_loom_tensor_alloc(rt, shape_out.as_ptr(), shape_out.len(), DF_DTYPE_F32);
        assert!(!ta.is_null() && !tb.is_null() && !tout.is_null());

        let mut bytes_a = 0usize;
        let ptr_a = df_loom_tensor_data(ta, &mut bytes_a) as *mut f32;
        assert_eq!(bytes_a, 24);
        assert_eq!((ptr_a as usize) % VMO_ALIGN, 0);
        let vals_a = [1.0_f32, -2.0, 3.0, 4.0, 5.0, -6.0];
        core::ptr::copy_nonoverlapping(vals_a.as_ptr(), ptr_a, vals_a.len());

        let ptr_b = df_loom_tensor_data(tb, core::ptr::null_mut()) as *mut f32;
        let vals_b = [2.0_f32, -1.0, 0.0, 3.0, 4.0, 5.0];
        core::ptr::copy_nonoverlapping(vals_b.as_ptr(), ptr_b, vals_b.len());

        // Zero-copy view check
        let view_a = df_loom_tensor_view(ta);
        assert!(!view_a.is_null());
        assert_eq!(
            df_loom_tensor_data(view_a, core::ptr::null_mut()),
            ptr_a as *mut core::ffi::c_void
        );
        let mut dma = DfDmaDescriptor {
            vmo_id: 0,
            phys_or_va_addr: 0,
            byte_offset: 0,
            byte_len: 0,
            align_bytes: 0,
            path_kind: 0,
            flags: 0,
            _reserved: 0,
        };
        assert_eq!(df_loom_tensor_dma_desc(ta, &mut dma), DF_LOOM_OK);
        assert_eq!(dma.align_bytes, 64);
        assert_eq!(dma.path_kind, MemoryPathKind::ZeroCopyUnified as u32);
        df_loom_tensor_free(view_a);

        // Compile cached kernel across AMD XDNA 2 NPU, Apple ANE, Adreno, Maxwell
        let src = b"@loom.kernel fn gemm_int8(w: vmo<i8>, x: vmo<i8>) {}";
        for accel in [
            DF_LOOM_ACCEL_AMD_XDNA2_NPU,
            DF_LOOM_ACCEL_APPLE_M5_ANE,
            DF_LOOM_ACCEL_QCOM_ADRENO8XX,
            DF_LOOM_ACCEL_NVIDIA_MAXWELL_GM20B,
        ] {
            let mut k1 = 0u64;
            let mut hit1 = 99u32;
            assert_eq!(
                df_loom_compile_cached(rt, src.as_ptr(), src.len(), accel, &mut k1, &mut hit1),
                DF_LOOM_OK
            );
            assert_eq!(hit1, 0);

            let mut k2 = 0u64;
            let mut hit2 = 99u32;
            assert_eq!(
                df_loom_compile_cached(rt, src.as_ptr(), src.len(), accel, &mut k2, &mut hit2),
                DF_LOOM_OK
            );
            assert_eq!(hit2, 1);
            assert_eq!(k1, k2);
        }

        // Switch active accelerator & compile with DF_LOOM_ACCEL_ACTIVE
        assert_eq!(
            df_loom_rt_set_accelerator(rt, DF_LOOM_ACCEL_APPLE_M5_AGX),
            DF_LOOM_OK
        );
        let mut active_k = 0u64;
        let mut active_hit = 0u32;
        assert_eq!(
            df_loom_compile_cached(
                rt,
                src.as_ptr(),
                src.len(),
                DF_LOOM_ACCEL_ACTIVE,
                &mut active_k,
                &mut active_hit
            ),
            DF_LOOM_OK
        );
        assert_eq!(active_hit, 0);

        // Dispatch matmul, relu, softmax
        let mut f1 = 0u64;
        let mut f2 = 0u64;
        let mut f3 = 0u64;
        assert_eq!(df_loom_dispatch_matmul(rt, ta, tb, tout, &mut f1), DF_LOOM_OK);
        assert_eq!(df_loom_dispatch_relu(rt, tout, trelu, &mut f2), DF_LOOM_OK);
        assert_eq!(
            df_loom_dispatch_softmax(rt, trelu, tsoft, &mut f3),
            DF_LOOM_OK
        );
        assert!(f1 < f2 && f2 < f3);

        // Verify numerical outputs
        // Row 0: [1*2 + -2*0 + 3*4, 1*-1 + -2*3 + 3*5] = [14, 8]
        // Row 1: [4*2 + 5*0 + -6*4, 4*-1 + 5*3 + -6*5] = [-16, -19]
        let out_ptr = df_loom_tensor_data(tout, core::ptr::null_mut()) as *const f32;
        let out_slice = core::slice::from_raw_parts(out_ptr, 4);
        assert_eq!(out_slice, &[14.0, 8.0, -16.0, -19.0]);

        let relu_ptr = df_loom_tensor_data(trelu, core::ptr::null_mut()) as *const f32;
        let relu_slice = core::slice::from_raw_parts(relu_ptr, 4);
        assert_eq!(relu_slice, &[14.0, 8.0, 0.0, 0.0]);

        let soft_ptr = df_loom_tensor_data(tsoft, core::ptr::null_mut()) as *const f32;
        let soft_slice = core::slice::from_raw_parts(soft_ptr, 4);
        assert!((soft_slice[2] - 0.5).abs() < 1e-5);
        assert!((soft_slice[3] - 0.5).abs() < 1e-5);

        let mut stats = DfLoomStats::default();
        assert_eq!(df_loom_rt_stats(rt, &mut stats), DF_LOOM_OK);
        assert_eq!(stats.dispatches, 3);
        assert_eq!(stats.cache_hits, 4);
        assert!(stats.zero_copy_bytes > 0);
        assert_eq!(stats.active_accelerator, DF_LOOM_ACCEL_APPLE_M5_AGX);

        df_loom_tensor_free(tsoft);
        df_loom_tensor_free(trelu);
        df_loom_tensor_free(tout);
        df_loom_tensor_free(tb);
        df_loom_tensor_free(ta);
        df_loom_rt_destroy(rt);
    }
}
