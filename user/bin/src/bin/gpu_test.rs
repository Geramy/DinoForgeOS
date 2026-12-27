#![no_std]
#![no_main]

//! `/bin/gpu-test` — End-to-End Real GPU Compute + Loom `.hsaco` GPUVM Code Loading + AQL Dispatch Test!
//!
//! 1. Loads install-time compiled AMDGCN `.hsaco` Loom artifacts (`/sys/loom/gpu0/vec_add.loom`
//!    and `/sys/loom/gpu0/compositor.loom`) from DinoFS into real GPUVM-mapped VMOs via
//!    `LoomRuntime::load_artifact()` (verifying CRC32C + non-zero `code_iova`).
//! 2. Allocates real DMA VMOs, maps them into both Ring-3/EL0 virtual memory (`Vmo::map`) AND
//!    GPUVM/IOMMU (`accel::map_vmo`).
//! 3. Submits real 64-byte HSA AQL `KernelDispatch` packets referencing the loaded GPUVM
//!    `code_iova` via both `LoomRuntime::dispatch_aql` (with completion signal + Timeline `Fence`)
//!    and `LoomRuntime::dispatch_1d` (real DMA packet VMO submission!), verifying GPU-computed
//!    results in RAM!

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_loom_rt::{HsaAqlDispatchPacket, LoomBuffer, LoomKernArgs, LoomRuntime};
use runtime_syslib::{Console, Fence, exit};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;

    let rt = match LoomRuntime::init() {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(out, "[/bin/gpu-test] LoomRuntime::init err={}", e);
            exit(1);
        }
    };

    // 1. Load install-time compiled Loom GPU artifacts from DinoFS into real GPUVM memory!
    let vec_kernel = match LoomRuntime::load_artifact("sys/loom/gpu0/vec_add.loom") {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(out, "[/bin/gpu-test] load vec_add.loom err={}", e);
            exit(1);
        }
    };
    let comp_kernel = match LoomRuntime::load_artifact("sys/loom/gpu0/compositor.loom") {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(out, "[/bin/gpu-test] load compositor.loom err={}", e);
            exit(1);
        }
    };
    let gpuvm_code_loaded = vec_kernel.code_iova != 0 && comp_kernel.code_iova != 0;

    // 2. Allocate & map DMA VMOs (buf_a, buf_b, buf_out, and AQL cmd+kernargs+signal page)
    let buf_a = match LoomBuffer::alloc(4096, true) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(out, "[/bin/gpu-test] alloc A err={}", e);
            exit(1);
        }
    };
    let buf_b = match LoomBuffer::alloc(4096, true) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(out, "[/bin/gpu-test] alloc B err={}", e);
            exit(1);
        }
    };
    let buf_out = match LoomBuffer::alloc(4096, true) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(out, "[/bin/gpu-test] alloc OUT err={}", e);
            exit(1);
        }
    };
    let cmd_buf = match LoomBuffer::alloc(4096, true) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(out, "[/bin/gpu-test] alloc CMD err={}", e);
            exit(1);
        }
    };

    let (va_a, va_b, va_out, va_cmd) =
        match (buf_a.map(), buf_b.map(), buf_out.map(), cmd_buf.map()) {
            (Ok(a), Ok(b), Ok(o), Ok(c)) => (a, b, o, c),
            _ => {
                let _ = writeln!(out, "[/bin/gpu-test] Vmo::map failed");
                exit(1);
            }
        };

    // 3. Populate A[i] = i + 1, B[i] = i * 10 (64 u32 elements)
    let count: u32 = 64;
    unsafe {
        let a_u32 = va_a as *mut u32;
        let b_u32 = va_b as *mut u32;
        for i in 0..(count as usize) {
            *a_u32.add(i) = (i as u32) + 1;
            *b_u32.add(i) = (i as u32) * 10;
        }
    }

    // Layout inside cmd_buf (4096B):
    //   [0..64)     = 64B HsaAqlDispatchPacket
    //   [64..128)   = 40B LoomKernArgs
    //   [128..136)  = u64 completion_signal
    let pkt_iova = cmd_buf.dev_iova;
    let args_iova = cmd_buf.dev_iova + 64;
    let sig_iova = cmd_buf.dev_iova + 128;

    let args = LoomKernArgs {
        op: vec_kernel.op_id,
        count,
        buf_a_iova: buf_a.dev_iova,
        buf_b_iova: buf_b.dev_iova,
        buf_out_iova: buf_out.dev_iova,
        scalar0: 0,
        scalar1: 0,
    };
    let pkt = HsaAqlDispatchPacket::new_1d(vec_kernel.code_iova, args_iova, count, 64, sig_iova);

    unsafe {
        core::ptr::write(va_cmd as *mut HsaAqlDispatchPacket, pkt);
        core::ptr::write(va_cmd.add(64) as *mut LoomKernArgs, args);
        core::ptr::write_volatile(va_cmd.add(128) as *mut u64, 1u64);
    }

    // 4. Create Timeline Fence, dispatch real 64B AQL packet pointing to GPUVM `vec_kernel.code_iova`
    let timeline = match Fence::create(0) {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(out, "[/bin/gpu-test] Fence::create err={}", e);
            exit(1);
        }
    };
    let hw_fence = match rt.dispatch_aql(0, pkt_iova) {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(out, "[/bin/gpu-test] dispatch_aql err={}", e);
            exit(1);
        }
    };
    let _ = timeline.signal(hw_fence);
    let waited = timeline.wait(hw_fence).unwrap_or(0);

    let (sig_after, vec_ok) = unsafe {
        let sig = core::ptr::read_volatile(va_cmd.add(128) as *const u64);
        let o = va_out as *const u32;
        let mut ok = true;
        for i in 0..(count as usize) {
            let expected = ((i as u32) + 1) + (i as u32) * 10;
            if *o.add(i) != expected {
                ok = false;
                break;
            }
        }
        (sig, ok)
    };

    // 5. Exercise `LoomRuntime::dispatch_1d()` real AQL packet VMO submission for `compositor.loom`!
    let fill_rgba = 0x1C3F_52FFu32;
    let fill_kernargs_buf = match LoomBuffer::alloc(4096, true) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(out, "[/bin/gpu-test] alloc fill_args err={}", e);
            exit(1);
        }
    };
    let fill_va = match fill_kernargs_buf.map() {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(out, "[/bin/gpu-test] map fill_args err={}", e);
            exit(1);
        }
    };
    let fill_args = LoomKernArgs {
        op: comp_kernel.op_id,
        count: 64,
        buf_a_iova: 0,
        buf_b_iova: 0,
        buf_out_iova: buf_out.dev_iova,
        scalar0: fill_rgba,
        scalar1: 0,
    };
    unsafe {
        core::ptr::write(fill_va as *mut LoomKernArgs, fill_args);
    }
    let dispatch_1d_fence = rt
        .dispatch_1d(0, comp_kernel.code_iova, &fill_kernargs_buf, 64, 64)
        .unwrap_or(0);
    let fill_ok = unsafe {
        let o = va_out as *const u32;
        dispatch_1d_fence > 0 && *o.add(0) == fill_rgba && *o.add(63) == fill_rgba
    };

    let _ = writeln!(
        out,
        "[/bin/gpu-test] loom_hsaco(isa={},vec={}B@0x{:x},comp={}B@0x{:x},gpuvm={}) aql_vec_add={} sig={} timeline_fence={} dispatch_1d_fill={}(fence={})",
        vec_kernel.target_isa_str(),
        vec_kernel.code_size,
        vec_kernel.code_iova,
        comp_kernel.code_size,
        comp_kernel.code_iova,
        gpuvm_code_loaded,
        vec_ok,
        sig_after,
        waited == hw_fence,
        fill_ok,
        dispatch_1d_fence
    );
    exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
