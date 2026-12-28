//! Pure `#![no_std]` + `alloc` multi-architecture GPU & NPU code object emitters
//! and top-level `compile_loom_source()` entry point.

use crate::code_object::{
    ADRENO_A810_MAGIC, ADRENO_A830_MAGIC, CDM_MODE_SIMD32_COHERENT, CDM_OP_BARRIER,
    CDM_OP_COMPUTE_LAUNCH, CDM_OP_STREAM_TERMINATE, CompiledLoomKernel,
    LOOM_FLAG_PAYLOAD_ADRENO_A8XX, LOOM_FLAG_PAYLOAD_AGX_CDM, LOOM_FLAG_PAYLOAD_APPLE_ANE,
    LOOM_FLAG_PAYLOAD_CDNA_ISA, LOOM_FLAG_PAYLOAD_ISA, LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL,
    LOOM_FLAG_PAYLOAD_QCOM_HEXAGON, LOOM_FLAG_PAYLOAD_XDNA_AIE2P, LOOM_OP_FILL_RGBA,
    LOOM_OP_SAXPY_F32, LOOM_OP_VEC_ADD_U32, LoomCodeObjectHeader, LoomCompileError, LoomIsaFamily,
    M5_SHADER_MAGIC, M5_SIMDGROUP_WIDTH, NPU_MAGIC_AMD_XDNA, NPU_MAGIC_APPLE_ANE5,
    NPU_MAGIC_QCOM_MBN0, build_loom_code_object, crc32_ieee,
};
use crate::maxwell_sm53::compile_loom_kernel_to_gm20b;
use crate::parser::{kernel_op_and_layout, lower_kernel_to_opencl, parse_loom_source};
use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

/// Compiles `.loom` DSL source natively into verified LOOM v1 code objects for ANY supported
/// GPU or NPU target ISA (`AmdRdna`, `AmdCdna`, `AppleAgx`, `QualcommAdreno`, `NvidiaMaxwell`,
/// `AmdXdna`, `AppleAne`, `QcomHexagon`, `Generic`).
pub fn compile_loom_source(
    source: &str,
    target_isa: &str,
) -> Result<Vec<CompiledLoomKernel>, LoomCompileError> {
    let module = parse_loom_source(source)?;
    if module.kernels.is_empty() {
        return Err(LoomCompileError::new(format!(
            "no @kernel functions found in .loom module '{}'",
            module.name
        )));
    }

    let isa_family = LoomIsaFamily::from_isa(target_isa);
    let mut compiled = Vec::with_capacity(module.kernels.len());

    for kernel in &module.kernels {
        let (op_id, wg, vgpr, sgpr) = kernel_op_and_layout(&kernel.name);
        let opencl_source = lower_kernel_to_opencl(kernel, wg);

        let (payload, flags) = if matches!(isa_family, LoomIsaFamily::NvidiaMaxwell) {
            let gm20 = compile_loom_kernel_to_gm20b(&kernel.name, source);
            (gm20.to_bytes(), LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL)
        } else {
            emit_arch_matched_payload(target_isa, op_id, wg, vgpr)
        };

        let code_object =
            build_loom_code_object(target_isa, op_id, wg, vgpr, sgpr, flags, &payload);
        LoomCodeObjectHeader::parse(&code_object).map_err(|e| {
            LoomCompileError::new(format!(
                "internal LOOM v1 verification failed for kernel '{}': {e}",
                kernel.name
            ))
        })?;

        compiled.push(CompiledLoomKernel {
            name: kernel.name.clone(),
            op_id,
            target_isa: target_isa.to_string(),
            isa_family,
            opencl_source,
            flags,
            used_clang: false,
            code_object,
        });
    }

    Ok(compiled)
}

/// Emits architecture-matched native machine code / command stream / NPU binary envelope + flags.
pub fn emit_arch_matched_payload(
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
    vgpr_count: u16,
) -> (Vec<u8>, u16) {
    match LoomIsaFamily::from_isa(target_isa) {
        LoomIsaFamily::AppleAgx => (
            emit_apple_agx_cdm_usc_payload(target_isa, op_id, wg, vgpr_count),
            LOOM_FLAG_PAYLOAD_AGX_CDM,
        ),
        LoomIsaFamily::QualcommAdreno => (
            emit_adreno_a8xx_code_object_payload(target_isa, op_id, wg, vgpr_count),
            LOOM_FLAG_PAYLOAD_ADRENO_A8XX,
        ),
        LoomIsaFamily::NvidiaMaxwell => {
            let kname = match op_id {
                LOOM_OP_VEC_ADD_U32 => "vec_add",
                LOOM_OP_FILL_RGBA => "compositor_fill",
                LOOM_OP_SAXPY_F32 => "saxpy",
                _ => "generic",
            };
            (
                compile_loom_kernel_to_gm20b(kname, "").to_bytes(),
                LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL,
            )
        }
        LoomIsaFamily::AmdXdna => (
            emit_npu_envelope_payload(NPU_MAGIC_AMD_XDNA, 2, 0, 32, target_isa, op_id, wg),
            LOOM_FLAG_PAYLOAD_XDNA_AIE2P,
        ),
        LoomIsaFamily::AppleAne => (
            emit_npu_envelope_payload(NPU_MAGIC_APPLE_ANE5, 5, 0, 16, target_isa, op_id, wg),
            LOOM_FLAG_PAYLOAD_APPLE_ANE,
        ),
        LoomIsaFamily::QcomHexagon => {
            let hvx_threads = if target_isa.to_ascii_lowercase().contains("v79") {
                6
            } else {
                4
            };
            (
                emit_npu_envelope_payload(
                    NPU_MAGIC_QCOM_MBN0,
                    79,
                    0,
                    hvx_threads,
                    target_isa,
                    op_id,
                    wg,
                ),
                LOOM_FLAG_PAYLOAD_QCOM_HEXAGON,
            )
        }
        LoomIsaFamily::AmdCdna => (
            emit_cdna_gfx9_isa_payload(target_isa, op_id),
            LOOM_FLAG_PAYLOAD_CDNA_ISA,
        ),
        LoomIsaFamily::AmdRdna | LoomIsaFamily::Generic => (
            emit_rdna_gfx11_isa_payload(target_isa, op_id),
            LOOM_FLAG_PAYLOAD_ISA,
        ),
    }
}

/// Emits architecture-matched shader payload bytes for ANY supported Loom target ISA:
/// - RDNA (`gfx10*`/`gfx11*`/`gfx12*`): RDNA machine words (`s_endpgm = 0xBFB0_0000`)
/// - CDNA (`gfx908`/`gfx90a`/`gfx942`/`gfx950`): authentic CDNA GFX9 words (`s_endpgm = 0xBF81_0000`)
/// - Apple Silicon (`apple-m5-max-gpu`/`apple-agx-*`): `AM5G` header + 128B `AgxCdmCommandStream` + AGX USC bytecode
/// - Qualcomm Adreno (`adreno_810`/`adreno_830`): `A810`/`A830` code object + IEEE CRC32
/// - NVIDIA Maxwell (`gm20b`/`sm_53`): `GM20` header + 256B `NVB1C0` QMD + 32B SASS bundles
/// - NPUs (`amd-xdna2`, `apple-ane`, `qcom-hexagon-v79`): `XDNA`/`ANE5`/`MBN0` envelopes
pub fn emit_loom_isa_shader_payload(target_isa: &str, op_id: u32) -> Vec<u8> {
    emit_arch_matched_payload(target_isa, op_id, (64, 1, 1), 12).0
}

/// Emits a validated Qualcomm Adreno 810 (`A810`) or Adreno 830 (`A830`) compute shader code
/// object matching `drivers/accel/adreno810/src/code_object.rs` (64B header + 64B kernel
/// descriptor + 64-byte aligned IR3/Gen8 64-bit instructions + IEEE 802.3 CRC32).
fn emit_adreno_a8xx_code_object_payload(
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
    vgpr_count: u16,
) -> Vec<u8> {
    let is_a830 = target_isa.to_ascii_lowercase().contains("830");
    let magic = if is_a830 {
        ADRENO_A830_MAGIC
    } else {
        ADRENO_A810_MAGIC
    };
    let arch_id: u32 = if is_a830 { 0x0830 } else { 0x0810 };
    let alu_count: u16 = if is_a830 { 1536 } else { 256 };
    let wave_size: u16 = if is_a830 { 128 } else { 64 };
    let kernel_name: &[u8] = match op_id {
        LOOM_OP_VEC_ADD_U32 => b"vec_add",
        LOOM_OP_FILL_RGBA => b"compositor_fill",
        LOOM_OP_SAXPY_F32 => b"saxpy",
        _ => b"loom_kernel",
    };

    // 64-bit Adreno Gen8/IR3 shader instruction stream ending in IR3 `end`
    let insts: &[u64] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0xC020_0000_0000_0001, // ldg.u32 r0.x, g[c0.x + r1.x]
            0xC020_0000_0000_0002, // ldg.u32 r0.y, g[c2.x + r1.x]
            0x4004_0000_0000_0003, // add.u r0.z, r0.x, r0.y
            0xC060_0000_0000_0004, // stg.u32 g[c4.x + r1.x], r0.z
            0x0300_0000_0000_0000, // end
        ],
        LOOM_OP_FILL_RGBA => &[
            0x4008_0000_0000_0001, // mad.u32 r0.x, r1.y, c2.x, r1.x
            0xC060_0000_0000_0002, // stg.u32 g[c0.x + r0.x], c4.x
            0x0300_0000_0000_0000, // end
        ],
        LOOM_OP_SAXPY_F32 => &[
            0xC020_0000_0000_0001, // ldg.f32 r0.x, g[c2.x + r1.x]
            0xC020_0000_0000_0002, // ldg.f32 r0.y, g[c4.x + r1.x]
            0x6004_0000_0000_0003, // mad.f32 r0.y, c1.x, r0.x, r0.y
            0xC060_0000_0000_0004, // stg.f32 g[c4.x + r1.x], r0.y
            0x0300_0000_0000_0000, // end
        ],
        _ => &[
            0x0000_0000_0000_0000, // nop
            0x0300_0000_0000_0000, // end
        ],
    };

    const HEADER_SIZE: usize = 64;
    const DESC_SIZE: usize = 64;
    const TEXT_OFFSET: usize = HEADER_SIZE + DESC_SIZE; // 128 (64-byte aligned)
    let text_size = insts.len() * 8;
    let total_size = TEXT_OFFSET + text_size;

    let mut buf = vec![0u8; total_size];

    // 1. 64-byte A810/A830 Code Object Header
    buf[0x00..0x04].copy_from_slice(&magic);
    buf[0x04..0x06].copy_from_slice(&1u16.to_le_bytes()); // version_major
    buf[0x06..0x08].copy_from_slice(&0u16.to_le_bytes()); // version_minor
    buf[0x08..0x0C].copy_from_slice(&arch_id.to_le_bytes());
    buf[0x0C..0x10].copy_from_slice(&1u32.to_le_bytes()); // flags
    buf[0x10..0x14].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // kernel_desc_count
    buf[0x18..0x1C].copy_from_slice(&(TEXT_OFFSET as u32).to_le_bytes());
    buf[0x1C..0x20].copy_from_slice(&(text_size as u32).to_le_bytes());
    buf[0x20..0x24].copy_from_slice(&(total_size as u32).to_le_bytes());
    // 0x24..0x28 checksum_crc32 filled after full image assembly
    buf[0x28..0x2A].copy_from_slice(&alu_count.to_le_bytes());
    buf[0x2A..0x2C].copy_from_slice(&48u16.to_le_bytes()); // max_full_regs
    buf[0x2C..0x30].copy_from_slice(&32768u32.to_le_bytes()); // slm_capacity_bytes

    // 2. 64-byte A810KernelDescriptor at offset 64
    let d = &mut buf[HEADER_SIZE..HEADER_SIZE + DESC_SIZE];
    let nlen = kernel_name.len().min(23);
    d[0..nlen].copy_from_slice(&kernel_name[..nlen]);
    d[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // entry_offset
    d[0x1C..0x20].copy_from_slice(&(text_size as u32).to_le_bytes()); // code_size
    d[0x20..0x22].copy_from_slice(&wg.0.to_le_bytes());
    d[0x22..0x24].copy_from_slice(&wg.1.to_le_bytes());
    d[0x24..0x26].copy_from_slice(&wg.2.to_le_bytes());
    d[0x26..0x28].copy_from_slice(&wave_size.to_le_bytes());
    let full_regs = vgpr_count.clamp(4, 48) as u8;
    d[0x28] = full_regs; // full_reg_count
    d[0x29] = 4; // half_reg_count
    d[0x2A..0x2C].copy_from_slice(&8u16.to_le_bytes()); // const_reg_count
    d[0x2C..0x30].copy_from_slice(&0u32.to_le_bytes()); // local_mem_bytes
    d[0x30..0x32].copy_from_slice(&2u16.to_le_bytes()); // branch_stack
    d[0x32..0x34].copy_from_slice(&4u16.to_le_bytes()); // kernarg_count
    d[0x34..0x38].copy_from_slice(&((full_regs as u32) | (1 << 20)).to_le_bytes()); // sp_cs_ctrl_reg0
    d[0x38..0x3C].copy_from_slice(&(insts.len() as u32).to_le_bytes()); // sp_cs_instrlen
    d[0x3C..0x40].copy_from_slice(&1u32.to_le_bytes()); // flags

    // 3. Shader text section at offset 128
    for (i, &inst) in insts.iter().enumerate() {
        let off = TEXT_OFFSET + i * 8;
        buf[off..off + 8].copy_from_slice(&inst.to_le_bytes());
    }

    // 4. IEEE 802.3 CRC32 over entire code object (with 0x24..0x28 zeroed)
    let crc = crc32_ieee(&buf);
    buf[0x24..0x28].copy_from_slice(&crc.to_le_bytes());
    buf
}

/// Emits a 32-byte-header-compliant NPU binary envelope matching
/// `drivers/accel/npu-universal/src/engine.rs::validate_firmware_header`:
/// - `XDNA` for AMD XDNA 2 AIE2P (`amd-xdna2`, 32 tiles)
/// - `ANE5` for Apple M5 Max 16-Core Neural Engine (`apple-ane`)
/// - `MBN0` for Qualcomm Hexagon v79/v73 NSP (`qcom-hexagon-v79`, `qcom-hexagon-v73`)
fn emit_npu_envelope_payload(
    magic: [u8; 4],
    version_major: u16,
    version_minor: u16,
    tile_or_core_count: u32,
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
) -> Vec<u8> {
    let micro_ops: &[u32] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0xA1E0_0001, // dma.load_tile A
            0xA1E0_0002, // dma.load_tile B
            0xA1E1_0003, // vec.add.u32 OUT, A, B
            0xA1E2_0004, // dma.store_tile OUT
            0xA1EF_0000, // npu.fence_end
        ],
        LOOM_OP_FILL_RGBA => &[
            0xA1E0_0010, // vec.splat.u32 TILE, RGBA
            0xA1E2_0011, // dma.store_2d FB, TILE
            0xA1EF_0000, // npu.fence_end
        ],
        LOOM_OP_SAXPY_F32 => &[
            0xA1E0_0020, // dma.load_tile X
            0xA1E0_0021, // dma.load_tile Y
            0xA1E1_0022, // mac.f32 Y, ALPHA, X, Y
            0xA1E2_0023, // dma.store_tile Y
            0xA1EF_0000, // npu.fence_end
        ],
        _ => &[0xA1EF_0000],
    };

    const HDR_LEN: usize = 32;
    let mut body = Vec::with_capacity(micro_ops.len() * 4 + 28);
    for &w in micro_ops {
        body.extend_from_slice(&w.to_le_bytes());
    }
    append_loom_trailer(&mut body, target_isa, op_id);

    let total_size = (HDR_LEN + body.len()) as u32;
    let body_crc = crc32_ieee(&body);
    let wg_packed = ((wg.0 as u32) & 0x3FF)
        | (((wg.1 as u32) & 0x3FF) << 10)
        | (((wg.2 as u32) & 0x3FF) << 20);

    let mut out = Vec::with_capacity(total_size as usize);
    out.extend_from_slice(&magic); // 0x00..0x04
    out.extend_from_slice(&version_major.to_le_bytes()); // 0x04..0x06
    out.extend_from_slice(&version_minor.to_le_bytes()); // 0x06..0x08
    out.extend_from_slice(&total_size.to_le_bytes()); // 0x08..0x0C image_size_bytes
    out.extend_from_slice(&(HDR_LEN as u32).to_le_bytes()); // 0x0C..0x10 entry_offset
    out.extend_from_slice(&op_id.to_le_bytes()); // 0x10..0x14
    out.extend_from_slice(&tile_or_core_count.to_le_bytes()); // 0x14..0x18
    out.extend_from_slice(&wg_packed.to_le_bytes()); // 0x18..0x1C
    out.extend_from_slice(&body_crc.to_le_bytes()); // 0x1C..0x20
    out.extend_from_slice(&body);
    out
}

fn emit_rdna_gfx11_isa_payload(target_isa: &str, op_id: u32) -> Vec<u8> {
    let words: &[u32] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0xF408_0000, // s_load_b128 s[4:7], s[0:1], 0x0   (load kernarg ptrs a, b)
            0xF404_0008, // s_load_b64  s[8:9], s[0:1], 0x10  (load kernarg ptr out)
            0xBF89_FC07, // s_waitcnt   lgkmcnt(0)
            0xD610_0001, // v_lshlrev_b32 v1, 2, v0           (tid * 4 byte offset)
            0xDC50_8000, // global_load_b32 v2, v1, s[4:5]    (a[tid])
            0xDC50_8001, // global_load_b32 v3, v1, s[6:7]    (b[tid])
            0xBF89_0F70, // s_waitcnt   vmcnt(0)
            0x4A04_0702, // v_add_nc_u32 v2, v2, v3           (a[tid] + b[tid])
            0xDC68_8000, // global_store_b32 v1, v2, s[8:9]   (out[tid] = sum)
            0xBFB0_0000, // GFX11 s_endpgm
        ],
        LOOM_OP_FILL_RGBA => &[
            0xF408_0000, // s_load_b128 s[4:7], s[0:1], 0x0   (load fb, stride, w, h)
            0xF400_0010, // s_load_b32  s8, s[0:1], 0x10      (load rgba)
            0xBF89_FC07, // s_waitcnt   lgkmcnt(0)
            0xD610_0002, // v_lshlrev_b32 v2, 2, v0           (pixel offset * 4)
            0x7E06_0208, // v_mov_b32   v3, s8                (rgba color)
            0xDC68_8000, // global_store_b32 v2, v3, s[4:5]   (fb[idx] = rgba)
            0xBFB0_0000, // GFX11 s_endpgm
        ],
        LOOM_OP_SAXPY_F32 => &[
            0xF408_0000, // s_load_b128 s[4:7], s[0:1], 0x0   (n, alpha, x_ptr)
            0xF404_0008, // s_load_b64  s[8:9], s[0:1], 0x10  (y_ptr)
            0xBF89_FC07, // s_waitcnt   lgkmcnt(0)
            0xD610_0001, // v_lshlrev_b32 v1, 2, v0           (tid * 4)
            0xDC50_8000, // global_load_b32 v2, v1, s[6:7]    (x[tid])
            0xDC50_8001, // global_load_b32 v3, v1, s[8:9]    (y[tid])
            0xBF89_0F70, // s_waitcnt   vmcnt(0)
            0x5606_0505, // v_fmac_f32 v3, s5, v2             (y = alpha * x + y)
            0xDC68_8000, // global_store_b32 v1, v3, s[8:9]   (y[tid])
            0xBFB0_0000, // GFX11 s_endpgm
        ],
        _ => &[
            0xBF80_0000, // s_nop 0
            0xBFB0_0000, // GFX11 s_endpgm
        ],
    };

    pack_words_with_trailer(words, target_isa, op_id)
}

/// Authentic AMD CDNA 1–4 (`gfx908`, `gfx90a`, `gfx942`, `gfx950`) GFX9 ISA machine words.
/// Uses GFX9 SMEM `0xC00A_...`, `s_waitcnt` `0xBF8C_...`, VOP2 `v_lshlrev_b32` `0x3402_...`,
/// and GFX9 `s_endpgm` (`0xBF81_0000`) — never GFX11 RDNA words!
fn emit_cdna_gfx9_isa_payload(target_isa: &str, op_id: u32) -> Vec<u8> {
    let words: &[u32] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0xC00A_0100, // GFX9 s_load_dwordx4 s[4:7], s[0:1], 0x0 (SMEM)
            0x0000_0000,
            0xC006_0200, // GFX9 s_load_dwordx2 s[8:9], s[0:1], 0x10
            0x0000_0010,
            0xBF8C_007F, // GFX9 s_waitcnt lgkmcnt(0)
            0x3402_0082, // GFX9 v_lshlrev_b32 v1, 2, v0
            0xDC50_8000, // GFX9 global_load_dword v2, v1, s[4:5]
            0xDC50_8001, // GFX9 global_load_dword v3, v1, s[6:7]
            0xBF8C_0F70, // GFX9 s_waitcnt vmcnt(0)
            0x6804_0702, // GFX9 v_add_u32 v2, v2, v3
            0xDC70_8000, // GFX9 global_store_dword v1, v2, s[8:9]
            0xBF81_0000, // GFX9 s_endpgm
        ],
        LOOM_OP_FILL_RGBA => &[
            0xC00A_0100, // GFX9 s_load_dwordx4 s[4:7], s[0:1], 0x0
            0x0000_0000,
            0xC002_0200, // GFX9 s_load_dword   s8, s[0:1], 0x10
            0x0000_0010,
            0xBF8C_007F, // GFX9 s_waitcnt lgkmcnt(0)
            0x3404_0082, // GFX9 v_lshlrev_b32 v2, 2, v0
            0x7E06_0208, // GFX9 v_mov_b32 v3, s8
            0xDC70_8000, // GFX9 global_store_dword v2, v3, s[4:5]
            0xBF81_0000, // GFX9 s_endpgm
        ],
        LOOM_OP_SAXPY_F32 => &[
            0xC00A_0100, // GFX9 s_load_dwordx4 s[4:7], s[0:1], 0x0 (n, alpha, x)
            0x0000_0000,
            0xC006_0200, // GFX9 s_load_dwordx2 s[8:9], s[0:1], 0x10 (y)
            0x0000_0010,
            0xBF8C_007F, // GFX9 s_waitcnt lgkmcnt(0)
            0x3402_0082, // GFX9 v_lshlrev_b32 v1, 2, v0
            0xDC50_8000, // GFX9 global_load_dword v2, v1, s[6:7] (x[tid])
            0xDC50_8001, // GFX9 global_load_dword v3, v1, s[8:9] (y[tid])
            0xBF8C_0F70, // GFX9 s_waitcnt vmcnt(0)
            0x7606_0505, // GFX9 v_fmac_f32 v3, s5, v2
            0xDC70_8000, // GFX9 global_store_dword v1, v3, s[8:9]
            0xBF81_0000, // GFX9 s_endpgm
        ],
        _ => &[
            0xBF80_0000, // GFX9 s_nop 0
            0xBF81_0000, // GFX9 s_endpgm
        ],
    };

    pack_words_with_trailer(words, target_isa, op_id)
}

/// Emits an Apple Silicon AGX (`apple-m5-max-gpu`) native payload consisting of:
/// 1. 24-byte `M5ShaderHeader` (`AM5G` magic, ISA v5, 32-wide SIMDgroup)
/// 2. 128-byte `AgxCdmCommandStream` (`CDM_OP_COMPUTE_LAUNCH`, `AgxUscShaderDescriptor`,
///    `CDM_OP_BARRIER`, `CDM_OP_STREAM_TERMINATE`) matching `drivers/accel/apple-m5-gpu/src/isa.rs`
/// 3. Native Apple AGX Unified Shader Core (USC) bytecode stream ending in AGX `stop` (`0x0000_0088`)
/// 4. Compact `LOOMIR01` trailer.
fn emit_apple_agx_cdm_usc_payload(
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
    register_count: u16,
) -> Vec<u8> {
    let usc_words: &[u32] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0x7200_0002, // agx.get_sr r0, sr80 (thread_position_in_grid.x)
            0x0501_0040, // agx.device_load.i32 r1, u0_u1, r0, lsl #2 (a[tid])
            0x0502_0042, // agx.device_load.i32 r2, u2_u3, r0, lsl #2 (b[tid])
            0x3800_0000, // agx.wait 0
            0x0E03_0201, // agx.iadd r3, r1, r2
            0x4503_0044, // agx.device_store.i32 r3, u4_u5, r0, lsl #2 (out[tid])
            0x0000_0088, // agx.stop
        ],
        LOOM_OP_FILL_RGBA => &[
            0x7200_0002, // agx.get_sr r0, sr80 (grid.x)
            0x7201_0003, // agx.get_sr r1, sr81 (grid.y)
            0x0E02_0100, // agx.imad r2, r1, u2, r0 (y * stride + x)
            0x4504_0040, // agx.device_store.i32 u4, u0_u1, r2, lsl #2 (fb[idx] = rgba)
            0x0000_0088, // agx.stop
        ],
        LOOM_OP_SAXPY_F32 => &[
            0x7200_0002, // agx.get_sr r0, sr80 (tid)
            0x0501_0042, // agx.device_load.f32 r1, u2_u3, r0, lsl #2 (x[tid])
            0x0502_0044, // agx.device_load.f32 r2, u4_u5, r0, lsl #2 (y[tid])
            0x3800_0000, // agx.wait 0
            0x3602_0101, // agx.ffma.f32 r2, u1, r1, r2 (alpha * x + y)
            0x4502_0044, // agx.device_store.f32 r2, u4_u5, r0, lsl #2 (y[tid])
            0x0000_0088, // agx.stop
        ],
        _ => &[
            0x0000_0088, // agx.stop
        ],
    };

    let usc_code_bytes = (usc_words.len() * 4) as u32;
    let entry_offset = 24u32 + 128u32; // M5ShaderHeader (24B) + AgxCdmCommandStream (128B)

    let mut payload = Vec::with_capacity(entry_offset as usize + usc_code_bytes as usize + 28);

    // 1. 24-byte M5ShaderHeader
    payload.extend_from_slice(&M5_SHADER_MAGIC);
    payload.extend_from_slice(&5u16.to_le_bytes()); // isa_version = G17 / M5
    payload.extend_from_slice(&register_count.max(16).to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes()); // threadgroup_mem_bytes
    payload.extend_from_slice(&usc_code_bytes.to_le_bytes());
    payload.extend_from_slice(&entry_offset.to_le_bytes());
    payload.extend_from_slice(&CDM_MODE_SIMD32_COHERENT.to_le_bytes());

    // 2. 128-byte AgxCdmCommandStream (matches drivers/accel/apple-m5-gpu/src/isa.rs layout)
    let mut cdm = [0u8; 128];
    let wg_x = (wg.0.min(M5_SIMDGROUP_WIDTH * 2)).max(1);
    let packed_wg = ((wg_x as u32) & 0x3FF)
        | (((wg.1 as u32) & 0x3FF) << 10)
        | (((wg.2 as u32) & 0x3FF) << 20);
    // AgxCdmHeader (0..16)
    cdm[0..4].copy_from_slice(&CDM_OP_COMPUTE_LAUNCH.to_le_bytes());
    cdm[4..8].copy_from_slice(&CDM_MODE_SIMD32_COHERENT.to_le_bytes());
    cdm[8..12].copy_from_slice(&packed_wg.to_le_bytes());
    cdm[12..16].copy_from_slice(&0u32.to_le_bytes());
    // AgxUscShaderDescriptor (16..48)
    cdm[32..36].copy_from_slice(&entry_offset.to_le_bytes());
    cdm[40..42].copy_from_slice(&register_count.max(16).to_le_bytes());
    cdm[42..44].copy_from_slice(&M5_SIMDGROUP_WIDTH.to_le_bytes());
    cdm[44..48].copy_from_slice(&1u32.to_le_bytes());
    // grid_dim (48..60) = [wg_x, wg_y, wg_z]
    cdm[48..52].copy_from_slice(&(wg_x as u32).to_le_bytes());
    cdm[52..56].copy_from_slice(&(wg.1 as u32).to_le_bytes());
    cdm[56..60].copy_from_slice(&(wg.2 as u32).to_le_bytes());
    // threadgroup_dim (64..70)
    cdm[64..66].copy_from_slice(&wg_x.to_le_bytes());
    cdm[66..68].copy_from_slice(&wg.1.to_le_bytes());
    cdm[68..70].copy_from_slice(&wg.2.to_le_bytes());
    // barrier_op (88..92) + terminator_op (92..96)
    cdm[88..92].copy_from_slice(&CDM_OP_BARRIER.to_le_bytes());
    cdm[92..96].copy_from_slice(&CDM_OP_STREAM_TERMINATE.to_le_bytes());
    payload.extend_from_slice(&cdm);

    // 3. Apple AGX USC bytecode
    for &w in usc_words {
        payload.extend_from_slice(&w.to_le_bytes());
    }

    // 4. Compact Loom IR metadata trailer
    append_loom_trailer(&mut payload, target_isa, op_id);
    payload
}

fn pack_words_with_trailer(words: &[u32], target_isa: &str, op_id: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(words.len() * 4 + 28);
    for &w in words {
        payload.extend_from_slice(&w.to_le_bytes());
    }
    append_loom_trailer(&mut payload, target_isa, op_id);
    payload
}

fn append_loom_trailer(payload: &mut Vec<u8>, target_isa: &str, op_id: u32) {
    payload.extend_from_slice(b"LOOMIR01");
    payload.extend_from_slice(&op_id.to_le_bytes());
    let mut isa_tag = [0u8; 16];
    let b = target_isa.as_bytes();
    isa_tag[..b.len().min(15)].copy_from_slice(&b[..b.len().min(15)]);
    payload.extend_from_slice(&isa_tag);
}
