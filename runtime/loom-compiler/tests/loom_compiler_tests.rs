use runtime_loom_compiler::maxwell_sm53::{
    BoolOp, CacheOp, GM20_CODE_OFFSET, GM20_MAGIC, Gm20bCodeObject, IcmpOp, MAXWELL_QMD_BYTES,
    MaxwellBundle, MaxwellQmd, MaxwellSchedCtrl, MemWidth, PT, Pred, SpecialReg, XmadMode,
    compile_loom_kernel_to_gm20b, disassemble_bundle, disassemble_inst, encode_bar_sync,
    encode_bra, encode_exit, encode_ffma_reg, encode_isetp_reg, encode_ldg_e, encode_mov_cbuf,
    encode_mov32i, encode_nop, encode_s2r, encode_stg_e, encode_xmad_reg,
};
use runtime_loom_compiler::{
    ADRENO_A810_MAGIC, ADRENO_A830_MAGIC, BUILTIN_CORE_LOOM_SRC, CDM_OP_COMPUTE_LAUNCH,
    CDM_OP_STREAM_TERMINATE, LOOM_FLAG_PAYLOAD_ADRENO_A8XX, LOOM_FLAG_PAYLOAD_AGX_CDM,
    LOOM_FLAG_PAYLOAD_APPLE_ANE, LOOM_FLAG_PAYLOAD_CDNA_ISA, LOOM_FLAG_PAYLOAD_ISA,
    LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL, LOOM_FLAG_PAYLOAD_QCOM_HEXAGON,
    LOOM_FLAG_PAYLOAD_XDNA_AIE2P, LOOM_OP_SAXPY_F32, LOOM_OP_VEC_ADD_U32, LoomCodeObjectHeader,
    LoomIsaFamily, M5_SHADER_MAGIC, NPU_MAGIC_AMD_XDNA, NPU_MAGIC_APPLE_ANE5, NPU_MAGIC_QCOM_MBN0,
    build_loom_code_object, compile_loom_source, crc32_ieee, crc32c_sw,
    emit_loom_isa_shader_payload, lower_kernel_to_opencl, parse_loom_source,
};

const SAMPLE_SAXPY_LOOM: &str = r#"
module dinoforge.std;

extern "dinoforge" {
    fn @df.file_open(path_ptr: *const u8, path_len: u64, flags: u64) -> i64;
    fn @df.vmo_create(size_bytes: u64) -> i64;
}

@kernel(targets = ["gfx1151", "gfx1201", "apple-m5-max-gpu", "gm20b"])
fn saxpy(n: u32, alpha: f32, x: global *const f32, y: global *mut f32) {
    let tid = @loom.global_id_x();
    if tid < n {
        y[tid] = alpha * x[tid] + y[tid];
    }
}
"#;

#[test]
fn sched_ctrl_21bit_and_32byte_bundle_packing_roundtrip() {
    let c0 = MaxwellSchedCtrl::alu(1)
        .with_yield(false)
        .with_wr_bar(0)
        .with_rd_bar(7)
        .with_wait(0x00)
        .with_reuse(0x1);
    let c1 = MaxwellSchedCtrl::alu(6)
        .with_yield(true)
        .with_wr_bar(7)
        .with_rd_bar(2)
        .with_wait(0x03)
        .with_reuse(0x5);
    let c2 = MaxwellSchedCtrl::alu(15)
        .with_yield(true)
        .with_wr_bar(5)
        .with_rd_bar(4)
        .with_wait(0x3F)
        .with_reuse(0xF);

    let b1 = c1.encode_21bit();
    assert_eq!(b1 & 0x0F, 6);
    assert_eq!((b1 >> 4) & 0x01, 1);
    assert_eq!((b1 >> 5) & 0x07, 7);
    assert_eq!((b1 >> 8) & 0x07, 2);
    assert_eq!((b1 >> 11) & 0x3F, 0x03);
    assert_eq!((b1 >> 17) & 0x0F, 0x05);
    assert_eq!(MaxwellSchedCtrl::decode_21bit(b1), c1);

    let packed = MaxwellSchedCtrl::pack_three(c0, c1, c2);
    assert_eq!(packed >> 63, 0);
    assert_eq!(MaxwellSchedCtrl::unpack_three(packed), [c0, c1, c2]);

    let bundle = MaxwellBundle::new(
        (encode_s2r(Pred::PT, 0, SpecialReg::CtaIdX), c0),
        (encode_mov_cbuf(Pred::PT, 2, 0, 0x08), c1),
        (encode_exit(Pred::PT), c2),
    );
    let raw = bundle.to_le_bytes();
    assert_eq!(raw.len(), 32);
    let decoded = MaxwellBundle::from_le_bytes(&raw);
    assert_eq!(decoded, bundle);
    assert_eq!(decoded.sched_ctrl(), [c0, c1, c2]);
}

#[test]
fn nvb1c0_qmd_v00_06_256byte_layout_and_field_extraction() {
    assert_eq!(core::mem::size_of::<MaxwellQmd>(), MAXWELL_QMD_BYTES);

    let mut qmd = MaxwellQmd::new_v00_06();
    qmd.set_program_offset(GM20_CODE_OFFSET);
    qmd.set_cta_raster_dims(1024, 16, 4);
    qmd.set_cta_thread_dims(64, 4, 2);
    qmd.set_shared_memory_size(16_384);
    qmd.set_register_count(32);
    qmd.set_barrier_count(3);
    qmd.set_api_visible_call_limit(true);
    qmd.set_sm_global_caching_enable(true);
    qmd.set_constant_buffer(0, 0x0000_00AB_CDEF_1200, 0x0200, true);

    assert_eq!(qmd.qmd_version(), 6);
    assert_eq!(qmd.qmd_major_version(), 0);
    assert_eq!(qmd.words[18] & 0xFF, 0x06);
    assert_eq!(qmd.words[8], GM20_CODE_OFFSET);
    assert_eq!(qmd.words[12], 1024);
    assert_eq!(qmd.cta_raster_width(), 1024);
    assert_eq!(qmd.cta_raster_height(), 16);
    assert_eq!(qmd.cta_raster_depth(), 4);
    assert_eq!(qmd.cta_thread_dim0(), 64);
    assert_eq!(qmd.cta_thread_dim1(), 4);
    assert_eq!(qmd.cta_thread_dim2(), 2);
    assert_eq!(qmd.shared_memory_size(), 16_384);
    assert_eq!(qmd.register_count(), 32);
    assert_eq!(qmd.words[46] >> 24, 32);
    assert_eq!(qmd.barrier_count(), 3);
    assert_eq!(qmd.words[45] >> 27, 3);
    assert!(qmd.api_visible_call_limit());
    assert!(qmd.sm_global_caching_enable());
    assert!(qmd.constant_buffer_valid(0));
    assert!(!qmd.constant_buffer_valid(1));
    assert_eq!(qmd.constant_buffer_addr(0), 0x0000_00AB_CDEF_1200);
    assert_eq!(qmd.constant_buffer_size(0), 0x0200);

    let raw = qmd.to_le_bytes();
    assert_eq!(raw.len(), 256);
    assert_eq!(MaxwellQmd::from_le_bytes(&raw), qmd);
}

#[test]
fn exact_maxwell_sass_instruction_encodings_and_disassembly() {
    assert_eq!(encode_nop(Pred::PT), 0x50B0_0000_0007_0F00);
    assert_eq!(encode_exit(Pred::PT), 0xE300_0000_0007_000F);
    assert_eq!(encode_exit(Pred::pos(0)), 0xE300_0000_0000_000F);

    let s2r = encode_s2r(Pred::PT, 0, SpecialReg::TidX);
    assert_eq!(s2r >> 48, 0xF0C8);
    assert_eq!(disassemble_inst(s2r), "S2R R0, SR_TID.X");

    let mov_c = encode_mov_cbuf(Pred::PT, 3, 0, 0x140);
    assert_eq!(mov_c >> 48, 0x4C98);
    assert_eq!(disassemble_inst(mov_c), "MOV R3, c[0x0][0x140]");

    let mov_i = encode_mov32i(Pred::PT, 7, 0x3F80_0000);
    assert_eq!(mov_i >> 52, 0x010);
    assert_eq!(disassemble_inst(mov_i), "MOV32I R7, 0x3f800000");

    let xmad = encode_xmad_reg(Pred::PT, 0, 0, 2, 1, XmadMode::Clo, false, false, false);
    assert_eq!(xmad >> 48, 0x5B00);
    assert_eq!(disassemble_inst(xmad), "XMAD R0, R0, R2, R1");

    let ffma = encode_ffma_reg(Pred::PT, 11, 12, 10, 11);
    assert_eq!(ffma >> 48, 0x5980);
    assert_eq!(disassemble_inst(ffma), "FFMA R11, R12, R10, R11");

    let ldg32 = encode_ldg_e(Pred::PT, MemWidth::B32, CacheOp::Ca, 10, 6, 0);
    assert_eq!(ldg32 >> 48, 0xEED4);
    assert_eq!(disassemble_inst(ldg32), "LDG.E.32 R10, [R6 + 0x0]");

    let ldg64 = encode_ldg_e(Pred::PT, MemWidth::B64, CacheOp::Ca, 10, 6, 0);
    assert_eq!(ldg64 >> 48, 0xEED5);
    assert_eq!(disassemble_inst(ldg64), "LDG.E.64 R10, [R6 + 0x0]");

    let stg32 = encode_stg_e(Pred::PT, MemWidth::B32, CacheOp::Ca, 8, 0, 11);
    assert_eq!(stg32 >> 48, 0xEEDC);
    assert_eq!(disassemble_inst(stg32), "STG.E.32 [R8 + 0x0], R11");

    let isetp = encode_isetp_reg(Pred::PT, IcmpOp::Ge, false, BoolOp::And, 0, PT, 0, 3, PT);
    assert_eq!(isetp >> 48, 0x5B6C);
    assert_eq!(
        disassemble_inst(isetp),
        "ISETP.GE.U32.AND P0, PT, R0, R3, PT"
    );

    let bar = encode_bar_sync(Pred::PT, 0);
    assert_eq!(bar >> 48, 0xF0A8);
    assert_eq!(disassemble_inst(bar), "BAR.SYNC 0");

    let bra = encode_bra(Pred::pos(0), -32);
    assert_eq!(bra >> 48, 0xE240);
    assert_eq!(disassemble_inst(bra), "@P0 BRA -0x20");
}

#[test]
fn compiles_saxpy_vec_add_and_compositor_to_verified_gm20_code_objects() {
    for (name, expected_mnemonics) in [
        (
            "saxpy",
            &[
                "S2R R0, SR_CTAID.X",
                "S2R R1, SR_TID.X",
                "XMAD R0, R0, R2, R1",
                "ISETP.GE.U32.AND P0, PT, R0, R3, PT",
                "@P0 EXIT",
                "LDG.E.32 R10, [R6 + 0x0]",
                "FFMA R11, R12, R10, R11",
                "STG.E.32 [R8 + 0x0], R11",
                "EXIT",
            ][..],
        ),
        (
            "vec_add",
            &[
                "S2R R0, SR_CTAID.X",
                "S2R R1, SR_TID.X",
                "XMAD R0, R0, R2, R1",
                "ISETP.GE.U32.AND P0, PT, R0, R3, PT",
                "@P0 EXIT",
                "LDG.E.32 R10, [R4 + 0x0]",
                "IADD R10, R10, R11",
                "STG.E.32 [R8 + 0x0], R10",
                "EXIT",
            ][..],
        ),
        (
            "compositor_fill",
            &[
                "S2R R0, SR_CTAID.X",
                "S2R R2, SR_CTAID.Y",
                "XMAD R9, R2, R8, R0",
                "@P0 EXIT",
                "STG.E.32 [R10 + 0x0], R12",
                "EXIT",
            ][..],
        ),
    ] {
        let obj = compile_loom_kernel_to_gm20b(name, "");
        let bytes = obj.to_bytes();

        assert_eq!(&bytes[0..4], &GM20_MAGIC);
        let code_off = u32::from_le_bytes(bytes[0x0C..0x10].try_into().unwrap());
        let code_size = u32::from_le_bytes(bytes[0x10..0x14].try_into().unwrap());
        assert_eq!(code_off, GM20_CODE_OFFSET);
        assert_eq!(code_off % 32, 0);
        assert_eq!(code_size % 32, 0);
        assert_eq!(bytes.len(), code_off as usize + code_size as usize);

        let parsed = Gm20bCodeObject::parse_and_verify(&bytes)
            .unwrap_or_else(|e| panic!("GM20 parse failed for {name}: {e}"));
        assert_eq!(parsed.qmd, obj.qmd);
        assert_eq!(parsed.bundles, obj.bundles);

        let mut corrupted = bytes.clone();
        corrupted[GM20_CODE_OFFSET as usize] ^= 0x01;
        assert!(Gm20bCodeObject::parse_and_verify(&corrupted).is_err());

        let disasm: Vec<String> = parsed
            .bundles
            .iter()
            .flat_map(disassemble_bundle)
            .collect();
        for expected in expected_mnemonics {
            assert!(
                disasm.iter().any(|line| line.ends_with(expected)),
                "kernel '{name}' missing expected SASS '{expected}' in:\n{}",
                disasm.join("\n")
            );
        }
    }
}

#[test]
fn generic_kernel_with_fp_and_barrier_sets_qmd_barrier_count_and_emits_bar_sync() {
    let obj = compile_loom_kernel_to_gm20b(
        "custom_reduce",
        "fn custom_reduce(buf: global *mut f32, len: u32) { /* barrier sync */ }",
    );
    assert_eq!(obj.qmd.barrier_count(), 1);
    let bytes = obj.to_bytes();
    let parsed = Gm20bCodeObject::parse_and_verify(&bytes).unwrap();
    let disasm: Vec<String> = parsed
        .bundles
        .iter()
        .flat_map(disassemble_bundle)
        .collect();
    assert!(disasm.iter().any(|l| l.ends_with("FADD R6, R6, R7")));
    assert!(disasm.iter().any(|l| l.ends_with("BAR.SYNC 0")));
    assert!(disasm.iter().any(|l| l.ends_with("MOV32I R7, 0x3f800000")));
}

#[test]
fn parses_dsl_and_lowers_opencl_cleanly() {
    let module = parse_loom_source(SAMPLE_SAXPY_LOOM).expect("must parse sample loom source");
    assert_eq!(module.name, "dinoforge.std");
    assert_eq!(module.extern_fns.len(), 2);
    assert_eq!(module.kernels.len(), 1);
    assert_eq!(module.kernels[0].name, "saxpy");
    assert_eq!(module.kernels[0].params.len(), 4);

    let cl = lower_kernel_to_opencl(&module.kernels[0], (64, 1, 1));
    assert!(cl.contains("__kernel void loom_saxpy("));
    assert!(cl.contains("__global const float* x"));
    assert!(cl.contains("__global float* y"));
    assert!(cl.contains("y[tid] = alpha * x[tid] + y[tid];"));

    // Empty module without @kernel must error cleanly
    assert!(compile_loom_source("module empty;", "gfx1151").is_err());
}

#[test]
fn compiles_amdgcn_rdna_and_cdna_with_distinct_isa_encodings() {
    let gfx11_endpgm = 0xBFB0_0000u32.to_le_bytes();
    let gfx9_endpgm = 0xBF81_0000u32.to_le_bytes();

    // RDNA 3.5 (`gfx1151`) + RDNA 4 (`gfx1201`)
    for isa in ["gfx1100", "gfx1151", "gfx1201"] {
        let out = compile_loom_source(SAMPLE_SAXPY_LOOM, isa).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].isa_family, LoomIsaFamily::AmdRdna);
        assert_eq!(out[0].flags, LOOM_FLAG_PAYLOAD_ISA);
        assert_eq!(out[0].op_id, LOOM_OP_SAXPY_F32);
        let hdr = LoomCodeObjectHeader::parse(&out[0].code_object).unwrap();
        assert_eq!(hdr.target_isa_str(), isa);
        let payload = &out[0].code_object[64..];
        assert!(payload.windows(4).any(|w| w == gfx11_endpgm));
    }

    // CDNA 1–4 (`gfx908`, `gfx942`, `gfx950`) must emit GFX9 `s_endpgm`, never GFX11
    for isa in ["gfx908", "gfx942", "gfx950"] {
        let out = compile_loom_source(SAMPLE_SAXPY_LOOM, isa).unwrap();
        assert_eq!(out[0].isa_family, LoomIsaFamily::AmdCdna);
        assert_eq!(out[0].flags, LOOM_FLAG_PAYLOAD_CDNA_ISA);
        let hdr = LoomCodeObjectHeader::parse(&out[0].code_object).unwrap();
        assert_eq!(hdr.target_isa_str(), isa);
        let payload = &out[0].code_object[64..];
        assert!(!payload.windows(4).any(|w| w == gfx11_endpgm));
        assert!(payload.windows(4).any(|w| w == gfx9_endpgm));
    }
}

#[test]
fn compiles_apple_agx_adreno_810_830_and_maxwell_gm20b() {
    // 1. Apple M5 Max AGX
    let agx = compile_loom_source(SAMPLE_SAXPY_LOOM, "apple-m5-max-gpu").unwrap();
    assert_eq!(agx[0].isa_family, LoomIsaFamily::AppleAgx);
    assert_eq!(agx[0].flags, LOOM_FLAG_PAYLOAD_AGX_CDM);
    let agx_payload = &agx[0].code_object[64..];
    assert_eq!(&agx_payload[0..4], &M5_SHADER_MAGIC);
    assert_eq!(
        u32::from_le_bytes(agx_payload[24..28].try_into().unwrap()),
        CDM_OP_COMPUTE_LAUNCH
    );
    assert_eq!(
        u32::from_le_bytes(agx_payload[24 + 92..24 + 96].try_into().unwrap()),
        CDM_OP_STREAM_TERMINATE
    );

    // 2. Qualcomm Adreno 810 (`A810`, 256 ALUs, wave 64, verified IEEE CRC32)
    let a810 = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "adreno_810").unwrap();
    assert_eq!(a810.len(), 2);
    assert_eq!(a810[0].isa_family, LoomIsaFamily::QualcommAdreno);
    assert_eq!(a810[0].flags, LOOM_FLAG_PAYLOAD_ADRENO_A8XX);
    let p810 = &a810[0].code_object[64..];
    assert_eq!(&p810[0..4], &ADRENO_A810_MAGIC);
    assert_eq!(u32::from_le_bytes(p810[0x08..0x0C].try_into().unwrap()), 0x0810);
    assert_eq!(u16::from_le_bytes(p810[0x28..0x2A].try_into().unwrap()), 256);
    let stored_crc810 = u32::from_le_bytes(p810[0x24..0x28].try_into().unwrap());
    let mut check810 = p810.to_vec();
    check810[0x24..0x28].fill(0);
    assert_eq!(crc32_ieee(&check810), stored_crc810);

    // 3. Qualcomm Adreno 830 (`A830`, 1536 ALUs, wave 128, verified IEEE CRC32)
    let a830 = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "adreno_830").unwrap();
    assert_eq!(a830[0].isa_family, LoomIsaFamily::QualcommAdreno);
    let p830 = &a830[0].code_object[64..];
    assert_eq!(&p830[0..4], &ADRENO_A830_MAGIC);
    assert_eq!(u32::from_le_bytes(p830[0x08..0x0C].try_into().unwrap()), 0x0830);
    assert_eq!(u16::from_le_bytes(p830[0x28..0x2A].try_into().unwrap()), 1536);

    // 4. NVIDIA Maxwell GM20B (`gm20b` / `sm_53`)
    for alias in ["gm20b", "sm_53", "tegra-gm20b", "maxwell"] {
        assert_eq!(LoomIsaFamily::from_isa(alias), LoomIsaFamily::NvidiaMaxwell);
    }
    let gm = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "gm20b").unwrap();
    assert_eq!(gm.len(), 2);
    for k in &gm {
        assert_eq!(k.isa_family, LoomIsaFamily::NvidiaMaxwell);
        assert_eq!(k.flags, LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL);
        let parsed = Gm20bCodeObject::parse_and_verify(&k.code_object[64..]).unwrap();
        assert_eq!(parsed.qmd.qmd_version(), 6);
        assert!(!parsed.bundles.is_empty());
    }
}

#[test]
fn compiles_all_npu_envelopes_xdna2_apple_ane_and_hexagon_v79() {
    // AMD XDNA 2 AIE2P
    let xdna = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "amd-xdna2").unwrap();
    assert_eq!(xdna[0].isa_family, LoomIsaFamily::AmdXdna);
    assert_eq!(xdna[0].flags, LOOM_FLAG_PAYLOAD_XDNA_AIE2P);
    let xp = &xdna[0].code_object[64..];
    assert_eq!(&xp[0..4], &NPU_MAGIC_AMD_XDNA);
    assert_eq!(u32::from_le_bytes(xp[0x14..0x18].try_into().unwrap()), 32);

    // Apple M5 Max 16-Core Neural Engine
    let ane = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "apple-ane").unwrap();
    assert_eq!(ane[0].isa_family, LoomIsaFamily::AppleAne);
    assert_eq!(ane[0].flags, LOOM_FLAG_PAYLOAD_APPLE_ANE);
    let ap = &ane[0].code_object[64..];
    assert_eq!(&ap[0..4], &NPU_MAGIC_APPLE_ANE5);
    assert_eq!(u32::from_le_bytes(ap[0x14..0x18].try_into().unwrap()), 16);

    // Qualcomm Hexagon v79 & v73
    let hex79 = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "qcom-hexagon-v79").unwrap();
    assert_eq!(hex79[0].isa_family, LoomIsaFamily::QcomHexagon);
    assert_eq!(hex79[0].flags, LOOM_FLAG_PAYLOAD_QCOM_HEXAGON);
    let hp79 = &hex79[0].code_object[64..];
    assert_eq!(&hp79[0..4], &NPU_MAGIC_QCOM_MBN0);
    assert_eq!(u32::from_le_bytes(hp79[0x14..0x18].try_into().unwrap()), 6);

    let hex73 = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "qcom-hexagon-v73").unwrap();
    let hp73 = &hex73[0].code_object[64..];
    assert_eq!(u32::from_le_bytes(hp73[0x14..0x18].try_into().unwrap()), 4);
}

#[test]
fn loom_code_object_header_roundtrip_and_crc32c_rejection() {
    let payload = emit_loom_isa_shader_payload("gfx1151", LOOM_OP_VEC_ADD_U32);
    let obj = build_loom_code_object(
        "gfx1151",
        LOOM_OP_VEC_ADD_U32,
        (64, 1, 1),
        8,
        16,
        LOOM_FLAG_PAYLOAD_ISA,
        &payload,
    );
    let hdr = LoomCodeObjectHeader::parse(&obj).expect("valid LOOM v1 code object");
    assert_eq!(hdr.magic, *b"LOOM");
    assert_eq!(hdr.version, 1);
    assert_eq!(hdr.target_isa_str(), "gfx1151");
    assert_eq!(hdr.op_id, LOOM_OP_VEC_ADD_U32);
    assert_eq!(hdr.crc32c, crc32c_sw(&payload));

    let mut corrupted = obj.clone();
    corrupted[64] ^= 0xFF;
    assert!(LoomCodeObjectHeader::parse(&corrupted).is_err());

    assert!(LoomCodeObjectHeader::parse(&obj[..32]).is_err());
    let mut bad_magic = obj.clone();
    bad_magic[0] = b'X';
    assert!(LoomCodeObjectHeader::parse(&bad_magic).is_err());
}
