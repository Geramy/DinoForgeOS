use forge_builder::loom_pipeline::{
    ADRENO_A830_MAGIC, BUILTIN_CORE_LOOM_SRC, CDM_OP_COMPUTE_LAUNCH, CDM_OP_STREAM_TERMINATE,
    CommonFirmwareHeader, LOOM_FLAG_PAYLOAD_ADRENO_A8XX, LOOM_FLAG_PAYLOAD_AGX_CDM,
    LOOM_FLAG_PAYLOAD_APPLE_ANE, LOOM_FLAG_PAYLOAD_ISA, LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL,
    LOOM_FLAG_PAYLOAD_QCOM_HEXAGON, LOOM_FLAG_PAYLOAD_XDNA_AIE2P, LOOM_OP_SAXPY_F32,
    LOOM_OP_VEC_ADD_U32, LoomCodeObjectHeader, LoomIsaFamily, M5_SHADER_MAGIC, NPU_MAGIC_AMD_XDNA,
    NPU_MAGIC_APPLE_ANE5, NPU_MAGIC_QCOM_MBN0, build_loom_code_object, compile_loom_source,
    crc32_ieee, crc32c_sw, discover_amdgpu_firmware_in_dirs, emit_loom_isa_shader_payload,
    is_synthetic_amdgpu_firmware, lower_kernel_to_opencl, parse_loom_source,
    stage_gpu_firmware_and_loom_artifacts, synthesize_gc_11_5_1_mec_firmware,
};
use forge_builder::maxwell_sm53::{
    GM20_CODE_OFFSET, GM20_MAGIC, Gm20bCodeObject, disassemble_bundle,
};
use forge_builder::resolve_kernel_root;
use forge_manifest::MachineManifest;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = env::temp_dir().join(format!("dinoforge_loom_test_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn synthetic_gc_11_5_1_mec_firmware_is_valid_linux_header() {
    let blob = synthesize_gc_11_5_1_mec_firmware();
    assert_eq!(blob.len(), 256);
    assert!(is_synthetic_amdgpu_firmware(&blob));

    let hdr = CommonFirmwareHeader::parse(&blob).expect("valid common_firmware_header");
    assert_eq!(hdr.size_bytes, 256);
    assert_eq!(hdr.header_size_bytes, 64);
    assert_eq!(hdr.header_version_major, 1);
    assert_eq!(hdr.header_version_minor, 0);
    assert_eq!(hdr.ip_version_major, 11);
    assert_eq!(hdr.ip_version_minor, 5);
    assert_eq!(hdr.ucode_array_offset_bytes, 64);
    assert_eq!(hdr.ucode_size_bytes, 192);

    let payload = &blob[hdr.ucode_array_offset_bytes as usize
        ..(hdr.ucode_array_offset_bytes + hdr.ucode_size_bytes) as usize];
    assert_eq!(crc32_ieee(payload), hdr.crc32);
}

#[test]
fn firmware_discovery_validates_headers_and_rejects_corrupt_blobs() {
    let tmp = unique_tmp_dir("fw_disc");
    let valid_blob = synthesize_gc_11_5_1_mec_firmware();
    fs::write(tmp.join("gc_11_5_1_mec.bin"), &valid_blob).unwrap();
    fs::write(tmp.join("corrupt.bin"), b"not a firmware blob").unwrap();
    fs::write(tmp.join("README.txt"), b"ignored").unwrap();

    let found = discover_amdgpu_firmware_in_dirs(&[(tmp.clone(), false)]).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, "firmware/amdgpu/gc_11_5_1_mec.bin");
    assert_eq!(found[0].1, valid_blob);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn parses_dinoforge_loom_dsl_and_compiles_per_isa_artifacts() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let loom_src = fs::read_to_string(repo_root.join("runtime/sdk/loom/dinoforge.loom"))
        .expect("must read runtime/sdk/loom/dinoforge.loom");

    let module = parse_loom_source(&loom_src).expect("must parse dinoforge.loom");
    assert_eq!(module.name, "dinoforge.std");
    assert_eq!(module.extern_fns.len(), 9);
    assert_eq!(module.kernels.len(), 1);
    assert_eq!(module.kernels[0].name, "saxpy");
    assert_eq!(
        module.kernels[0].targets,
        vec!["gfx1151", "gfx1201", "apple-m5-max-gpu"]
    );
    assert_eq!(module.kernels[0].params.len(), 4);

    let cl = lower_kernel_to_opencl(&module.kernels[0], (64, 1, 1));
    assert!(cl.contains("__kernel void loom_saxpy("));
    assert!(cl.contains("__global const float* x"));
    assert!(cl.contains("__global float* y"));
    assert!(cl.contains("y[tid] = alpha * x[tid] + y[tid];"));

    // 1. RDNA 3.5 (`gfx1151`)
    let rdna = compile_loom_source(&loom_src, "gfx1151").expect("compile saxpy for gfx1151");
    assert_eq!(rdna.len(), 1);
    assert_eq!(rdna[0].op_id, LOOM_OP_SAXPY_F32);
    assert_eq!(rdna[0].isa_family, LoomIsaFamily::AmdRdna);
    let rdna_hdr = LoomCodeObjectHeader::parse(&rdna[0].code_object).unwrap();
    assert_eq!(&rdna_hdr.target_isa[..7], b"gfx1151");

    // 2. CDNA 4 (`gfx950`) — verify fallback never stamps GFX11 s_endpgm (0xBFB0_0000)!
    let cdna_payload = emit_loom_isa_shader_payload("gfx950", LOOM_OP_SAXPY_F32);
    let gfx11_endpgm = 0xBFB0_0000u32.to_le_bytes();
    let gfx9_endpgm = 0xBF81_0000u32.to_le_bytes();
    assert!(
        !cdna_payload.windows(4).any(|w| w == gfx11_endpgm),
        "CDNA gfx950 MUST NOT contain GFX11 s_endpgm!"
    );
    assert!(
        cdna_payload.windows(4).any(|w| w == gfx9_endpgm),
        "CDNA gfx950 MUST emit authentic GFX9 s_endpgm (0xBF81_0000)"
    );
    let cdna = compile_loom_source(&loom_src, "gfx950").expect("compile saxpy for gfx950");
    assert_eq!(cdna[0].isa_family, LoomIsaFamily::AmdCdna);
    let cdna_hdr = LoomCodeObjectHeader::parse(&cdna[0].code_object).unwrap();
    assert_eq!(&cdna_hdr.target_isa[..6], b"gfx950");

    // 3. Apple M5 Max (`apple-m5-max-gpu`) — must emit AM5G + AgxCdmCommandStream + AGX USC!
    let m5 = compile_loom_source(&loom_src, "apple-m5-max-gpu")
        .expect("compile saxpy for apple-m5-max-gpu");
    assert_eq!(m5[0].isa_family, LoomIsaFamily::AppleAgx);
    assert_eq!(m5[0].flags, LOOM_FLAG_PAYLOAD_AGX_CDM);
    let m5_hdr = LoomCodeObjectHeader::parse(&m5[0].code_object).unwrap();
    assert_eq!(&m5_hdr.target_isa[..15], b"apple-m5-max-gp");
    let m5_payload = &m5[0].code_object[64..];
    assert_eq!(&m5_payload[0..4], &M5_SHADER_MAGIC);
    assert_eq!(
        u32::from_le_bytes(m5_payload[24..28].try_into().unwrap()),
        CDM_OP_COMPUTE_LAUNCH
    );
    assert_eq!(
        u32::from_le_bytes(m5_payload[24 + 92..24 + 96].try_into().unwrap()),
        CDM_OP_STREAM_TERMINATE
    );
    assert!(
        !m5_payload.windows(4).any(|w| w == gfx11_endpgm),
        "Apple M5 AGX MUST NOT contain GFX11 words!"
    );
}

#[test]
fn loom_code_object_roundtrip_and_crc32c() {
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
    assert_eq!(obj.len(), 64 + payload.len());

    let hdr = LoomCodeObjectHeader::parse(&obj).expect("valid LOOM v1 code object");
    assert_eq!(hdr.magic, *b"LOOM");
    assert_eq!(hdr.version, 1);
    assert_eq!(&hdr.target_isa[..7], b"gfx1151");
    assert_eq!(hdr.target_isa[7], 0);
    assert_eq!(hdr.op_id, LOOM_OP_VEC_ADD_U32);
    assert_eq!(hdr.workgroup_x, 64);
    assert_eq!(hdr.workgroup_y, 1);
    assert_eq!(hdr.workgroup_z, 1);
    assert_eq!(hdr.vgpr_count, 8);
    assert_eq!(hdr.sgpr_count, 16);
    assert_eq!(hdr.code_size as usize, payload.len());
    assert_eq!(hdr.crc32c, crc32c_sw(&payload));

    let mut corrupted = obj.clone();
    corrupted[64] ^= 0xFF;
    assert!(LoomCodeObjectHeader::parse(&corrupted).is_err());
}

#[test]
fn stage_pipeline_populates_firmware_and_loom_gpu_artifacts_for_qemu_profiles() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let kernel_root = resolve_kernel_root(&repo_root);
    let tmp_out = unique_tmp_dir("stage_qemu");

    for profile in ["qemu-x86_64.toml", "qemu-aarch64.toml"] {
        let manifest =
            MachineManifest::load(&kernel_root.join("forge/profiles").join(profile)).unwrap();
        assert!(manifest.loom.enabled, "{profile} should enable [loom]");

        let mut pack_entries = Vec::new();
        let report = stage_gpu_firmware_and_loom_artifacts(
            &repo_root,
            &manifest,
            &tmp_out,
            &mut pack_entries,
        )
        .unwrap();

        assert!(report.gpu_artifacts_compiled >= 2);
        assert!(report.amdgpu_firmware_staged >= 1);

        let paths: Vec<&str> = pack_entries.iter().map(|(p, _)| p.as_str()).collect();
        assert!(
            paths.contains(&"sys/loom/gpu0/vec_add.loom"),
            "missing vec_add.loom in {paths:?}"
        );
        assert!(
            paths.contains(&"sys/loom/gpu0/compositor.loom"),
            "missing compositor.loom in {paths:?}"
        );
        assert!(
            paths
                .iter()
                .any(|p| p.starts_with("firmware/amdgpu/") && p.ends_with(".bin")),
            "missing firmware/amdgpu/*.bin in {paths:?}"
        );

        for (path, bytes) in &pack_entries {
            if path.ends_with(".loom") {
                let hdr = LoomCodeObjectHeader::parse(bytes).unwrap();
                assert_eq!(&hdr.target_isa[..7], b"gfx1151");
            } else if path.starts_with("firmware/amdgpu/") {
                CommonFirmwareHeader::parse(bytes).unwrap();
            }
        }
    }

    let _ = fs::remove_dir_all(&tmp_out);
}

#[test]
fn compiles_loom_artifacts_for_all_cdna_and_rdna_isas() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let kernel_root = resolve_kernel_root(&repo_root);
    let tmp_out = unique_tmp_dir("cdna_rdna_isas");
    let base = MachineManifest::load(&kernel_root.join("forge/profiles/qemu-x86_64.toml")).unwrap();

    for isa in [
        "gfx908",
        "gfx90a",
        "gfx942",
        "gfx950",
        "gfx1010",
        "gfx1030",
        "gfx1100",
        "gfx1151",
        "gfx1201",
        "apple-m5-max-gpu",
    ] {
        let mut m = base.clone();
        m.loom.enabled = true;
        m.loom.targets = vec![forge_manifest::LoomTarget {
            name: "gpu0".to_string(),
            kind: "gpu".to_string(),
            isa: isa.to_string(),
        }];
        let mut pack = Vec::new();
        let rep =
            stage_gpu_firmware_and_loom_artifacts(&repo_root, &m, &tmp_out, &mut pack).unwrap();
        assert_eq!(
            rep.gpu_artifacts_compiled, 2,
            "expected 2 loom artifacts for {isa}"
        );
        let (_, bytes) = pack
            .iter()
            .find(|(p, _)| p == "sys/loom/gpu0/vec_add.loom")
            .unwrap();
        let hdr = LoomCodeObjectHeader::parse(bytes).unwrap();
        let cmp_len = isa.len().min(15);
        assert_eq!(&hdr.target_isa[..cmp_len], &isa.as_bytes()[..cmp_len]);
    }
    let _ = fs::remove_dir_all(&tmp_out);
}

#[test]
fn compiles_loom_targets_for_adreno_830_xdna2_apple_ane_and_hexagon_v79() {
    let a830 =
        compile_loom_source(BUILTIN_CORE_LOOM_SRC, "adreno_830").expect("compile for adreno_830");
    assert_eq!(a830.len(), 2);
    assert_eq!(a830[0].isa_family, LoomIsaFamily::QualcommAdreno);
    assert_eq!(a830[0].flags, LOOM_FLAG_PAYLOAD_ADRENO_A8XX);
    let a830_hdr = LoomCodeObjectHeader::parse(&a830[0].code_object).unwrap();
    assert_eq!(&a830_hdr.target_isa[..10], b"adreno_830");
    let a830_payload = &a830[0].code_object[64..];
    assert_eq!(&a830_payload[0..4], &ADRENO_A830_MAGIC);
    assert_eq!(
        u32::from_le_bytes(a830_payload[0x08..0x0C].try_into().unwrap()),
        0x0830
    );
    assert_eq!(
        u32::from_le_bytes(a830_payload[0x20..0x24].try_into().unwrap()) as usize,
        a830_payload.len()
    );
    assert_eq!(
        u16::from_le_bytes(a830_payload[0x28..0x2A].try_into().unwrap()),
        1536
    );

    let xdna =
        compile_loom_source(BUILTIN_CORE_LOOM_SRC, "amd-xdna2").expect("compile for amd-xdna2");
    assert_eq!(xdna[0].isa_family, LoomIsaFamily::AmdXdna);
    assert_eq!(xdna[0].flags, LOOM_FLAG_PAYLOAD_XDNA_AIE2P);
    let xdna_payload = &xdna[0].code_object[64..];
    assert_eq!(&xdna_payload[0..4], &NPU_MAGIC_AMD_XDNA);
    assert_eq!(
        u32::from_le_bytes(xdna_payload[0x08..0x0C].try_into().unwrap()) as usize,
        xdna_payload.len()
    );
    assert_eq!(
        u32::from_le_bytes(xdna_payload[0x0C..0x10].try_into().unwrap()),
        32
    );

    let ane =
        compile_loom_source(BUILTIN_CORE_LOOM_SRC, "apple-ane").expect("compile for apple-ane");
    assert_eq!(ane[0].isa_family, LoomIsaFamily::AppleAne);
    assert_eq!(ane[0].flags, LOOM_FLAG_PAYLOAD_APPLE_ANE);
    let ane_payload = &ane[0].code_object[64..];
    assert_eq!(&ane_payload[0..4], &NPU_MAGIC_APPLE_ANE5);

    let hex = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "qcom-hexagon-v79")
        .expect("compile for qcom-hexagon-v79");
    assert_eq!(hex[0].isa_family, LoomIsaFamily::QcomHexagon);
    assert_eq!(hex[0].flags, LOOM_FLAG_PAYLOAD_QCOM_HEXAGON);
    let hex_payload = &hex[0].code_object[64..];
    assert_eq!(&hex_payload[0..4], &NPU_MAGIC_QCOM_MBN0);

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let kernel_root = resolve_kernel_root(&repo_root);
    let tmp_out = unique_tmp_dir("stage_s25u");
    let s25u = MachineManifest::load(
        &kernel_root.join("forge/profiles/samsung-s25-ultra-sm-s938w.toml"),
    )
    .unwrap();
    let mut pack = Vec::new();
    let rep =
        stage_gpu_firmware_and_loom_artifacts(&repo_root, &s25u, &tmp_out, &mut pack).unwrap();
    assert_eq!(rep.gpu_artifacts_compiled, 4);
    assert!(pack.iter().any(|(p, _)| p == "sys/loom/gpu0/vec_add.loom"));
    assert!(pack.iter().any(|(p, _)| p == "sys/loom/npu0/vec_add.loom"));
    let _ = fs::remove_dir_all(&tmp_out);
}

#[test]
fn compiles_real_gm20_maxwell_sm53_code_objects_via_loom_pipeline() {
    for alias in ["gm20b", "sm_53", "tegra-gm20b", "maxwell", "nvidia-maxwell"] {
        assert_eq!(
            LoomIsaFamily::from_isa(alias),
            LoomIsaFamily::NvidiaMaxwell,
            "alias '{alias}' must map to LoomIsaFamily::NvidiaMaxwell"
        );
    }

    let core_kernels =
        compile_loom_source(BUILTIN_CORE_LOOM_SRC, "gm20b").expect("compile core for gm20b");
    assert_eq!(core_kernels.len(), 2);

    for k in &core_kernels {
        assert_eq!(k.isa_family, LoomIsaFamily::NvidiaMaxwell);
        assert_eq!(k.flags, LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL);
        let hdr = LoomCodeObjectHeader::parse(&k.code_object).unwrap();
        assert_eq!(&hdr.target_isa[..5], b"gm20b");
        let payload = &k.code_object[64..];
        assert_eq!(&payload[0..4], &GM20_MAGIC);
        let gm20 = Gm20bCodeObject::parse_and_verify(payload)
            .expect("embedded GM20 code object must verify CRC32, QMD, and bundle alignment");
        assert_eq!(gm20.qmd.qmd_version(), 6);
        assert_eq!(gm20.qmd.qmd_major_version(), 0);
        assert_eq!(gm20.qmd.program_offset(), GM20_CODE_OFFSET);
        assert!(!gm20.bundles.is_empty());
    }

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let saxpy_src = fs::read_to_string(repo_root.join("runtime/sdk/loom/dinoforge.loom"))
        .expect("must read dinoforge.loom");
    let saxpy_compiled =
        compile_loom_source(&saxpy_src, "gm20b").expect("compile saxpy for gm20b");
    assert_eq!(saxpy_compiled.len(), 1);
    assert_eq!(saxpy_compiled[0].op_id, LOOM_OP_SAXPY_F32);
    assert_eq!(saxpy_compiled[0].flags, LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL);

    let saxpy_gm20 = Gm20bCodeObject::parse_and_verify(&saxpy_compiled[0].code_object[64..])
        .expect("valid saxpy GM20 payload");
    let disasm: Vec<String> = saxpy_gm20
        .bundles
        .iter()
        .flat_map(disassemble_bundle)
        .collect();
    for required_op in [
        "S2R ",
        "XMAD ",
        "ISETP.",
        "LDG.E.32 ",
        "FFMA ",
        "STG.E.32 ",
        "EXIT",
    ] {
        assert!(
            disasm.iter().any(|l| l.contains(required_op)),
            "saxpy gm20b SASS missing '{required_op}' in:\n{}",
            disasm.join("\n")
        );
    }
}
