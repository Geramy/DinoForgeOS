//! Host GPU Firmware staging (`/firmware/amdgpu/*.bin`) + Install-Time Loom Compiler
//! orchestration (`/sys/loom/<gpu>/*.loom`).
//!
//! All core `#![no_std]` Loom DSL parsing, code object packing/verification, and native
//! multi-architecture GPU/NPU emission is delegated directly to `runtime-loom-compiler`
//! (shared 1:1 with Ring-3 `/bin/loomc`). This module adds host-only firmware discovery,
//! optional external `clang --target=amdgcn-amd-amdhsa` HSACO compilation, and `BINFS.PACK`
//! staging.

use anyhow::{Context, Result, bail};
use forge_manifest::MachineManifest;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub use runtime_loom_compiler::{
    ADRENO_A810_MAGIC, ADRENO_A830_MAGIC, BUILTIN_CORE_LOOM_SRC, CDM_MODE_SIMD32_COHERENT,
    CDM_OP_BARRIER, CDM_OP_COMPUTE_LAUNCH, CDM_OP_STREAM_TERMINATE, CompiledLoomKernel,
    LOOM_FLAG_PAYLOAD_ADRENO_A8XX, LOOM_FLAG_PAYLOAD_AGX_CDM, LOOM_FLAG_PAYLOAD_APPLE_ANE,
    LOOM_FLAG_PAYLOAD_CDNA_ISA, LOOM_FLAG_PAYLOAD_HSACO, LOOM_FLAG_PAYLOAD_ISA,
    LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL, LOOM_FLAG_PAYLOAD_QCOM_HEXAGON,
    LOOM_FLAG_PAYLOAD_XDNA_AIE2P, LOOM_MAGIC, LOOM_OP_FILL_RGBA, LOOM_OP_SAXPY_F32,
    LOOM_OP_VEC_ADD_U32, LOOM_VERSION, LoomCodeObjectHeader, LoomCompileError, LoomExternFn,
    LoomIsaFamily, LoomKernel, LoomKernelFn, LoomModule, LoomParam, LoomStmt, M5_SHADER_MAGIC,
    M5_SIMDGROUP_WIDTH, NPU_MAGIC_AMD_XDNA, NPU_MAGIC_APPLE_ANE5, NPU_MAGIC_QCOM_MBN0,
    SUPPORTED_TARGETS, build_loom_code_object, crc32_ieee, crc32c_sw,
    emit_loom_isa_shader_payload, lower_kernel_to_opencl, parse_loom_source,
};

/// DinoFS maximum path length (`kernel/fs/dino-fs/src/lib.rs`: `MAX_NAME_LEN = 48`).
const DINOFS_MAX_NAME_LEN: usize = 48;
/// Cap system-wide `/lib/firmware/amdgpu` discovery so `BINFS.PACK` never overflows DinoFS inodes.
const MAX_SYSTEM_FW_BLOBS: usize = 16;

/// Synthetic AMD MEC firmware payload marker (allows explicit `synthetic=true` detection).
pub const SYNTHETIC_FW_MARKER: &[u8; 16] = b"DF-GC1151-MEC-V1";
/// Synthetic marker flag stored in extended `gfx_firmware_header_v1_0` bytes 44..48 (`"SYNT"`).
pub const SYNTHETIC_FW_MAGIC_TAG: u32 = u32::from_le_bytes(*b"SYNT");

/// Parses `.loom` DSL source and compiles each `@kernel` for `target_isa`.
///
/// When targeting AMD `gfx*` and a host `amdgcn-amd-amdhsa` `clang` toolchain is installed,
/// emits a real `.hsaco` ELF payload; otherwise delegates directly to the pure `#![no_std]`
/// `runtime-loom-compiler` backend.
pub fn compile_loom_source(src: &str, target_isa: &str) -> Result<Vec<CompiledLoomKernel>> {
    let host_clang = if target_isa.starts_with("gfx") {
        find_amdgcn_clang()
    } else {
        None
    };
    let host_lld = if host_clang.is_some() {
        find_lld()
    } else {
        None
    };
    let work_dir = env::temp_dir().join("dinoforge-loom-compile");
    let _ = fs::create_dir_all(&work_dir);

    compile_loom_source_with_tools(
        src,
        target_isa,
        &work_dir,
        host_clang.as_deref(),
        host_lld.as_deref(),
    )
}

fn compile_loom_source_with_tools(
    src: &str,
    target_isa: &str,
    work_dir: &Path,
    host_clang: Option<&Path>,
    host_lld: Option<&Path>,
) -> Result<Vec<CompiledLoomKernel>> {
    let isa_family = LoomIsaFamily::from_isa(target_isa);

    // Non-AMD targets or hosts without amdgcn clang go straight through `runtime-loom-compiler`.
    let Some(clang_bin) = host_clang.filter(|_| {
        matches!(isa_family, LoomIsaFamily::AmdRdna | LoomIsaFamily::AmdCdna)
    }) else {
        return runtime_loom_compiler::compile_loom_source(src, target_isa)
            .map_err(|e| anyhow::anyhow!("{e}"));
    };

    let module = parse_loom_source(src).map_err(|e| anyhow::anyhow!("{e}"))?;
    if module.kernels.is_empty() {
        bail!("no @kernel functions found in .loom module '{}'", module.name);
    }

    let mut compiled = Vec::with_capacity(module.kernels.len());
    for kernel in &module.kernels {
        let (op_id, wg, vgpr, sgpr) = runtime_loom_compiler::kernel_op_and_layout(&kernel.name);
        let opencl_source = lower_kernel_to_opencl(kernel, wg);
        let artifact_name = format!("{}.loom", kernel.name);

        let (payload, flags, used_clang) = match compile_amdgcn_hsaco(
            clang_bin,
            host_lld,
            work_dir,
            target_isa,
            &artifact_name,
            &opencl_source,
        ) {
            Ok(hsaco) => (hsaco, LOOM_FLAG_PAYLOAD_HSACO, true),
            Err(_) => {
                let (p, f) =
                    runtime_loom_compiler::emit_arch_matched_payload(target_isa, op_id, wg, vgpr);
                (p, f, false)
            }
        };

        let code_object =
            build_loom_code_object(target_isa, op_id, wg, vgpr, sgpr, flags, &payload);
        LoomCodeObjectHeader::parse(&code_object).with_context(|| {
            format!(
                "internal LOOM v1 verification failed for kernel '{}'",
                kernel.name
            )
        })?;

        compiled.push(CompiledLoomKernel {
            name: kernel.name.clone(),
            op_id,
            target_isa: target_isa.to_string(),
            isa_family,
            opencl_source,
            flags,
            used_clang,
            code_object,
        });
    }

    Ok(compiled)
}

/// Exact 32-byte Linux `struct common_firmware_header` (`drivers/gpu/drm/amd/amdgpu/amdgpu_ucode.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommonFirmwareHeader {
    pub size_bytes: u32,
    pub header_size_bytes: u32,
    pub header_version_major: u16,
    pub header_version_minor: u16,
    pub ip_version_major: u16,
    pub ip_version_minor: u16,
    pub ucode_version: u32,
    pub ucode_size_bytes: u32,
    pub ucode_array_offset_bytes: u32,
    pub crc32: u32,
}

const _: () = assert!(core::mem::size_of::<CommonFirmwareHeader>() == 32);

impl CommonFirmwareHeader {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 32 {
            bail!(
                "amdgpu firmware blob too small ({} bytes < 32-byte common_firmware_header)",
                bytes.len()
            );
        }
        let hdr = Self {
            size_bytes: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            header_size_bytes: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            header_version_major: u16::from_le_bytes(bytes[8..10].try_into().unwrap()),
            header_version_minor: u16::from_le_bytes(bytes[10..12].try_into().unwrap()),
            ip_version_major: u16::from_le_bytes(bytes[12..14].try_into().unwrap()),
            ip_version_minor: u16::from_le_bytes(bytes[14..16].try_into().unwrap()),
            ucode_version: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            ucode_size_bytes: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
            ucode_array_offset_bytes: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
            crc32: u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
        };

        if hdr.size_bytes < 32 || (hdr.size_bytes as usize) > bytes.len() {
            bail!(
                "invalid common_firmware_header.size_bytes={} (blob len={})",
                hdr.size_bytes,
                bytes.len()
            );
        }
        if hdr.header_size_bytes < 32 || hdr.header_size_bytes > hdr.size_bytes {
            bail!(
                "invalid common_firmware_header.header_size_bytes={} (size_bytes={})",
                hdr.header_size_bytes,
                hdr.size_bytes
            );
        }
        if hdr.ucode_array_offset_bytes < 32 || (hdr.ucode_array_offset_bytes as usize) > bytes.len()
        {
            bail!(
                "invalid common_firmware_header.ucode_array_offset_bytes={} (blob len={})",
                hdr.ucode_array_offset_bytes,
                bytes.len()
            );
        }
        let ucode_end = (hdr.ucode_array_offset_bytes as u64) + (hdr.ucode_size_bytes as u64);
        if ucode_end > bytes.len() as u64 {
            bail!(
                "common_firmware_header ucode range ({}..{}) exceeds blob len {}",
                hdr.ucode_array_offset_bytes,
                ucode_end,
                bytes.len()
            );
        }
        if hdr.header_version_major == 0 {
            bail!("invalid common_firmware_header.header_version_major=0");
        }
        Ok(hdr)
    }

    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&self.size_bytes.to_le_bytes());
        out[4..8].copy_from_slice(&self.header_size_bytes.to_le_bytes());
        out[8..10].copy_from_slice(&self.header_version_major.to_le_bytes());
        out[10..12].copy_from_slice(&self.header_version_minor.to_le_bytes());
        out[12..14].copy_from_slice(&self.ip_version_major.to_le_bytes());
        out[14..16].copy_from_slice(&self.ip_version_minor.to_le_bytes());
        out[16..20].copy_from_slice(&self.ucode_version.to_le_bytes());
        out[20..24].copy_from_slice(&self.ucode_size_bytes.to_le_bytes());
        out[24..28].copy_from_slice(&self.ucode_array_offset_bytes.to_le_bytes());
        out[28..32].copy_from_slice(&self.crc32.to_le_bytes());
        out
    }
}

/// Summary of firmware blobs and compiled Loom GPU code objects staged into `BINFS.PACK`.
#[derive(Debug, Clone)]
pub struct LoomStageReport {
    pub gpu_artifacts_compiled: usize,
    pub amdgpu_firmware_staged: usize,
    pub used_synthetic_firmware: bool,
    pub used_host_amdgcn_clang: bool,
    pub target_isas: Vec<String>,
}

/// Discovers/validates AMD GPU firmware blobs and compiles install-time Loom GPU/NPU compute
/// code objects from `.loom` DSL sources, appending all staged files directly into `pack_entries`.
pub fn stage_gpu_firmware_and_loom_artifacts(
    repo_root: &Path,
    manifest: &MachineManifest,
    out_dir: &Path,
    pack_entries: &mut Vec<(String, Vec<u8>)>,
) -> Result<LoomStageReport> {
    let has_amd_gpu_driver = manifest
        .drivers
        .fixed
        .iter()
        .any(|d| d.driver.starts_with("amdgpu") || d.driver == "rocjitsu-sim");
    let has_amd_loom_target = manifest
        .loom
        .targets
        .iter()
        .any(|t| t.kind == "gpu" && t.isa.starts_with("gfx"));

    let mut report = LoomStageReport {
        gpu_artifacts_compiled: 0,
        amdgpu_firmware_staged: 0,
        used_synthetic_firmware: false,
        used_host_amdgcn_clang: false,
        target_isas: Vec::new(),
    };

    // 1. Discover & stage real Linux `amdgpu` firmware blobs (`/firmware/amdgpu/*.bin`)
    if manifest.loom.enabled && (has_amd_gpu_driver || has_amd_loom_target) || has_amd_gpu_driver {
        let (fw_entries, synthetic) = discover_or_synthesize_amdgpu_firmware(repo_root)?;
        report.amdgpu_firmware_staged = fw_entries.len();
        report.used_synthetic_firmware = synthetic;
        pack_entries.extend(fw_entries);
    }

    // 2. Compile & stage install-time Loom GPU + NPU code objects (`/sys/loom/<accel>/*.loom`)
    if manifest.loom.enabled {
        let mut accel_targets: Vec<(String, String)> = manifest
            .loom
            .targets
            .iter()
            .filter(|t| t.kind == "gpu" || t.kind == "npu")
            .map(|t| (t.name.clone(), t.isa.clone()))
            .collect();

        if accel_targets.is_empty() {
            accel_targets.push(("gpu0".to_string(), "gfx1151".to_string()));
        }

        let loom_out_dir = out_dir.join("loom-gpu");
        fs::create_dir_all(&loom_out_dir)?;

        let host_clang = find_amdgcn_clang();
        let host_lld = find_lld();

        for (target_name, target_isa) in &accel_targets {
            report.target_isas.push(target_isa.clone());

            let compiled = compile_loom_source_with_tools(
                BUILTIN_CORE_LOOM_SRC,
                target_isa,
                &loom_out_dir,
                host_clang.as_deref(),
                host_lld.as_deref(),
            )?;

            for art in compiled {
                if art.used_clang {
                    report.used_host_amdgcn_clang = true;
                }
                let filename = match art.name.as_str() {
                    "vec_add" => "vec_add.loom",
                    "compositor_fill" => "compositor.loom",
                    other => {
                        let dino_path = format!("sys/loom/{target_name}/{other}.loom");
                        if dino_path.len() <= DINOFS_MAX_NAME_LEN {
                            pack_entries.push((dino_path, art.code_object));
                            report.gpu_artifacts_compiled += 1;
                        }
                        continue;
                    }
                };
                let dino_path = format!("sys/loom/{target_name}/{filename}");
                if dino_path.len() <= DINOFS_MAX_NAME_LEN {
                    pack_entries.push((dino_path, art.code_object));
                    report.gpu_artifacts_compiled += 1;
                }
            }
        }
    }

    if report.gpu_artifacts_compiled > 0 || report.amdgpu_firmware_staged > 0 {
        let isa_summary = if report.target_isas.is_empty() {
            "none".to_string()
        } else {
            report.target_isas.join(",")
        };
        let backend_note = if report.used_host_amdgcn_clang {
            "amdgcn-hsaco"
        } else {
            "loom-isa"
        };
        let fw_note = if report.used_synthetic_firmware {
            "synthetic=true"
        } else {
            "synthetic=false"
        };
        println!(
            "[forge/loom] Compiled {} GPU artifact(s) ({backend_note}) for target={isa_summary} + staged {} amdgpu firmware blob(s) ({fw_note})",
            report.gpu_artifacts_compiled, report.amdgpu_firmware_staged
        );
    }

    Ok(report)
}

/// Searches `<repo_root>/firmware/amdgpu/`, `$DINOFORGE_AMD_FW_DIR`, and `/lib/firmware/amdgpu/`
/// for valid Linux `amdgpu` firmware `.bin` files. Falls back to generating a valid 256-byte
/// `common_firmware_header`-compliant synthetic test blob `firmware/amdgpu/gc_11_5_1_mec.bin`
/// tagged with `synthetic=true` when no real host blobs are present.
pub fn discover_or_synthesize_amdgpu_firmware(
    repo_root: &Path,
) -> Result<(Vec<(String, Vec<u8>)>, bool)> {
    let mut search_dirs: Vec<(PathBuf, bool)> = vec![(repo_root.join("firmware/amdgpu"), false)];
    if let Ok(env_dir) = env::var("DINOFORGE_AMD_FW_DIR")
        && !env_dir.trim().is_empty()
    {
        search_dirs.push((PathBuf::from(env_dir), false));
    }
    search_dirs.push((PathBuf::from("/lib/firmware/amdgpu"), true));

    let entries = discover_amdgpu_firmware_in_dirs(&search_dirs)?;
    if !entries.is_empty() {
        return Ok((entries, false));
    }

    let synthetic_blob = synthesize_gc_11_5_1_mec_firmware();
    CommonFirmwareHeader::parse(&synthetic_blob)
        .context("synthetic gc_11_5_1_mec.bin failed common_firmware_header verification")?;
    Ok((
        vec![("firmware/amdgpu/gc_11_5_1_mec.bin".to_string(), synthetic_blob)],
        true,
    ))
}

/// Scans `(dir, filter_system_prefixes)` pairs in priority order, deduplicating by filename.
pub fn discover_amdgpu_firmware_in_dirs(
    search_dirs: &[(PathBuf, bool)],
) -> Result<Vec<(String, Vec<u8>)>> {
    const SYSTEM_AMD_PREFIXES: &[&str] = &[
        // RDNA 1 / 2 / 3 / 3.5 / 4
        "navi10_",
        "sienna_cichlid_",
        "gc_11_0_",
        "gc_11_5_",
        "gc_12_0_",
        "sdma_6_",
        "sdma_7_",
        "dcn_3_5_",
        "dcn_4_0_",
        // CDNA 1 / 2 / 3 / 4 (MI100 / MI210 / MI250X / MI300A / MI300X / MI350X)
        "arcturus_",
        "aldebaran_",
        "gc_9_4_",
        "gc_9_5_",
        "sdma_4_4_",
        "psp_13_0_",
        "psp_14_0_",
    ];

    let mut staged: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for (dir, is_system_dir) in search_dirs {
        let Ok(read_dir) = fs::read_dir(dir) else {
            continue;
        };

        let mut candidates: Vec<PathBuf> = read_dir
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .filter(|p| p.is_file() && p.extension().is_some_and(|ext| ext == "bin"))
            .collect();
        candidates.sort();

        for path in candidates {
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if *is_system_dir {
                if staged.len() >= MAX_SYSTEM_FW_BLOBS {
                    break;
                }
                if !SYSTEM_AMD_PREFIXES
                    .iter()
                    .any(|prefix| file_name.starts_with(prefix))
                {
                    continue;
                }
            }

            let dino_path = format!("firmware/amdgpu/{file_name}");
            if dino_path.len() > DINOFS_MAX_NAME_LEN || staged.contains_key(&dino_path) {
                continue;
            }

            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            if CommonFirmwareHeader::parse(&bytes).is_ok() {
                staged.insert(dino_path, bytes);
            }
        }
    }

    Ok(staged.into_iter().collect())
}

/// Synthesizes a valid 256-byte Linux `common_firmware_header`-compliant AMD GC 11.5.1 MEC
/// microcode test blob (header version 1.0, IP 11.5, valid IEEE 802.3 CRC32 over ucode payload
/// matching `drv-amdgpu::firmware::ParsedAmdFw::verify_crc32()`, and explicitly tagged synthetic)
/// when real `firmware/amdgpu/` blobs aren't present on disk.
pub fn synthesize_gc_11_5_1_mec_firmware() -> Vec<u8> {
    const TOTAL_SIZE: usize = 256;
    const HEADER_SIZE: usize = 64;
    const UCODE_OFFSET: usize = 64;
    const UCODE_SIZE: usize = TOTAL_SIZE - UCODE_OFFSET; // 192 bytes

    let mut blob = vec![0u8; TOTAL_SIZE];

    // Extended gfx_firmware_header_v1_0 (bytes 32..64)
    blob[32..36].copy_from_slice(&0x0000_0028u32.to_le_bytes()); // ucode_feature_version
    blob[36..40].copy_from_slice(&0x0000_0000u32.to_le_bytes()); // jt_offset
    blob[40..44].copy_from_slice(&0x0000_0000u32.to_le_bytes()); // jt_size
    blob[44..48].copy_from_slice(&SYNTHETIC_FW_MAGIC_TAG.to_le_bytes()); // explicit synthetic=true tag

    // Deterministic synthetic MEC ucode payload (bytes 64..256): tagged header + NOP/ENDPGM dwords
    let payload = &mut blob[UCODE_OFFSET..TOTAL_SIZE];
    payload[0..16].copy_from_slice(SYNTHETIC_FW_MARKER);
    for (i, chunk) in payload[16..].chunks_exact_mut(4).enumerate() {
        let word: u32 = if i + 1 == (UCODE_SIZE - 16) / 4 {
            0xBFB0_0000 // GFX11 s_endpgm
        } else {
            0xBF80_0000 | ((i as u32) & 0xFFFF) // GFX11 s_nop
        };
        chunk.copy_from_slice(&word.to_le_bytes());
    }

    let crc = crc32_ieee(&blob[UCODE_OFFSET..UCODE_OFFSET + UCODE_SIZE]);
    let hdr = CommonFirmwareHeader {
        size_bytes: TOTAL_SIZE as u32,
        header_size_bytes: HEADER_SIZE as u32,
        header_version_major: 1,
        header_version_minor: 0,
        ip_version_major: 11,
        ip_version_minor: 5,
        ucode_version: 0x0001_0501,
        ucode_size_bytes: UCODE_SIZE as u32,
        ucode_array_offset_bytes: UCODE_OFFSET as u32,
        crc32: crc,
    };
    blob[0..32].copy_from_slice(&hdr.to_le_bytes());
    blob
}

/// Returns `true` if `blob` is a synthetic test firmware generated by `forge/builder`.
pub fn is_synthetic_amdgpu_firmware(blob: &[u8]) -> bool {
    if blob.len() < 80 {
        return false;
    }
    let tag = u32::from_le_bytes(blob[44..48].try_into().unwrap());
    tag == SYNTHETIC_FW_MAGIC_TAG && &blob[64..80] == SYNTHETIC_FW_MARKER
}

/// Locates a host `clang` binary that supports `--target=amdgcn-amd-amdhsa`.
fn find_amdgcn_clang() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("/opt/homebrew/opt/llvm/bin/clang"),
        PathBuf::from("/usr/local/opt/llvm/bin/clang"),
        PathBuf::from("/opt/rocm/llvm/bin/clang"),
        PathBuf::from("clang"),
    ];

    for cand in candidates {
        if cand.is_absolute() && !cand.exists() {
            continue;
        }
        let Ok(mut child) = Command::new(&cand)
            .args([
                "--target=amdgcn-amd-amdhsa",
                "-mcpu=gfx1151",
                "-nogpulib",
                "-x",
                "cl",
                "-fsyntax-only",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(b"__kernel void _probe(void) {}\n");
        }
        if let Ok(status) = child.wait()
            && status.success()
        {
            return Some(cand);
        }
    }
    None
}

fn find_lld() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("/opt/homebrew/opt/llvm/bin/ld.lld"),
        PathBuf::from("/opt/homebrew/bin/ld.lld"),
        PathBuf::from("/usr/local/opt/llvm/bin/ld.lld"),
        PathBuf::from("/opt/rocm/llvm/bin/ld.lld"),
        PathBuf::from("ld.lld"),
    ];
    for cand in candidates {
        if cand.is_absolute() {
            if cand.exists() {
                return Some(cand);
            }
        } else if Command::new(&cand)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return Some(cand);
        }
    }
    None
}

/// Compiles an OpenCL C GPU kernel with `clang --target=amdgcn-amd-amdhsa -mcpu=<isa>`
/// and links into a shared `.hsaco` AMDGPU ELF code object when `ld.lld` is present.
fn compile_amdgcn_hsaco(
    clang_bin: &Path,
    lld_bin: Option<&Path>,
    work_dir: &Path,
    target_isa: &str,
    artifact_name: &str,
    cl_source: &str,
) -> Result<Vec<u8>> {
    let stem = artifact_name.trim_end_matches(".loom");
    let cl_path = work_dir.join(format!("{target_isa}_{stem}.cl"));
    let obj_path = work_dir.join(format!("{target_isa}_{stem}.o"));
    let hsaco_path = work_dir.join(format!("{target_isa}_{stem}.hsaco"));

    fs::write(&cl_path, cl_source)?;

    let status = Command::new(clang_bin)
        .args([
            "--target=amdgcn-amd-amdhsa",
            &format!("-mcpu={target_isa}"),
            "-nogpulib",
            "-O2",
            "-x",
            "cl",
            "-c",
        ])
        .arg(&cl_path)
        .arg("-o")
        .arg(&obj_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("failed to invoke {}", clang_bin.display()))?;

    if !status.success() {
        bail!("clang amdgcn compilation failed for {target_isa}/{stem}");
    }

    if let Some(lld) = lld_bin {
        let link_status = Command::new(lld)
            .arg("-shared")
            .arg(&obj_path)
            .arg("-o")
            .arg(&hsaco_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Ok(st) = link_status
            && st.success()
            && let Ok(bytes) = fs::read(&hsaco_path)
            && bytes.starts_with(b"\x7fELF")
        {
            return Ok(bytes);
        }
    }

    let obj_bytes = fs::read(&obj_path)?;
    if !obj_bytes.starts_with(b"\x7fELF") {
        bail!("clang amdgcn output is not a valid ELF object");
    }
    Ok(obj_bytes)
}
