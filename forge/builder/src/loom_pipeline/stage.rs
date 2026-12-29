//! Stages AMD GPU firmware blobs and compiled Loom GPU/NPU code objects into `BINFS.PACK`.

use super::compiler::{compile_loom_source_with_tools, find_amdgcn_clang, find_lld};
use super::firmware::{DINOFS_MAX_NAME_LEN, discover_or_synthesize_amdgpu_firmware};
use anyhow::Result;
use forge_manifest::MachineManifest;
use runtime_loom_compiler::BUILTIN_CORE_LOOM_SRC;
use std::fs;
use std::path::Path;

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

    if manifest.loom.enabled && (has_amd_gpu_driver || has_amd_loom_target) || has_amd_gpu_driver {
        let (fw_entries, synthetic) = discover_or_synthesize_amdgpu_firmware(repo_root)?;
        report.amdgpu_firmware_staged = fw_entries.len();
        report.used_synthetic_firmware = synthetic;
        pack_entries.extend(fw_entries);
    }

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
