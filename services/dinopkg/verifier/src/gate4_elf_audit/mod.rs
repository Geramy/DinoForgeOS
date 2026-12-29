//! Gate 4: ELF64 audit verifying architecture match, strict W^X, and declared capabilities.

mod policy;
mod wx_scan;

use dinopkg_core::{DpkArchive, PackageArch, PackageManifest};
use kernel_core::elf_audit::{EM_AARCH64, EM_RISCV, EM_X86_64, analyze_elf64};

use self::policy::enforce_capability_policy;
use self::wx_scan::{
    ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, check_program_headers_wx, check_section_headers_wx,
    scan_extended_syscalls,
};
use crate::events::{
    DiagnosticSeverity, GateDiagnostic, GateEventSink, emit_diag, emit_log,
};

pub const GATE_NUM: u8 = 4;
pub const GATE_NAME: &str = "ELF64 Audit (W^X & Capability Enforcement)";

pub fn run_gate4(
    submission_id: &str,
    manifest: &PackageManifest,
    archive: &DpkArchive,
    sink: &dyn GateEventSink,
) -> std::result::Result<(), (String, Vec<GateDiagnostic>)> {
    let mut diagnostics = Vec::new();

    emit_log(
        sink,
        submission_id,
        GATE_NUM,
        "Inspecting ELF64 binaries via kernel_core::elf_audit (W^X + declared capability verification)",
        Some(10),
    );

    // 1. Verify all declared entrypoints and service units exist as non-symlink files.
    for ep in &manifest.entrypoints {
        match archive.get(&ep.exec) {
            None => {
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    "Package.toml",
                    1,
                    "G4_MISSING_BINARY",
                    format!("entrypoint '{}' references missing binary '{}'", ep.id, ep.exec),
                ));
            }
            Some(entry) if entry.meta.is_symlink => {
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    ep.exec.clone(),
                    1,
                    "G4_SYMLINK_ENTRYPOINT",
                    format!("entrypoint '{}' binary '{}' must not be a symlink", ep.id, ep.exec),
                ));
            }
            _ => {}
        }
    }

    for unit in &manifest.service_units {
        match archive.get(&unit.exec) {
            None => {
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    "Package.toml",
                    1,
                    "G4_MISSING_BINARY",
                    format!(
                        "service_unit '{}' references missing binary '{}'",
                        unit.name, unit.exec
                    ),
                ));
            }
            Some(entry) if entry.meta.is_symlink => {
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    unit.exec.clone(),
                    1,
                    "G4_SYMLINK_ENTRYPOINT",
                    format!(
                        "service_unit '{}' binary '{}' must not be a symlink",
                        unit.name, unit.exec
                    ),
                ));
            }
            _ => {}
        }
    }

    // 2. Audit every ELF64 binary in the archive.
    let declared_caps = manifest.permissions.implied_caps();
    let mut audited_bins = 0usize;

    for entry in &archive.entries {
        if entry.meta.is_symlink {
            continue;
        }
        let is_elf = entry.data.starts_with(&ELF_MAGIC);
        let is_declared_exec = manifest.entrypoints.iter().any(|e| e.exec == entry.meta.path)
            || manifest.service_units.iter().any(|u| u.exec == entry.meta.path);

        if !is_elf && !is_declared_exec && !entry.meta.is_exec {
            continue;
        }

        if !is_elf {
            // Non-ELF script/text entrypoint is not permitted as a native binary when exec is flagged.
            if is_declared_exec {
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    entry.meta.path.clone(),
                    1,
                    "G4_NOT_ELF64",
                    format!(
                        "declared executable '{}' is not a valid ELF64 binary",
                        entry.meta.path
                    ),
                ));
            }
            continue;
        }

        audited_bins += 1;
        audit_single_elf64(
            submission_id,
            &entry.meta.path,
            &entry.data,
            manifest,
            declared_caps,
            sink,
            &mut diagnostics,
        );
    }

    if audited_bins == 0
        && (!manifest.entrypoints.is_empty() || !manifest.service_units.is_empty())
    {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            "Package.toml",
            1,
            "G4_NO_VALID_ELF",
            "no valid ELF64 binaries found for declared entrypoints/services",
        ));
    }

    for d in &diagnostics {
        emit_diag(sink, submission_id, d);
    }

    let errors: Vec<&GateDiagnostic> = diagnostics
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Error)
        .collect();
    if !errors.is_empty() {
        let first = errors[0];
        let reason = format!(
            "{} ELF audit failure(s) (first in {}: [{}] {})",
            errors.len(),
            first.file,
            first.code,
            first.message
        );
        return Err((reason, diagnostics));
    }

    emit_log(
        sink,
        submission_id,
        GATE_NUM,
        format!("ELF64 audit passed for {audited_bins} binary(ies) (strict W^X & capabilities verified)"),
        Some(100),
    );

    Ok(())
}

fn audit_single_elf64(
    submission_id: &str,
    path: &str,
    elf: &[u8],
    manifest: &PackageManifest,
    declared_caps: u64,
    sink: &dyn GateEventSink,
    diagnostics: &mut Vec<GateDiagnostic>,
) {
    // Validate ELF64 header basics.
    if elf.len() < 64 || elf[0..4] != ELF_MAGIC || elf[4] != ELFCLASS64 || elf[5] != ELFDATA2LSB {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            path,
            1,
            "G4_INVALID_ELF64_HEADER",
            format!("'{path}' is not a valid little-endian ELF64 binary"),
        ));
        return;
    }

    let e_machine = u16::from_le_bytes([elf[18], elf[19]]);
    if !arch_matches_manifest(e_machine, manifest.arch) {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            path,
            1,
            "G4_ARCH_MISMATCH",
            format!(
                "ELF e_machine={e_machine} ({}) does not match declared Package.toml arch '{}'",
                machine_name(e_machine),
                manifest.arch.as_str()
            ),
        ));
    }

    // Strict W^X check across all Program Headers (`PT_LOAD` and `PT_GNU_STACK`).
    check_program_headers_wx(path, elf, diagnostics);

    // Strict W^X check across all Section Headers (`SHF_WRITE | SHF_EXECINSTR`).
    check_section_headers_wx(path, elf, diagnostics);

    // Run real `kernel_core::elf_audit::analyze_elf64`.
    let Some(report) = analyze_elf64(elf) else {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            path,
            1,
            "G4_ELF_AUDIT_FAILED",
            format!("kernel_core::elf_audit::analyze_elf64 rejected malformed ELF64 '{path}'"),
        ));
        return;
    };

    // Extended scan for syscalls >= 128 (`FsFlock`, `FsLink`, `SysConfigApply`, `SysConfigQuery`, `FsIoctl`).
    let ext_syscalls = scan_extended_syscalls(elf, e_machine);

    emit_log(
        sink,
        submission_id,
        GATE_NUM,
        format!(
            "elf_audit '{path}': arch={} syscall_sites={} unresolved={} risk_score={}",
            report.arch_name(),
            report.syscall_sites,
            report.unresolved_sites,
            report.risk_score
        ),
        None,
    );

    enforce_capability_policy(
        path,
        manifest,
        declared_caps,
        &report,
        &ext_syscalls,
        diagnostics,
    );
}

fn arch_matches_manifest(e_machine: u16, arch: PackageArch) -> bool {
    match arch {
        PackageArch::Aarch64 => e_machine == EM_AARCH64,
        PackageArch::X86_64 => e_machine == EM_X86_64,
        PackageArch::Any => matches!(e_machine, EM_AARCH64 | EM_X86_64 | EM_RISCV),
    }
}

fn machine_name(e_machine: u16) -> &'static str {
    match e_machine {
        EM_X86_64 => "x86_64",
        EM_AARCH64 => "aarch64",
        EM_RISCV => "riscv64",
        _ => "unknown",
    }
}
