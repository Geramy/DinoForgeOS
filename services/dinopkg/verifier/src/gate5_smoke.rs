use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dinopkg_core::{DpkArchive, PackageManifest};

use crate::events::{
    DiagnosticSeverity, GateDiagnostic, GateEventSink, emit_diag, emit_log,
};
use crate::types::VerifierConfig;

pub const GATE_NUM: u8 = 5;
pub const GATE_NAME: &str = "Ephemeral Headless Sandbox Smoke Verification";

static SMOKE_SEQ: AtomicU64 = AtomicU64::new(1);

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PF_X: u32 = 1;

struct SmokeTempDir {
    path: PathBuf,
}

impl SmokeTempDir {
    fn create() -> std::io::Result<Self> {
        let seq = SMOKE_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("dinopkg-smoke-{pid}-{seq}"));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SmokeTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn run_gate5(
    submission_id: &str,
    manifest: &PackageManifest,
    archive: &DpkArchive,
    config: &VerifierConfig,
    sink: &dyn GateEventSink,
) -> std::result::Result<(), (String, Vec<GateDiagnostic>)> {
    let mut diagnostics = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(config.smoke_timeout_ms.max(200));

    emit_log(
        sink,
        submission_id,
        GATE_NUM,
        format!(
            "Provisioning ephemeral headless sandbox (timeout={} ms)",
            config.smoke_timeout_ms
        ),
        Some(10),
    );

    let sandbox = SmokeTempDir::create().map_err(|e| {
        let d = GateDiagnostic::error(GATE_NUM, "sandbox", 1, "G5_SANDBOX_IO", e.to_string());
        emit_diag(sink, submission_id, &d);
        diagnostics.push(d);
        (e.to_string(), diagnostics.clone())
    })?;

    archive.unpack_to_dir(sandbox.path()).map_err(|e| {
        let d = GateDiagnostic::error(
            GATE_NUM,
            "package.dpk",
            1,
            "G5_UNPACK_FAILED",
            format!("failed to unpack archive into ephemeral sandbox: {e}"),
        );
        emit_diag(sink, submission_id, &d);
        diagnostics.push(d);
        (e.to_string(), diagnostics.clone())
    })?;

    // 1. Validate sandbox manifest constraints.
    validate_sandbox_constraints(manifest, &mut diagnostics);

    // 2. Validate unpacked entrypoints & service units inside the ephemeral root.
    let mut targets: Vec<(&str, &str)> = Vec::new();
    for ep in &manifest.entrypoints {
        targets.push(("entrypoint", &ep.exec));
    }
    for unit in &manifest.service_units {
        targets.push(("service_unit", &unit.exec));
    }

    for (kind, rel_exec) in &targets {
        if Instant::now() >= deadline {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                *rel_exec,
                1,
                "G5_SMOKE_TIMEOUT",
                "ephemeral smoke verification exceeded timeout budget",
            ));
            break;
        }

        let disk_path = sandbox.path().join(rel_exec);
        match fs::symlink_metadata(&disk_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    diagnostics.push(GateDiagnostic::error(
                        GATE_NUM,
                        *rel_exec,
                        1,
                        "G5_SMOKE_INVALID_FILE",
                        format!("{kind} '{rel_exec}' is not a regular file in unpacked sandbox"),
                    ));
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if (meta.permissions().mode() & 0o111) == 0 {
                        diagnostics.push(GateDiagnostic::error(
                            GATE_NUM,
                            *rel_exec,
                            1,
                            "G5_SMOKE_NOT_EXEC",
                            format!("{kind} '{rel_exec}' lacks executable permission bit"),
                        ));
                    }
                }
            }
            Err(e) => {
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    *rel_exec,
                    1,
                    "G5_SMOKE_MISSING_EXEC",
                    format!("{kind} '{rel_exec}' missing after unpack: {e}"),
                ));
                continue;
            }
        }

        if let Some(entry) = archive.get(rel_exec) {
            verify_elf64_startup_invariants(rel_exec, &entry.data, &mut diagnostics);
        }
    }

    // 3. Optional timeout-bounded host smoke execution for host-native smoke scripts/harnesses.
    if config.execute_host_smoke && diagnostics.is_empty() {
        if let Some(smoke_entry) = archive.get("smoke/verify_host") {
            let smoke_bin = sandbox.path().join(&smoke_entry.meta.path);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if let Err(msg) = run_timeout_bounded_smoke(&smoke_bin, sandbox.path(), remaining) {
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    smoke_entry.meta.path.clone(),
                    1,
                    "G5_SMOKE_EXEC_FAILED",
                    msg,
                ));
            } else {
                emit_log(
                    sink,
                    submission_id,
                    GATE_NUM,
                    "Executed timeout-bounded headless smoke binary cleanly (exit 0)",
                    Some(90),
                );
            }
        } else {
            emit_log(
                sink,
                submission_id,
                GATE_NUM,
                format!(
                    "Verified headless startup invariants and sandbox constraints for {} binary(ies)",
                    targets.len()
                ),
                Some(90),
            );
        }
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
            "Gate 5 smoke check failed at {}: [{}] {}",
            first.file, first.code, first.message
        );
        return Err((reason, diagnostics));
    }

    emit_log(
        sink,
        submission_id,
        GATE_NUM,
        "Ephemeral headless sandbox smoke check passed with clean teardown",
        Some(100),
    );
    Ok(())
}

fn validate_sandbox_constraints(manifest: &PackageManifest, diagnostics: &mut Vec<GateDiagnostic>) {
    if let Some(vmo_mib) = manifest.permissions.fs.max_vmo_mib
        && (vmo_mib == 0 || vmo_mib > 4096)
    {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            "Package.toml",
            1,
            "G5_VMO_LIMIT",
            format!("permissions.fs.max_vmo_mib={vmo_mib} is outside permitted 1..=4096 MiB range"),
        ));
    }

    let forbidden_write_prefixes = [
        "/etc/shadow",
        "/etc/passwd",
        "/boot",
        "/kernel",
        "/sys/kernel",
        "/dev/mem",
        "/dev/kmem",
    ];
    for wp in &manifest.permissions.fs.write_paths {
        if wp == "/" || forbidden_write_prefixes.iter().any(|p| wp.starts_with(p)) {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                "Package.toml",
                1,
                "G5_FORBIDDEN_WRITE_PATH",
                format!("permissions.fs.write_paths entry '{wp}' violates sandbox confinement"),
            ));
        }
    }

    for unit in &manifest.service_units {
        if unit.after.iter().any(|dep| dep == &unit.name) {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                "Package.toml",
                1,
                "G5_SERVICE_CYCLE",
                format!("service_unit '{}' lists itself in 'after'", unit.name),
            ));
        }
    }
}

fn verify_elf64_startup_invariants(
    path: &str,
    elf: &[u8],
    diagnostics: &mut Vec<GateDiagnostic>,
) {
    if elf.len() < 64 {
        return;
    }
    let e_entry = u64::from_le_bytes(elf[24..32].try_into().unwrap());
    let e_phoff = u64::from_le_bytes(elf[32..40].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes(elf[54..56].try_into().unwrap()) as usize;
    let e_phnum = u16::from_le_bytes(elf[56..58].try_into().unwrap()) as usize;

    let mut entry_in_exec_segment = false;
    for i in 0..e_phnum.min(64) {
        let Some(ph) = e_phoff.checked_add(i * e_phentsize) else {
            break;
        };
        if ph + 56 > elf.len() {
            break;
        }
        let p_type = u32::from_le_bytes(elf[ph..ph + 4].try_into().unwrap());
        let p_flags = u32::from_le_bytes(elf[ph + 4..ph + 8].try_into().unwrap());
        let p_offset = u64::from_le_bytes(elf[ph + 8..ph + 16].try_into().unwrap()) as usize;
        let p_vaddr = u64::from_le_bytes(elf[ph + 16..ph + 24].try_into().unwrap());
        let p_filesz = u64::from_le_bytes(elf[ph + 32..ph + 40].try_into().unwrap()) as usize;
        let p_memsz = u64::from_le_bytes(elf[ph + 40..ph + 48].try_into().unwrap());

        if p_type == PT_LOAD && (p_flags & PF_X) != 0 {
            let end_va = p_vaddr.saturating_add(p_memsz);
            if e_entry >= p_vaddr && e_entry < end_va {
                entry_in_exec_segment = true;
            }
        }
        if p_type == PT_INTERP
            && let Some(interp_bytes) = elf.get(p_offset..p_offset.saturating_add(p_filesz).min(elf.len()))
        {
            let nul = interp_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(interp_bytes.len());
            let interp = core::str::from_utf8(&interp_bytes[..nul]).unwrap_or("");
            if interp != "/lib/ld-dino.so" && interp != "/system/lib/ld-dino.so" {
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    path,
                    1,
                    "G5_UNSUPPORTED_INTERP",
                    format!("PT_INTERP '{interp}' is not DinoForgeOS dynamic linker '/lib/ld-dino.so'"),
                ));
            }
        }
    }

    if !entry_in_exec_segment {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            path,
            1,
            "G5_INVALID_ENTRY_POINT",
            format!(
                "ELF64 e_entry={e_entry:#x} does not fall inside any executable PT_LOAD segment"
            ),
        ));
    }
}

fn run_timeout_bounded_smoke(
    bin: &Path,
    sandbox_root: &Path,
    timeout: Duration,
) -> std::result::Result<(), String> {
    let mut child = Command::new(bin)
        .current_dir(sandbox_root)
        .env_clear()
        .env("DINOPKG_SMOKE", "1")
        .env("HOME", "/nonexistent")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch smoke binary: {e}"))?;

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                let out = child.wait_with_output().map_err(|e| e.to_string())?;
                return Err(format!(
                    "smoke binary exited with {status}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "smoke binary timed out after {} ms",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("smoke wait error: {e}")),
        }
    }
}
