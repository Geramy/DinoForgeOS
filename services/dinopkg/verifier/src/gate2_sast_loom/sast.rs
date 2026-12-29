//! Source SAST scanner checking for hardcoded secrets, forbidden fork/install hooks, and FFI.

use super::GATE_NUM;
use crate::events::GateDiagnostic;

pub(super) fn is_binary_blob(path: &str, data: &[u8]) -> bool {
    if data.starts_with(b"\x7FELF") || data.starts_with(b"LOOM") || data.starts_with(b"DPK1") {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".elf")
        || lower.ends_with(".so")
        || lower.ends_with(".a")
        || lower.ends_with(".o")
        || lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".wasm")
        || data.iter().take(512).any(|&b| b == 0)
}

pub(super) fn scan_source_file(path: &str, text: &str, diagnostics: &mut Vec<GateDiagnostic>) {
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }

        // A. Hardcoded secrets / raw credential leaks.
        if contains_private_key_pem(raw_line) {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                path,
                line_no,
                "G2_SECRET_LEAK",
                "hardcoded private key PEM material detected in source",
            ));
        } else if contains_aws_access_key(raw_line) {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                path,
                line_no,
                "G2_SECRET_LEAK",
                "hardcoded AWS access key literal detected",
            ));
        } else if contains_token_prefix(raw_line) {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                path,
                line_no,
                "G2_SECRET_LEAK",
                "hardcoded API/SCM token detected in source",
            ));
        } else if contains_hardcoded_secret_assignment(raw_line) {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                path,
                line_no,
                "G2_SECRET_LEAK",
                "raw credential or secret literal assignment detected",
            ));
        }

        // B. Forbidden fork() / postinst lifecycle hooks.
        if contains_forbidden_fork(trimmed) {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                path,
                line_no,
                "G2_FORBIDDEN_FORK",
                "forbidden POSIX fork()/vfork() call; DinoForgeOS requires declarative TaskSpawnEx",
            ));
        }
        if contains_forbidden_postinst(trimmed) && !path.eq_ignore_ascii_case("README.md") {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                path,
                line_no,
                "G2_FORBIDDEN_POSTINST",
                "forbidden imperative install hook (postinst/preinst/postrm/prerm) reference",
            ));
        }

        // C. Suspicious FFI / shell command execution / dynamic loader patterns.
        if contains_suspicious_command(trimmed) {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                path,
                line_no,
                "G2_SUSPICIOUS_CMD",
                "suspicious imperative shell/process execution primitive (system/popen/execve/sh)",
            ));
        }
        if contains_suspicious_ffi_dlopen(trimmed) {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                path,
                line_no,
                "G2_SUSPICIOUS_FFI",
                "dynamic code loader FFI call (dlopen/dlsym/LoadLibrary) bypasses static W^X audit",
            ));
        }
        if contains_raw_inline_syscall(trimmed) {
            diagnostics.push(GateDiagnostic::warning(
                GATE_NUM,
                path,
                line_no,
                "G2_RAW_SYSCALL",
                "raw inline syscall assembly detected; will be strictly capability-audited in Gate 4",
            ));
        }
    }
}

fn contains_private_key_pem(line: &str) -> bool {
    line.contains("-----BEGIN RSA PRIVATE KEY-----")
        || line.contains("-----BEGIN EC PRIVATE KEY-----")
        || line.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
        || line.contains("-----BEGIN PRIVATE KEY-----")
}

fn contains_aws_access_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i..].starts_with(b"AKIA") && i + 20 <= bytes.len() {
            let tail = &bytes[i + 4..i + 20];
            if tail
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return true;
            }
        }
    }
    false
}

fn contains_token_prefix(line: &str) -> bool {
    line.contains("ghp_")
        || line.contains("gho_")
        || line.contains("github_pat_")
        || line.contains("glpat-")
        || line.contains("xoxb-")
}

fn contains_hardcoded_secret_assignment(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let sensitive_keys = [
        "api_key",
        "secret_key",
        "private_key",
        "db_password",
        "admin_password",
        "auth_token",
        "access_secret",
        "password",
    ];
    for key in sensitive_keys {
        if let Some(pos) = lower.find(key) {
            // Ensure word boundary before key.
            let prev_ok = pos == 0
                || !lower.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    && lower.as_bytes()[pos - 1] != b'_';
            if !prev_ok {
                continue;
            }
            let after = lower[pos + key.len()..].trim_start();
            if let Some(rhs) = after.strip_prefix('=').or_else(|| after.strip_prefix(':')) {
                let rhs_orig = &line[line.len() - rhs.len()..].trim_start();
                if let Some(quoted) = rhs_orig.strip_prefix('"')
                    && let Some(end_q) = quoted.find('"')
                {
                    let val = &quoted[..end_q];
                    if val.len() >= 6
                        && !val.starts_with('$')
                        && !val.starts_with('<')
                        && !val.eq_ignore_ascii_case("changeme")
                        && !val.eq_ignore_ascii_case("example")
                        && !val.contains("REDACTED")
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn contains_forbidden_fork(line: &str) -> bool {
    has_call_token(line, "fork")
        || has_call_token(line, "vfork")
        || line.contains("pthread_atfork")
        || line.contains("libc::fork")
        || line.contains("nix::unistd::fork")
}

fn contains_forbidden_postinst(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("postinst")
        || lower.contains("preinst")
        || lower.contains("postrm")
        || lower.contains("prerm")
        || lower.contains("dpkg-divert")
}

fn contains_suspicious_command(line: &str) -> bool {
    has_call_token(line, "system")
        || has_call_token(line, "popen")
        || has_call_token(line, "execve")
        || has_call_token(line, "execl")
        || has_call_token(line, "execlp")
        || line.contains("ShellExecute")
        || line.contains("Command::new(\"sh\")")
        || line.contains("Command::new(\"/bin/sh\")")
        || line.contains("Command::new(\"bash\")")
        || line.contains("Command::new(\"/bin/bash\")")
}

fn contains_suspicious_ffi_dlopen(line: &str) -> bool {
    has_call_token(line, "dlopen")
        || has_call_token(line, "dlsym")
        || line.contains("LoadLibraryA(")
        || line.contains("LoadLibraryW(")
}

fn contains_raw_inline_syscall(line: &str) -> bool {
    (line.contains("asm!(") || line.contains("global_asm!("))
        && (line.contains("syscall") || line.contains("svc #0") || line.contains("ecall"))
}

fn has_call_token(line: &str, ident: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = line[start..].find(ident) {
        let pos = start + rel;
        let before_ok = pos == 0 || {
            let b = line.as_bytes()[pos - 1];
            !b.is_ascii_alphanumeric() && b != b'_' && b != b'.'
        };
        let after = &line[pos + ident.len()..];
        let after_ok = after.trim_start().starts_with('(');
        if before_ok && after_ok {
            return true;
        }
        start = pos + ident.len();
    }
    false
}
