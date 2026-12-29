//! Ephemeral sandbox directory management and zero-network hermetic command runner.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::types::VerifierConfig;

static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) struct SandboxTempDir {
    path: PathBuf,
}

impl SandboxTempDir {
    pub(super) fn create(prefix: &str) -> std::io::Result<Self> {
        let seq = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("dinopkg-verifier-{prefix}-{pid}-{seq}"));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SandboxTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub(super) fn is_forbidden_network_tool(program: &str) -> bool {
    let base = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "curl" | "wget" | "nc" | "ncat" | "ssh" | "scp" | "sftp" | "ftp" | "git"
    )
}

pub(super) fn run_hermetic_command(
    program: &str,
    args: &[String],
    src_dir: &Path,
    out_dir: &Path,
    target_arch: &str,
    config: &VerifierConfig,
) -> std::result::Result<(), String> {
    let mut cmd = build_sandboxed_command(program, args, config.use_os_network_sandbox);
    cmd.current_dir(src_dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin")
        .env("HOME", "/nonexistent")
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .env("CARGO_NET_OFFLINE", "true")
        .env("DINOPKG_HERMETIC", "1")
        .env("TARGET_ARCH", target_arch)
        .env("OUT_DIR", out_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn hermetic build command '{program}': {e}"))?;
    let timeout = Duration::from_millis(config.build_timeout_ms.max(100));
    let start = Instant::now();

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = child.wait_with_output().map_err(|e| e.to_string())?;
                if !status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(format!(
                        "hermetic build '{program}' failed with status {status}: {}",
                        stderr.trim()
                    ));
                }
                return Ok(());
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "hermetic build '{program}' timed out after {} ms",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("error waiting for hermetic build '{program}': {e}")),
        }
    }
}

fn build_sandboxed_command(program: &str, args: &[String], use_os_sandbox: bool) -> Command {
    if use_os_sandbox {
        #[cfg(target_os = "linux")]
        {
            if Path::new("/usr/bin/unshare").exists() {
                let mut cmd = Command::new("/usr/bin/unshare");
                cmd.arg("--net").arg("--map-root-user").arg(program).args(args);
                return cmd;
            }
        }
        #[cfg(target_os = "macos")]
        {
            if Path::new("/usr/bin/sandbox-exec").exists() {
                let mut cmd = Command::new("/usr/bin/sandbox-exec");
                cmd.arg("-p")
                    .arg("(version 1)(allow default)(deny network*)")
                    .arg(program)
                    .args(args);
                return cmd;
            }
        }
    }
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd
}
