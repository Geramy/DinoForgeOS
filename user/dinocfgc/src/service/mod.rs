mod ops;

use anyhow::{Context, Result};
use runtime_service_mgr::{GRANTS_DB_PATH, SSHD_HOSTKEY_FP_PATH, SshAuthMode};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use ops::{run_service_command, run_service_command_with};

#[derive(Debug, Clone)]
pub struct ServicePaths {
    pub root: PathBuf,
    pub serviced_sock: PathBuf,
    pub userd_sock: PathBuf,
    pub services_dir: PathBuf,
    pub grants_db: PathBuf,
    pub sshd_fp: PathBuf,
}

impl ServicePaths {
    pub fn system_defaults() -> Self {
        Self::under_root(Path::new("/"))
    }

    pub fn under_root(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            serviced_sock: root.join("run/serviced.sock"),
            userd_sock: root.join("run/userd.sock"),
            services_dir: root.join("config/services"),
            grants_db: root.join(GRANTS_DB_PATH),
            sshd_fp: root.join(SSHD_HOSTKEY_FP_PATH),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCmdOptions {
    pub user: String,
    pub mode: SshAuthMode,
    pub pubkey: Option<String>,
}

impl Default for ServiceCmdOptions {
    fn default() -> Self {
        Self {
            user: "admin".to_string(),
            mode: SshAuthMode::KeysOnly,
            pubkey: None,
        }
    }
}

pub(crate) fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Performs a newline-terminated request/response exchange over a connected stream.
pub fn roundtrip_stream<S: Read + Write>(stream: &mut S, req: &str) -> Result<String> {
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf[..n]).trim().to_string())
}

pub(crate) fn unix_roundtrip(sock_path: &Path, req: &str) -> Result<Option<String>> {
    if !sock_path.exists() {
        return Ok(None);
    }
    let mut stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused | ErrorKind::Unsupported
            ) =>
        {
            return Ok(None);
        }
        Err(e) => {
            return Err(e).with_context(|| format!("failed to connect to {}", sock_path.display()));
        }
    };

    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let resp = roundtrip_stream(&mut stream, req)
        .with_context(|| format!("failed socket exchange with {}", sock_path.display()))?;
    Ok(Some(resp))
}
