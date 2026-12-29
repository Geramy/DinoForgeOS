//! Strict HTTPS CA trust bundle resolution, native TLS stream connector, and `curl` transport.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode};

use super::client::{HttpResponse, ParsedUrl};
use crate::error::{CliError, Result};

/// Resolves the CA certificate bundle used to strictly verify HTTPS connections
/// (never uses `--insecure`): checks `/etc/ssl/certs/ca-certificates.crt`,
/// `/etc/dinoforge/pki/{root-ca,dinoforge-root-ca}.crt`, and `config/certs/dinoforge-root-ca.crt`.
pub fn resolve_https_ca_bundle() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("DINOFORGE_CA_CERT")
        && !explicit.trim().is_empty()
    {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return Some(p);
        }
    }

    let sys_bundle = Path::new("/etc/ssl/certs/ca-certificates.crt");
    let has_sys = sys_bundle.is_file();
    let dino_root = find_dinoforge_root_ca_path();

    match (has_sys, dino_root) {
        (true, Some(root_ca)) => {
            if let (Ok(mut sys_pem), Ok(root_pem)) =
                (fs::read_to_string(sys_bundle), fs::read_to_string(&root_ca))
            {
                if !sys_pem.ends_with('\n') {
                    sys_pem.push('\n');
                }
                sys_pem.push_str(&root_pem);
                let combined_path = env::temp_dir().join("dinopkg-trusted-ca-bundle.crt");
                if fs::write(&combined_path, sys_pem.as_bytes()).is_ok() {
                    return Some(combined_path);
                }
            }
            Some(sys_bundle.to_path_buf())
        }
        (true, None) => Some(sys_bundle.to_path_buf()),
        (false, Some(root_ca)) => Some(root_ca),
        (false, None) => None,
    }
}

/// Upgrades a connected `TcpStream` to a strictly verified TLS 1.2/1.3 `SslStream`
/// trusting the system CA store and `DinoForgeOS Root CA`.
pub(super) fn connect_tls(parsed: &ParsedUrl, tcp: TcpStream) -> Result<SslStream<TcpStream>> {
    let ca_bundle = resolve_https_ca_bundle();
    connect_tls_stream(&parsed.host, ca_bundle.as_deref(), tcp)
}

/// Upgrades any `Read + Write` stream to a strictly verified TLS 1.2/1.3 `SslStream`.
pub fn connect_tls_stream<S: Read + Write + core::fmt::Debug>(
    host: &str,
    ca_bundle: Option<&Path>,
    stream: S,
) -> Result<SslStream<S>> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(|e| CliError::Http {
        status: 502,
        message: format!("TLS connector initialization failed: {e}"),
    })?;
    builder.set_verify(SslVerifyMode::PEER);
    let _ = builder.set_default_verify_paths();
    if let Some(ca_path) = ca_bundle {
        builder.set_ca_file(ca_path).map_err(|e| CliError::Http {
            status: 502,
            message: format!(
                "failed to load TLS CA bundle '{}': {e}",
                ca_path.display()
            ),
        })?;
    }
    let connector = builder.build();
    connector.connect(host, stream).map_err(|e| CliError::Http {
        status: 502,
        message: format!("TLS handshake to '{host}' failed: {e}"),
    })
}

fn find_dinoforge_root_ca_path() -> Option<PathBuf> {
    for p in [
        Path::new("/etc/dinoforge/pki/root-ca.crt"),
        Path::new("/etc/dinoforge/pki/dinoforge-root-ca.crt"),
    ] {
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }

    if let Ok(cwd) = env::current_dir() {
        let mut cur: Option<&Path> = Some(&cwd);
        while let Some(dir) = cur {
            let cand = dir.join("config/certs/dinoforge-root-ca.crt");
            if cand.is_file() {
                return Some(cand);
            }
            cur = dir.parent();
        }
    }

    let manifest_anc = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut cur: Option<&Path> = Some(manifest_anc);
    while let Some(dir) = cur {
        let cand = dir.join("config/certs/dinoforge-root-ca.crt");
        if cand.is_file() {
            return Some(cand);
        }
        cur = dir.parent();
    }
    None
}

pub(super) fn curl_request(
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse> {
    let mut cmd = Command::new("curl");
    cmd.arg("-sS")
        .arg("-X")
        .arg(method)
        .arg("-w")
        .arg("\n%{http_code}");
    if let Some(cacert) = resolve_https_ca_bundle() {
        cmd.arg("--cacert").arg(cacert);
    }
    for (k, v) in extra_headers {
        cmd.arg("-H").arg(format!("{k}: {v}"));
    }
    if body.is_some() {
        cmd.arg("--data-binary").arg("@-").stdin(Stdio::piped());
    }
    cmd.arg(url).stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        CliError::InvalidArg(format!("HTTPS request to '{url}' requires curl: {e}"))
    })?;
    if let Some(b) = body
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(b)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(CliError::Http {
            status: 502,
            message: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    let stdout = output.stdout;
    let split_pos = stdout
        .iter()
        .rposition(|&b| b == b'\n')
        .unwrap_or(stdout.len());
    let body_bytes = stdout[..split_pos].to_vec();
    let status_str = String::from_utf8_lossy(&stdout[split_pos..]).trim().to_owned();
    let status = status_str.parse::<u16>().unwrap_or(200);
    Ok(HttpResponse {
        status,
        headers: BTreeMap::new(),
        body: body_bytes,
    })
}
