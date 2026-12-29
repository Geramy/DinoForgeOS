use std::fs;
use std::io::Write;
use std::ops::ControlFlow;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg::http::{
    ParsedUrl, connect_tls_stream, resolve_https_ca_bundle, stream_sse_over_io, stream_ws_over_io,
};
use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("dinopkg-cli-tls-{tag}-{ns}-{n}"));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_openssl(args: &[&str], cwd: &Path) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("openssl CLI");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn build_tls_fixture(dir: &Path) {
    run_openssl(
        &["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "ca.key"],
        dir,
    );
    run_openssl(
        &[
            "req",
            "-new",
            "-x509",
            "-sha384",
            "-key",
            "ca.key",
            "-subj",
            "/O=DinoForgeOS/CN=DinoForgeOS Root CA",
            "-days",
            "30",
            "-out",
            "ca.crt",
        ],
        dir,
    );

    run_openssl(
        &["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "srv.key"],
        dir,
    );
    run_openssl(
        &[
            "req",
            "-new",
            "-sha384",
            "-key",
            "srv.key",
            "-subj",
            "/O=DinoForgeOS/CN=hub.dinoforge.local",
            "-out",
            "srv.csr",
        ],
        dir,
    );
    fs::write(
        dir.join("srv.ext"),
        "basicConstraints = critical, CA:FALSE\n\
         keyUsage = critical, digitalSignature, keyEncipherment\n\
         extendedKeyUsage = serverAuth\n\
         subjectAltName = DNS:hub.dinoforge.local\n",
    )
    .unwrap();
    run_openssl(
        &[
            "x509",
            "-req",
            "-sha384",
            "-in",
            "srv.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "10",
            "-extfile",
            "srv.ext",
            "-out",
            "srv.crt",
        ],
        dir,
    );

    // Untrusted rogue self-signed cert for negative verification test.
    run_openssl(
        &["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "rogue.key"],
        dir,
    );
    run_openssl(
        &[
            "req",
            "-new",
            "-x509",
            "-sha384",
            "-key",
            "rogue.key",
            "-subj",
            "/CN=hub.dinoforge.local",
            "-days",
            "10",
            "-out",
            "rogue.crt",
        ],
        dir,
    );
}

fn acceptor_for(dir: &Path, crt: &str, key: &str) -> SslAcceptor {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    builder
        .set_certificate_chain_file(dir.join(crt))
        .unwrap();
    builder
        .set_private_key_file(dir.join(key), SslFiletype::PEM)
        .unwrap();
    builder.build()
}

#[test]
fn verifies_https_ca_bundle_resolution_and_wss_url_parsing() {
    let ca = resolve_https_ca_bundle();
    assert!(ca.is_some(), "DinoForgeOS Root CA bundle should resolve in repo");

    let wss = ParsedUrl::parse("wss://hub.dinoforge.org/v1/submissions/sub-1/ws").unwrap();
    assert_eq!(wss.scheme, "wss");
    assert_eq!(wss.port, 443);

    let https = ParsedUrl::parse("https://hub.dinoforge.org/v1/submissions/sub-1/stream").unwrap();
    assert_eq!(https.scheme, "https");
    assert_eq!(https.port, 443);
}

#[test]
fn streams_verified_tls_sse_and_wss_and_rejects_untrusted_cert() {
    let dir = TempDir::new("stream");
    build_tls_fixture(&dir.0);
    let ca_path = dir.0.join("ca.crt");

    // 1. Verified HTTPS SSE stream over TLS
    {
        let acceptor = acceptor_for(&dir.0, "srv.crt", "srv.key");
        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        let server_handle = thread::spawn(move || {
            let mut tls = acceptor.accept(server_sock).expect("tls accept");
            let mut buf = [0u8; 1024];
            let _ = std::io::Read::read(&mut tls, &mut buf);
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            tls.write_all(resp.as_bytes()).unwrap();
            let ev1 = "data: {\"type\":\"started\",\"gate\":1,\"gate_name\":\"Gate 1\"}\n\n";
            let ev2 = "data: {\"type\":\"passed\",\"gate\":6,\"gate_name\":\"Gate 6\",\"summary\":\"ok\"}\n\n";
            for chunk in [ev1, ev2] {
                let frame = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
                tls.write_all(frame.as_bytes()).unwrap();
            }
            tls.write_all(b"0\r\n\r\n").unwrap();
            tls.flush().unwrap();
        });

        let parsed = ParsedUrl::parse("https://hub.dinoforge.local/v1/submissions/s1/stream").unwrap();
        let tls_client = connect_tls_stream(&parsed.host, Some(&ca_path), client_sock).unwrap();
        let mut seen = Vec::new();
        let ok = stream_sse_over_io(&parsed, tls_client, |_ev, data| {
            seen.push(data.to_owned());
            Ok(ControlFlow::Continue(()))
        })
        .unwrap();
        assert!(ok);
        assert_eq!(seen.len(), 2);
        assert!(seen[0].contains("\"gate\":1"));
        assert!(seen[1].contains("\"gate\":6"));
        server_handle.join().unwrap();
    }

    // 2. Verified WSS WebSocket stream over TLS
    {
        let acceptor = acceptor_for(&dir.0, "srv.crt", "srv.key");
        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        let server_handle = thread::spawn(move || {
            let mut tls = acceptor.accept(server_sock).expect("tls accept");
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                let n = std::io::Read::read(&mut tls, &mut tmp).unwrap();
                req_buf.extend_from_slice(&tmp[..n]);
                if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n";
            tls.write_all(head.as_bytes()).unwrap();

            let msg = b"{\"type\":\"passed\",\"gate\":6,\"summary\":\"ws-ok\"}";
            tls.write_all(&[0x81, msg.len() as u8]).unwrap();
            tls.write_all(msg).unwrap();
            tls.write_all(&[0x88, 0x00]).unwrap();
            tls.flush().unwrap();
        });

        let parsed = ParsedUrl::parse("wss://hub.dinoforge.local/v1/submissions/s1/ws").unwrap();
        let tls_client = connect_tls_stream(&parsed.host, Some(&ca_path), client_sock).unwrap();
        let mut frames = Vec::new();
        let ok = stream_ws_over_io(&parsed, tls_client, |text| {
            frames.push(text.to_owned());
            Ok(ControlFlow::Continue(()))
        })
        .unwrap();
        assert!(ok);
        assert_eq!(frames.len(), 1);
        assert!(frames[0].contains("ws-ok"));
        server_handle.join().unwrap();
    }

    // 3. Reject untrusted self-signed server certificate
    {
        let acceptor = acceptor_for(&dir.0, "rogue.crt", "rogue.key");
        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        let server_handle = thread::spawn(move || {
            let _ = acceptor.accept(server_sock);
        });
        let err = connect_tls_stream("hub.dinoforge.local", Some(&ca_path), client_sock);
        assert!(err.is_err(), "untrusted rogue cert MUST fail TLS verification");
        let _ = server_handle.join();
    }
}
