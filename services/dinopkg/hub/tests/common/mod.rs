#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use dinopkg_core::{
    DpkBuilder, PackageManifest, PackageSignatureEnvelope, SigningKey, key_id_from_pubkey,
};
use dinopkg_hub::{
    ChallengeResponse, GateEvent, HubPki, HubState, PayloadKind, PipelineDispatcher,
    RegisterPublisherRequest, RegistryDb, SubmitPackageRequest, VerificationDispatcher,
    VerificationPipeline, VerifierConfig, compute_websocket_accept, handle_stream,
    publisher_registration_transcript, serve_listener, sign_submission,
};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream,
    ReadBuf, duplex,
};
use tokio::net::{TcpListener, TcpStream};

pub struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    pub fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub enum TestStream {
    Tcp(TcpStream),
    Duplex(DuplexStream),
}

impl AsyncRead for TestStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Duplex(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TestStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Duplex(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Duplex(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Duplex(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub struct TestServer<D: VerificationDispatcher> {
    tcp_addr: Option<SocketAddr>,
    state: HubState<D>,
    max_body_bytes: usize,
}

impl<D: VerificationDispatcher> TestServer<D> {
    pub async fn start(db: RegistryDb, dispatcher: D, max_body_bytes: usize) -> Self {
        Self::start_with_state(HubState::new(db, dispatcher), max_body_bytes).await
    }

    pub async fn start_with_pki(
        db: RegistryDb,
        dispatcher: D,
        pki: HubPki,
        max_body_bytes: usize,
    ) -> Self {
        let state = HubState::with_pki(db, dispatcher, pki).expect("init HubState with PKI");
        Self::start_with_state(state, max_body_bytes).await
    }

    async fn start_with_state(state: HubState<D>, max_body_bytes: usize) -> Self {
        let tcp_addr = if let Ok(listener) = TcpListener::bind("127.0.0.1:0").await {
            let addr = listener.local_addr().expect("local addr");
            if TcpStream::connect(addr).await.is_ok() {
                let st = state.clone();
                tokio::spawn(async move {
                    let _ = serve_listener(listener, st, max_body_bytes).await;
                });
                Some(addr)
            } else {
                drop(listener);
                None
            }
        } else {
            None
        };
        Self {
            tcp_addr,
            state,
            max_body_bytes,
        }
    }

    pub async fn connect(&self) -> TestStream {
        if let Some(addr) = self.tcp_addr {
            let s = TcpStream::connect(addr).await.expect("connect TCP test server");
            return TestStream::Tcp(s);
        }
        let (client, server) = duplex(512 * 1024);
        let st = self.state.clone();
        let max_bytes = self.max_body_bytes;
        tokio::spawn(async move {
            let _ = handle_stream(server, st, max_bytes).await;
        });
        TestStream::Duplex(client)
    }

    pub fn host_header(&self) -> String {
        self.tcp_addr
            .map_or_else(|| "127.0.0.1:8080".to_owned(), |a| a.to_string())
    }
}

pub fn make_pipeline_dispatcher(
    db: &RegistryDb,
    reg_sk: SigningKey,
) -> PipelineDispatcher {
    let cfg = VerifierConfig {
        execute_host_smoke: false,
        registry_origin: db.origin().to_owned(),
        registry_key_id: db.registry_key_id().to_owned(),
        ..VerifierConfig::default()
    };
    let pipeline = VerificationPipeline::new(cfg, reg_sk);
    PipelineDispatcher::with_db(pipeline, db.clone()).expect("hydrate PipelineDispatcher")
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub struct HttpResp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub async fn http_request<D: VerificationDispatcher>(
    srv: &TestServer<D>,
    method: &str,
    path: &str,
    body: &[u8],
) -> HttpResp {
    let mut stream = srv.connect().await;
    let host = srv.host_header();
    let head = if body.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
    };
    stream.write_all(head.as_bytes()).await.expect("write head");
    if !body.is_empty() {
        stream.write_all(body).await.expect("write body");
    }
    stream.flush().await.expect("flush");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");
    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header terminator");
    let hdr_str = core::str::from_utf8(&raw[..hdr_end]).expect("UTF-8 headers");
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    let headers = lines
        .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned())))
        .collect();
    HttpResp {
        status,
        headers,
        body: raw[hdr_end + 4..].to_vec(),
    }
}

pub async fn register_publisher_http<D: VerificationDispatcher>(
    srv: &TestServer<D>,
    publisher_id: &str,
    sk: &SigningKey,
) -> u16 {
    let ch_resp = http_request(
        srv,
        "GET",
        &format!("/v1/publishers/challenge?publisher_id={publisher_id}"),
        &[],
    )
    .await;
    assert_eq!(ch_resp.status, 200);
    let ch: ChallengeResponse = serde_json::from_slice(&ch_resp.body).expect("challenge json");
    let ts = now_ms();
    let pk = sk.verifying_key().to_bytes();
    let transcript = publisher_registration_transcript(publisher_id, &pk, &ch.challenge, ts);
    let sig = sk.sign(&transcript).to_bytes();

    let req = RegisterPublisherRequest {
        publisher_id: publisher_id.to_owned(),
        ed25519_pubkey: hex::encode(pk),
        challenge: ch.challenge,
        timestamp_ms: ts,
        signature: hex::encode(sig),
    };
    let resp = http_request(
        srv,
        "POST",
        "/v1/publishers/register",
        &serde_json::to_vec(&req).unwrap(),
    )
    .await;
    resp.status
}

pub fn build_signed_dpk(
    name: &str,
    version: &str,
    arch: &str,
    publisher_id: &str,
    files: &[(&str, &[u8], bool)],
    sk: &SigningKey,
) -> (PackageManifest, Vec<u8>, PackageSignatureEnvelope) {
    let toml_src = format!(
        "name = \"{name}\"\nversion = \"{version}\"\narch = \"{arch}\"\nabi_version = 1\nlicense = \"MIT\"\ndescription = \"Demo package\"\npublisher_id = \"{publisher_id}\"\n"
    );
    let manifest = PackageManifest::parse_toml(&toml_src).expect("valid manifest");
    let mut builder = DpkBuilder::new(manifest.clone()).expect("builder");
    for (path, data, is_exec) in files {
        let mode = if *is_exec { 0o755 } else { 0o644 };
        builder
            .add_file(*path, mode, *is_exec, data.to_vec())
            .expect("add file");
    }
    let archive = builder.build().expect("build archive");
    let dpk_bytes = archive.to_dpk_bytes().expect("encode dpk");
    let pk = sk.verifying_key().to_bytes();
    let key_id = key_id_from_pubkey(&pk);
    let envelope = PackageSignatureEnvelope::sign_publisher(&manifest, archive.archive_blake3, key_id, sk)
        .expect("sign envelope");
    (manifest, dpk_bytes, envelope)
}

pub fn make_dpk_submit_request(
    manifest: &PackageManifest,
    dpk_bytes: &[u8],
    envelope: PackageSignatureEnvelope,
    nonce: &str,
    ts: u64,
    sk: &SigningKey,
) -> SubmitPackageRequest {
    let payload = dinopkg_hub::SubmissionPayload::DpkBytes(dpk_bytes.to_vec());
    let sub_sig = sign_submission(manifest, &payload, nonce, ts, sk).expect("sign submission");
    SubmitPackageRequest {
        package_name: manifest.name.clone(),
        version: manifest.version.to_string(),
        arch: manifest.arch.as_str().to_owned(),
        publisher_id: manifest.publisher_id.clone(),
        nonce: nonce.to_owned(),
        timestamp_ms: ts,
        envelope: Some(envelope),
        payload_kind: PayloadKind::Dpk,
        dpk_base64: Some(BASE64_STD.encode(dpk_bytes)),
        source_files: None,
        build_spec: None,
        submission_signature: hex::encode(sub_sig),
        x509_cert_pem: None,
        x509_chain_pem: None,
        x509_signature: None,
        artifact_class: None,
    }
}

pub async fn connect_sse_and_collect<D: VerificationDispatcher>(
    srv: &TestServer<D>,
    path: &str,
) -> (Vec<GateEvent>, String) {
    let mut stream = srv.connect().await;
    let host = srv.host_header();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: text/event-stream\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write SSE req");
    stream.flush().await.expect("flush SSE");

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.expect("SSE status");
    assert!(status_line.contains("200"), "expected 200 SSE, got {status_line}");

    let mut content_type = String::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("SSE header");
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if line.to_ascii_lowercase().starts_with("content-type:") {
            content_type = line.clone();
        }
    }
    assert!(
        content_type.contains("text/event-stream"),
        "expected text/event-stream, got {content_type}"
    );

    let mut events = Vec::new();
    let mut cur_event_name: Option<String> = None;
    let mut terminal_status = String::new();

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.expect("read SSE line");
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            cur_event_name = None;
            continue;
        }
        if let Some(ev) = trimmed.strip_prefix("event:") {
            cur_event_name = Some(ev.trim().to_owned());
        } else if let Some(data) = trimmed.strip_prefix("data:") {
            let payload = data.trim();
            if cur_event_name.as_deref() == Some("done") {
                let v: serde_json::Value = serde_json::from_str(payload).unwrap();
                terminal_status = v["status"].as_str().unwrap_or("").to_owned();
                break;
            }
            let ev: GateEvent = serde_json::from_str(payload).expect("parse SSE GateEvent");
            events.push(ev);
        }
    }

    (events, terminal_status)
}

pub async fn connect_ws_and_collect<D: VerificationDispatcher>(
    srv: &TestServer<D>,
    path: &str,
) -> Vec<GateEvent> {
    let mut stream = srv.connect().await;
    let host = srv.host_header();
    let client_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let expected_accept = compute_websocket_accept(client_key);
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {client_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("write WS req");
    stream.flush().await.expect("flush WS req");

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.expect("WS status");
    assert!(status_line.contains("101"), "expected 101 WS, got {status_line}");

    let mut accept_hdr = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("WS header");
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("sec-websocket-accept")
        {
            accept_hdr = Some(v.trim().to_owned());
        }
    }
    assert_eq!(accept_hdr.as_deref(), Some(expected_accept.as_str()));

    let mut events = Vec::new();
    loop {
        let mut hdr = [0u8; 2];
        if reader.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let opcode = hdr[0] & 0x0F;
        let len7 = hdr[1] & 0x7F;
        let payload_len = match len7 {
            126 => {
                let mut ext = [0u8; 2];
                reader.read_exact(&mut ext).await.expect("ws len16");
                u16::from_be_bytes(ext) as usize
            }
            127 => {
                let mut ext = [0u8; 8];
                reader.read_exact(&mut ext).await.expect("ws len64");
                u64::from_be_bytes(ext) as usize
            }
            n => n as usize,
        };
        let mut payload = vec![0u8; payload_len];
        if !payload.is_empty() {
            reader.read_exact(&mut payload).await.expect("ws payload");
        }
        match opcode {
            0x1 => {
                let ev: GateEvent = serde_json::from_slice(&payload).expect("WS GateEvent JSON");
                events.push(ev);
            }
            0x8 => break,
            _ => {}
        }
    }
    events
}

pub fn build_synthetic_elf64(
    e_machine: u16,
    rx_flags: u32,
    code: &[u8],
    rodata: &[u8],
) -> Vec<u8> {
    let phoff = 64usize;
    let code_vaddr = 0x40_0000u64;
    let code_off = 256usize;
    let code_len = code.len().max(16);
    let data_off = code_off + code_len;
    let data_len = rodata.len().max(16);
    let shoff = data_off + data_len;
    let shnum = 3usize;
    let mut buf = vec![0u8; shoff + shnum * 64 + 32];

    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&code_vaddr.to_le_bytes());
    buf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&2u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());

    let p0 = phoff;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[p0 + 4..p0 + 8].copy_from_slice(&rx_flags.to_le_bytes());
    buf[p0 + 8..p0 + 16].copy_from_slice(&(code_off as u64).to_le_bytes());
    buf[p0 + 16..p0 + 24].copy_from_slice(&code_vaddr.to_le_bytes());
    buf[p0 + 24..p0 + 32].copy_from_slice(&code_vaddr.to_le_bytes());
    buf[p0 + 32..p0 + 40].copy_from_slice(&(code_len as u64).to_le_bytes());
    buf[p0 + 40..p0 + 48].copy_from_slice(&(code_len as u64).to_le_bytes());

    let p1 = phoff + 56;
    buf[p1..p1 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes());
    buf[p1 + 8..p1 + 16].copy_from_slice(&(data_off as u64).to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&(code_vaddr + 0x1000).to_le_bytes());
    buf[p1 + 24..p1 + 32].copy_from_slice(&(code_vaddr + 0x1000).to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&(data_len as u64).to_le_bytes());
    buf[p1 + 40..p1 + 48].copy_from_slice(&(data_len as u64).to_le_bytes());

    let s1 = shoff + 64;
    buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes());
    let sh_flags: u64 = if (rx_flags & 2) != 0 { 0x7 } else { 0x6 };
    buf[s1 + 8..s1 + 16].copy_from_slice(&sh_flags.to_le_bytes());
    buf[s1 + 16..s1 + 24].copy_from_slice(&code_vaddr.to_le_bytes());
    buf[s1 + 24..s1 + 32].copy_from_slice(&(code_off as u64).to_le_bytes());
    buf[s1 + 32..s1 + 40].copy_from_slice(&(code_len as u64).to_le_bytes());

    let s2 = shoff + 128;
    buf[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes());
    buf[s2 + 8..s2 + 16].copy_from_slice(&2u64.to_le_bytes());
    buf[s2 + 16..s2 + 24].copy_from_slice(&(code_vaddr + 0x1000).to_le_bytes());
    buf[s2 + 24..s2 + 32].copy_from_slice(&(data_off as u64).to_le_bytes());
    buf[s2 + 32..s2 + 40].copy_from_slice(&(data_len as u64).to_le_bytes());

    buf[code_off..code_off + code.len()].copy_from_slice(code);
    buf[data_off..data_off + rodata.len()].copy_from_slice(rodata);
    buf
}

pub fn encode_source_files(files: BTreeMap<String, Vec<u8>>) -> BTreeMap<String, String> {
    files
        .into_iter()
        .map(|(k, v)| (k, BASE64_STD.encode(v)))
        .collect()
}
