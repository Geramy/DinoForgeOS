use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use dinopkg::check::{CheckOptions, run_check};
use dinopkg::cli::run_with_args;
use dinopkg::error::CliError;
use dinopkg::init::{InitOptions, ProjectTemplate, run_init};
use dinopkg::keys::{
    KeygenOptions, load_certificate, load_signing_key, publisher_registration_transcript, run_keygen,
};
use dinopkg::pack::{PackOptions, run_pack};
use dinopkg::status::{StatusOptions, run_status};
use dinopkg::submit::{SubmitOptions, run_submit, submission_signing_transcript};
use dinopkg_core::{
    DeltaPatch, DpkArchive, PackageManifest, PackageSignatureEnvelope, key_id_from_pubkey,
    verify_ed25519_strict,
};
use serde_json::Value;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("dinopkg-cli-test-{label}-{nanos}-{n}"));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Builds a minimal, structurally valid little-endian ELF64 (aarch64) binary with:
/// - PT_LOAD RX segment (containing optional code bytes)
/// - PT_LOAD RW segment (or optional W^X violation)
/// - .text, .rodata, and .shstrtab sections so `runtime_app_registry::inspect_elf_app` parses it cleanly.
fn build_test_elf64_aarch64(text_code: &[u8], rodata: &[u8], wx_violation: bool) -> Vec<u8> {
    let shstrtab = b"\0.text\0.rodata\0.shstrtab\0";
    let text_off = 64usize + 2 * 56;
    let rodata_off = text_off + text_code.len();
    let shstr_off = rodata_off + rodata.len();
    let shoff = (shstr_off + shstrtab.len() + 7) & !7;
    let total_len = shoff + 4 * 64;

    let mut buf = vec![0u8; total_len];
    // ELF64 header
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
    buf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx

    // Program header 0: PT_LOAD (PF_R | PF_X = 5, or PF_R | PF_W | PF_X = 7 if wx_violation)
    let ph0 = 64usize;
    let ph0_flags: u32 = if wx_violation { 0x7 } else { 0x5 };
    buf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[ph0 + 4..ph0 + 8].copy_from_slice(&ph0_flags.to_le_bytes());
    buf[ph0 + 16..ph0 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[ph0 + 32..ph0 + 40].copy_from_slice(&(text_code.len() as u64).to_le_bytes());
    buf[ph0 + 40..ph0 + 48].copy_from_slice(&(text_code.len() as u64).to_le_bytes());
    buf[ph0 + 48..ph0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    // Program header 1: PT_LOAD (PF_R | PF_W = 6)
    let ph1 = 64usize + 56;
    buf[ph1..ph1 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
    buf[ph1 + 16..ph1 + 24].copy_from_slice(&0x2000u64.to_le_bytes());
    buf[ph1 + 32..ph1 + 40].copy_from_slice(&(rodata.len() as u64).to_le_bytes());
    buf[ph1 + 40..ph1 + 48].copy_from_slice(&(rodata.len() as u64).to_le_bytes());
    buf[ph1 + 48..ph1 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    buf[text_off..text_off + text_code.len()].copy_from_slice(text_code);
    buf[rodata_off..rodata_off + rodata.len()].copy_from_slice(rodata);
    buf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);

    // Section 1: .text (SHT_PROGBITS = 1, SHF_ALLOC | SHF_EXECINSTR = 6)
    let sh1 = shoff + 64;
    buf[sh1..sh1 + 4].copy_from_slice(&1u32.to_le_bytes()); // ".text"
    buf[sh1 + 4..sh1 + 8].copy_from_slice(&1u32.to_le_bytes());
    buf[sh1 + 8..sh1 + 16].copy_from_slice(&6u64.to_le_bytes());
    buf[sh1 + 24..sh1 + 32].copy_from_slice(&(text_off as u64).to_le_bytes());
    buf[sh1 + 32..sh1 + 40].copy_from_slice(&(text_code.len() as u64).to_le_bytes());

    // Section 2: .rodata (SHT_PROGBITS = 1, SHF_ALLOC = 2)
    let sh2 = shoff + 2 * 64;
    buf[sh2..sh2 + 4].copy_from_slice(&7u32.to_le_bytes()); // ".rodata"
    buf[sh2 + 4..sh2 + 8].copy_from_slice(&1u32.to_le_bytes());
    buf[sh2 + 8..sh2 + 16].copy_from_slice(&2u64.to_le_bytes());
    buf[sh2 + 24..sh2 + 32].copy_from_slice(&(rodata_off as u64).to_le_bytes());
    buf[sh2 + 32..sh2 + 40].copy_from_slice(&(rodata.len() as u64).to_le_bytes());

    // Section 3: .shstrtab (SHT_STRTAB = 3)
    let sh3 = shoff + 3 * 64;
    buf[sh3..sh3 + 4].copy_from_slice(&15u32.to_le_bytes()); // ".shstrtab"
    buf[sh3 + 4..sh3 + 8].copy_from_slice(&3u32.to_le_bytes());
    buf[sh3 + 24..sh3 + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
    buf[sh3 + 32..sh3 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

    buf
}

fn aarch64_syscall_code(nr: u16) -> Vec<u8> {
    // movz x8, #nr; svc #0; ret
    let movz: u32 = 0xD280_0008 | (u32::from(nr) << 5);
    let svc: u32 = 0xD400_0001;
    let ret: u32 = 0xD65F_03C0;
    let mut code = Vec::new();
    code.extend_from_slice(&movz.to_le_bytes());
    code.extend_from_slice(&svc.to_le_bytes());
    code.extend_from_slice(&ret.to_le_bytes());
    code
}

#[derive(Clone, Copy)]
enum MockStreamMode {
    SsePass,
    SseReject,
    WsPass,
    PollFallback,
}

struct MockHubState {
    mode: MockStreamMode,
    challenges: BTreeMap<String, String>,
    publishers: BTreeMap<String, [u8; 32]>,
    registered_keys: Vec<Value>,
    submissions: BTreeMap<String, Value>,
    poll_counts: BTreeMap<String, usize>,
}

struct MockHubServer {
    base_url: String,
    state: Arc<Mutex<MockHubState>>,
}

impl MockHubServer {
    fn start(mode: MockStreamMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock hub");
        let addr = listener.local_addr().expect("local addr");
        let state = Arc::new(Mutex::new(MockHubState {
            mode,
            challenges: BTreeMap::new(),
            publishers: BTreeMap::new(),
            registered_keys: Vec::new(),
            submissions: BTreeMap::new(),
            poll_counts: BTreeMap::new(),
        }));
        let state_bg = Arc::clone(&state);

        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let st = Arc::clone(&state_bg);
                thread::spawn(move || {
                    handle_mock_conn(stream, st);
                });
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            state,
        }
    }
}

fn handle_mock_conn(mut stream: std::net::TcpStream, state: Arc<Mutex<MockHubState>>) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let raw_target = parts[1];
    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

    let mut content_len = 0usize;
    let mut ws_key: Option<String> = None;
    loop {
        let mut hline = String::new();
        if reader.read_line(&mut hline).unwrap_or(0) == 0 || hline == "\r\n" || hline == "\n" {
            break;
        }
        if let Some((k, v)) = hline.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            } else if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = Some(v.trim().to_owned());
            }
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }

    if method == "GET" && path == "/v1/publishers/challenge" {
        let pub_id = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("publisher_id="))
            .unwrap_or("unknown")
            .to_owned();
        let challenge = "0123456789abcdef0123456789abcdef".to_owned();
        let mut guard = state.lock().unwrap();
        guard.challenges.insert(challenge.clone(), pub_id);
        let resp = serde_json::json!({
            "challenge": challenge,
            "expires_at_ms": 4_102_444_800_000u64,
        });
        write_json_resp(&mut stream, 200, &resp);
        return;
    }

    if method == "POST" && path == "/v1/publishers/register" {
        let req_val: Value = serde_json::from_slice(&body).expect("valid register JSON");
        let publisher_id = req_val["publisher_id"].as_str().expect("publisher_id");
        let challenge = req_val["challenge"].as_str().expect("challenge");
        let ts = req_val["timestamp_ms"].as_u64().expect("timestamp_ms");
        let pubkey_hex = req_val["ed25519_pubkey"].as_str().expect("ed25519_pubkey");
        let sig_hex = req_val["signature"].as_str().expect("signature");

        let pk_bytes: [u8; 32] = hex::decode(pubkey_hex).unwrap().try_into().unwrap();
        let sig_bytes: [u8; 64] = hex::decode(sig_hex).unwrap().try_into().unwrap();
        let transcript = publisher_registration_transcript(publisher_id, &pk_bytes, challenge, ts);
        verify_ed25519_strict(&pk_bytes, &transcript, &sig_bytes)
            .expect("valid publisher registration signature");

        let key_id = key_id_from_pubkey(&pk_bytes);
        let mut guard = state.lock().unwrap();
        assert_eq!(
            guard.challenges.remove(challenge).as_deref(),
            Some(publisher_id)
        );
        guard.publishers.insert(publisher_id.to_owned(), pk_bytes);
        guard.registered_keys.push(req_val.clone());

        let rec = serde_json::json!({
            "publisher_id": publisher_id,
            "key_id": key_id,
            "ed25519_pubkey": pubkey_hex,
            "status": "active",
            "registered_at": ts / 1000,
            "updated_at": ts / 1000,
        });
        write_json_resp(&mut stream, 201, &rec);
        return;
    }

    if method == "POST" && path == "/v1/submissions" {
        let req_val: Value = serde_json::from_slice(&body).expect("valid submission JSON");
        assert_eq!(req_val["payload_kind"].as_str(), Some("dpk"));
        let dpk_b64 = req_val["dpk_base64"].as_str().expect("dpk_base64");
        let dpk_bytes = base64::engine::general_purpose::STANDARD
            .decode(dpk_b64)
            .expect("decode dpk_base64");
        let archive = DpkArchive::from_dpk_bytes(&dpk_bytes).expect("valid DpkArchive");
        let env: PackageSignatureEnvelope =
            serde_json::from_value(req_val["envelope"].clone()).expect("valid envelope");
        let pk_bytes = {
            let guard = state.lock().unwrap();
            guard
                .publishers
                .get(&archive.manifest.publisher_id)
                .copied()
                .unwrap_or(env.publisher.ed25519_pubkey)
        };
        env.verify_publisher(&archive.manifest, &archive.archive_blake3, Some(&pk_bytes))
            .expect("valid publisher envelope signature");

        let content_b3: [u8; 32] = *blake3::hash(&dpk_bytes).as_bytes();
        let nonce = req_val["nonce"].as_str().unwrap();
        let ts = req_val["timestamp_ms"].as_u64().unwrap();
        let transcript = submission_signing_transcript(
            &archive.manifest_blake3,
            &content_b3,
            &archive.manifest.publisher_id,
            nonce,
            ts,
        );
        let sig_bytes: [u8; 64] = hex::decode(req_val["submission_signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        verify_ed25519_strict(&pk_bytes, &transcript, &sig_bytes)
            .expect("valid submission transcript signature");

        let sub_id = format!("sub-{}", &hex::encode(content_b3)[..12]);
        let mut guard = state.lock().unwrap();
        guard.submissions.insert(
            sub_id.clone(),
            serde_json::json!({
                "submission_id": sub_id,
                "package_name": archive.manifest.name,
                "version": archive.manifest.version.to_string(),
                "arch": archive.manifest.arch.as_str(),
                "publisher_id": archive.manifest.publisher_id,
                "status": "queued",
                "current_gate": 0,
                "diagnostics": [],
                "package_blake3": null,
                "error_message": null,
                "created_at": ts / 1000,
                "updated_at": ts / 1000,
            }),
        );

        let resp = serde_json::json!({
            "submission_id": sub_id,
            "status": "queued",
            "stream_url": format!("/v1/submissions/{sub_id}/stream"),
            "ws_url": format!("/v1/submissions/{sub_id}/ws"),
            "status_url": format!("/v1/submissions/{sub_id}"),
        });
        write_json_resp(&mut stream, 202, &resp);
        return;
    }

    if method == "GET"
        && let Some(rest) = path.strip_prefix("/v1/submissions/")
    {
        if let Some(sub_id) = rest.strip_suffix("/stream") {
            let mode = {
                let guard = state.lock().unwrap();
                guard.mode
            };
            match mode {
                MockStreamMode::PollFallback | MockStreamMode::WsPass => {
                    write_json_resp(
                        &mut stream,
                        404,
                        &serde_json::json!({ "error": "sse disabled" }),
                    );
                }
                MockStreamMode::SsePass => {
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(head.as_bytes());

                    for gate in 1..=6u8 {
                        let ev1 = serde_json::json!({
                            "type": "started",
                            "submission_id": sub_id,
                            "gate": gate,
                            "gate_name": format!("gate_{gate}"),
                            "timestamp_ms": 1000u64 + u64::from(gate)
                        });
                        write_sse_chunk(&mut stream, &format!("data: {ev1}\n\n"));

                        if gate == 6 {
                            let mut guard = state.lock().unwrap();
                            if let Some(entry) = guard.submissions.get_mut(sub_id) {
                                *entry = serde_json::json!({
                                    "submission_id": sub_id,
                                    "package_name": entry["package_name"],
                                    "version": entry["version"],
                                    "arch": entry["arch"],
                                    "publisher_id": entry["publisher_id"],
                                    "status": "accepted",
                                    "current_gate": 6,
                                    "diagnostics": [],
                                    "package_blake3": "abcd",
                                    "error_message": null,
                                    "created_at": 1735417800u64,
                                    "updated_at": 1735417801u64
                                });
                            }
                        }

                        let ev2 = serde_json::json!({
                            "type": "passed",
                            "submission_id": sub_id,
                            "gate": gate,
                            "gate_name": format!("gate_{gate}"),
                            "duration_ms": 12u64,
                            "summary": "verified",
                            "timestamp_ms": 1010u64 + u64::from(gate)
                        });
                        write_sse_chunk(&mut stream, &format!("data: {ev2}\n\n"));
                    }
                    write_sse_chunk(
                        &mut stream,
                        "event: done\ndata: {\"status\":\"accepted\"}\n\n",
                    );
                    let _ = stream.write_all(b"0\r\n\r\n");
                    let _ = stream.flush();
                }
                MockStreamMode::SseReject => {
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(head.as_bytes());
                    let ev = serde_json::json!({
                        "type": "rejected",
                        "submission_id": sub_id,
                        "gate": 2,
                        "gate_name": "static_audit",
                        "reason": "W^X violation in ELF64",
                        "diagnostics": [{
                            "gate": 2,
                            "file": "bin/app",
                            "line": 0,
                            "severity": "error",
                            "code": "WX_VIOLATION",
                            "message": "PT_LOAD PF_W|PF_X forbidden"
                        }],
                        "timestamp_ms": 1020u64
                    });
                    let _ = stream.write_all(format!("data: {ev}\n\n").as_bytes());
                    let _ = stream.flush();
                }
            }
            return;
        }

        if let Some(sub_id) = rest.strip_suffix("/ws") {
            let mode = {
                let guard = state.lock().unwrap();
                guard.mode
            };
            if !matches!(mode, MockStreamMode::WsPass) {
                write_json_resp(
                    &mut stream,
                    404,
                    &serde_json::json!({ "error": "ws disabled" }),
                );
                return;
            }
            let _key = ws_key.unwrap_or_default();
            let handshake = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n";
            let _ = stream.write_all(handshake.as_bytes());
            let mut guard = state.lock().unwrap();
            if let Some(entry) = guard.submissions.get_mut(sub_id) {
                *entry = serde_json::json!({
                    "submission_id": sub_id,
                    "package_name": entry["package_name"],
                    "version": entry["version"],
                    "arch": entry["arch"],
                    "publisher_id": entry["publisher_id"],
                    "status": "accepted",
                    "current_gate": 6,
                    "diagnostics": [],
                    "package_blake3": "abcd",
                    "error_message": null,
                    "created_at": 1735417800u64,
                    "updated_at": 1735417801u64
                });
            }
            drop(guard);
            let ev = serde_json::json!({
                "type": "passed",
                "submission_id": sub_id,
                "gate": 6,
                "gate_name": "transparency_log",
                "duration_ms": 5u64,
                "summary": "ws verified",
                "timestamp_ms": 1060u64
            });
            write_ws_text_frame(&mut stream, &ev.to_string());
            let _ = stream.write_all(&[0x88, 0x02, 0x03, 0xE8]);
            let _ = stream.flush();
            return;
        }

        let sub_id = rest;
        let mut guard = state.lock().unwrap();
        let mode = guard.mode;
        let count = guard.poll_counts.entry(sub_id.to_owned()).or_insert(0);
        *count += 1;
        let cur_count = *count;

        if matches!(mode, MockStreamMode::PollFallback) && cur_count >= 2 {
            let accepted = serde_json::json!({
                "submission_id": sub_id,
                "package_name": "watch-app",
                "version": "0.1.0",
                "arch": "any",
                "publisher_id": "org.dinoforge.dev",
                "status": "accepted",
                "current_gate": 6,
                "diagnostics": [],
                "package_blake3": "abcd",
                "error_message": null,
                "created_at": 1735417800u64,
                "updated_at": 1735417801u64
            });
            guard.submissions.insert(sub_id.to_owned(), accepted);
        }

        if let Some(val) = guard.submissions.get(sub_id).cloned() {
            write_json_resp(&mut stream, 200, &val);
        } else {
            write_json_resp(
                &mut stream,
                404,
                &serde_json::json!({ "error": "not found" }),
            );
        }
        return;
    }

    write_json_resp(
        &mut stream,
        404,
        &serde_json::json!({ "error": "unknown route" }),
    );
}

fn write_ws_text_frame(stream: &mut std::net::TcpStream, text: &str) {
    let payload = text.as_bytes();
    let mut header = Vec::with_capacity(4);
    header.push(0x81);
    if payload.len() < 126 {
        header.push(payload.len() as u8);
    } else {
        header.push(126);
        header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    let _ = stream.write_all(&header);
    let _ = stream.write_all(payload);
    let _ = stream.flush();
}

fn write_json_resp(stream: &mut std::net::TcpStream, status: u16, val: &Value) {
    let body = serde_json::to_vec(val).unwrap();
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        404 => "Not Found",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body);
    let _ = stream.flush();
}

fn write_sse_chunk(stream: &mut std::net::TcpStream, payload: &str) {
    let chunk = format!("{:x}\r\n{payload}\r\n", payload.len());
    let _ = stream.write_all(chunk.as_bytes());
    let _ = stream.flush();
    thread::sleep(Duration::from_millis(5));
}

#[test]
fn keygen_generates_valid_ed25519_and_registers_with_hub() {
    let tmp = TempDirGuard(temp_dir("keygen"));
    let hub = MockHubServer::start(MockStreamMode::SsePass);

    let res = run_keygen(KeygenOptions {
        out_dir: Some(tmp.0.clone()),
        publisher_id: "org.dinoforge.studio".to_owned(),
        register: true,
        hub_url: hub.base_url.clone(),
        force: false,
        json: false,
    })
    .expect("keygen --register succeeds");

    assert!(res.registered);
    assert!(res.private_key_path.is_file());
    assert!(res.public_key_path.is_file());
    let cert_path = res.cert_path.expect("cert file written");
    assert!(cert_path.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&res.private_key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let (sk, key_id, pub_id) = load_signing_key(&res.private_key_path).expect("load key");
    assert_eq!(key_id, res.key_id);
    assert_eq!(pub_id.as_deref(), Some("org.dinoforge.studio"));
    assert_eq!(hex::encode(sk.verifying_key().to_bytes()), res.ed25519_pubkey);

    let cert = load_certificate(&cert_path).expect("load cert");
    assert_eq!(cert.key_id, res.key_id);
    assert_eq!(cert.publisher_id, "org.dinoforge.studio");

    let guard = hub.state.lock().unwrap();
    assert_eq!(guard.registered_keys.len(), 1);
}

#[test]
fn init_scaffolds_all_four_templates_with_valid_manifests_and_shaders() {
    let tmp = TempDirGuard(temp_dir("init"));

    let cases = [
        (ProjectTemplate::CppCmake, "my-cpp-app", "CMakeLists.txt"),
        (ProjectTemplate::Rust, "my-rust-app", "Cargo.toml"),
        (ProjectTemplate::Go, "my-go-app", "go.mod"),
        (ProjectTemplate::Python, "my-py-app", "app.py"),
    ];

    for (tpl, name, expected_file) in cases {
        let res = run_init(InitOptions {
            template: tpl,
            name: name.to_owned(),
            parent_dir: Some(tmp.0.clone()),
            publisher_id: Some("org.example.dev".to_owned()),
            force: false,
        })
        .expect("init template succeeds");

        assert!(res.project_dir.join("Package.toml").is_file());
        assert!(res.project_dir.join(expected_file).is_file());
        assert!(res.project_dir.join("shaders/compute.loom").is_file());

        let manifest_src = fs::read_to_string(res.project_dir.join("Package.toml")).unwrap();
        let manifest = PackageManifest::parse_toml(&manifest_src).expect("valid Package.toml");
        assert_eq!(manifest.name, name);
        assert_eq!(manifest.publisher_id, "org.example.dev");
        assert_eq!(manifest.loom_shaders.len(), 1);

        if tpl == ProjectTemplate::CppCmake {
            let cmake = fs::read_to_string(res.project_dir.join("CMakeLists.txt")).unwrap();
            assert!(cmake.contains("include(DinoForgePackage)"));
            assert!(cmake.contains("dinoforge_package("));
        }

        if tpl == ProjectTemplate::Python {
            // Python entrypoint `app.py` already exists, so `dinopkg check` passes immediately!
            let report = run_check(&CheckOptions {
                root_dir: res.project_dir.clone(),
                manifest_path: None,
                target_isas: Some(vec!["gfx1151".to_owned(), "apple-m5-max-gpu".to_owned()]),
                ..Default::default()
            })
            .expect("python template passes dinopkg check");
            assert_eq!(report.shaders.len(), 1);
            assert_eq!(report.shaders[0].compiled_isas.len(), 2);
        }
    }
}

#[test]
fn check_passes_valid_elf64_and_catches_undeclared_capability_and_wx_violations() {
    let tmp = TempDirGuard(temp_dir("check"));
    let init_res = run_init(InitOptions {
        template: ProjectTemplate::Rust,
        name: "net-probe".to_owned(),
        parent_dir: Some(tmp.0.clone()),
        publisher_id: None,
        force: false,
    })
    .unwrap();

    // Create ELF64 aarch64 binary that invokes syscall 80 (CAP_NET) + has https:// string.
    let bin_dir = init_res.project_dir.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let elf_net = build_test_elf64_aarch64(&aarch64_syscall_code(80), b"https://example.org\0", false);
    fs::write(bin_dir.join("net-probe"), &elf_net).unwrap();

    // 1. Package.toml from template does NOT declare net permission -> MUST FAIL pre-flight!
    let err = run_check(&CheckOptions {
        root_dir: init_res.project_dir.clone(),
        manifest_path: None,
        target_isas: None,
        ..Default::default()
    })
    .expect_err("undeclared CAP_NET must be caught before upload");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("CAP_NET"),
        "expected CAP_NET mismatch message, got: {err_msg}"
    );

    // 2. Declare [permissions.net] allow = true -> MUST PASS check + multi-ISA loomc!
    let mut manifest_src = fs::read_to_string(init_res.project_dir.join("Package.toml")).unwrap();
    manifest_src.push_str("\n[permissions.net]\nallow = true\n");
    fs::write(init_res.project_dir.join("Package.toml"), &manifest_src).unwrap();

    let report = run_check(&CheckOptions {
        root_dir: init_res.project_dir.clone(),
        manifest_path: None,
        target_isas: None,
        ..Default::default()
    })
    .expect("declared CAP_NET + valid W^X + multi-ISA loomc passes");
    assert_eq!(report.binaries.len(), 1);
    assert!(report.binaries[0].wx_ok);
    assert_eq!(report.shaders[0].compiled_isas.len(), 6);

    // 3. Replace binary with W^X violation (PT_LOAD PF_W|PF_X) -> MUST FAIL check!
    let elf_wx = build_test_elf64_aarch64(&aarch64_syscall_code(80), b"ok\0", true);
    fs::write(bin_dir.join("net-probe"), &elf_wx).unwrap();
    let wx_err = run_check(&CheckOptions {
        root_dir: init_res.project_dir.clone(),
        manifest_path: None,
        target_isas: None,
        ..Default::default()
    })
    .expect_err("W^X violation must fail check");
    assert!(wx_err.to_string().contains("W^X violation"));

    // 4. Forbidden postinst key in Package.toml -> MUST FAIL check!
    fs::write(bin_dir.join("net-probe"), &elf_net).unwrap();
    manifest_src.push_str("\npostinst = \"echo pwn\"\n");
    fs::write(init_res.project_dir.join("Package.toml"), &manifest_src).unwrap();
    let hook_err = run_check(&CheckOptions {
        root_dir: init_res.project_dir,
        manifest_path: None,
        target_isas: None,
        ..Default::default()
    })
    .expect_err("postinst script hook must be rejected");
    assert!(hook_err.to_string().contains("postinst"));
}

#[test]
fn pack_produces_deterministic_signed_dpk_and_verifiable_delta() {
    let tmp = TempDirGuard(temp_dir("pack"));
    let keys_dir = tmp.0.join("keys");
    let key_res = run_keygen(KeygenOptions {
        out_dir: Some(keys_dir),
        publisher_id: "org.dinoforge.dev".to_owned(),
        register: false,
        hub_url: String::new(),
        force: false,
        json: false,
    })
    .unwrap();

    let proj = run_init(InitOptions {
        template: ProjectTemplate::Go,
        name: "delta-demo".to_owned(),
        parent_dir: Some(tmp.0.clone()),
        publisher_id: None,
        force: false,
    })
    .unwrap();
    fs::create_dir_all(proj.project_dir.join("bin")).unwrap();
    let elf_v1 = build_test_elf64_aarch64(&aarch64_syscall_code(48), b"v1.0.0-payload\0", false);
    fs::write(proj.project_dir.join("bin/delta-demo"), &elf_v1).unwrap();

    let dpk_v1_a = tmp.0.join("v1a.dpk");
    let dpk_v1_b = tmp.0.join("v1b.dpk");

    let pack_a = run_pack(PackOptions {
        root_dir: proj.project_dir.clone(),
        manifest_path: None,
        out_path: Some(dpk_v1_a.clone()),
        key_path: Some(key_res.private_key_path.clone()),
        delta_from: None,
        delta_out: None,
    })
    .expect("pack v1a");

    let pack_b = run_pack(PackOptions {
        root_dir: proj.project_dir.clone(),
        manifest_path: None,
        out_path: Some(dpk_v1_b.clone()),
        key_path: Some(key_res.private_key_path.clone()),
        delta_from: None,
        delta_out: None,
    })
    .expect("pack v1b");

    let bytes_a = fs::read(&dpk_v1_a).unwrap();
    let bytes_b = fs::read(&dpk_v1_b).unwrap();
    assert_eq!(bytes_a, bytes_b, ".dpk output must be deterministic");
    assert_eq!(pack_a.archive_blake3, pack_b.archive_blake3);

    let archive_v1 = DpkArchive::from_dpk_bytes(&bytes_a).expect("valid v1 DpkArchive");
    let env = pack_a.envelope.expect("signed envelope");
    let pk_bytes: [u8; 32] = hex::decode(&key_res.ed25519_pubkey)
        .unwrap()
        .try_into()
        .unwrap();
    env.verify_publisher(&archive_v1.manifest, &archive_v1.archive_blake3, Some(&pk_bytes))
        .expect("publisher signature verifies");

    // Update version + binary for v2 and create delta from v1.
    let manifest_v2 = fs::read_to_string(proj.project_dir.join("Package.toml"))
        .unwrap()
        .replace("0.1.0", "0.2.0");
    fs::write(proj.project_dir.join("Package.toml"), manifest_v2).unwrap();
    let elf_v2 = build_test_elf64_aarch64(&aarch64_syscall_code(48), b"v2.0.0-payload\0", false);
    fs::write(proj.project_dir.join("bin/delta-demo"), &elf_v2).unwrap();

    let dpk_v2 = tmp.0.join("v2.dpk");
    let pack_v2 = run_pack(PackOptions {
        root_dir: proj.project_dir,
        manifest_path: None,
        out_path: Some(dpk_v2.clone()),
        key_path: Some(key_res.private_key_path),
        delta_from: Some(dpk_v1_a),
        delta_out: None,
    })
    .expect("pack v2 with delta");

    let delta_path = pack_v2.delta_path.expect("delta path produced");
    let patch = DeltaPatch::from_bytes(&fs::read(&delta_path).unwrap()).expect("valid DeltaPatch");
    let reconstructed = patch.apply(&bytes_a).expect("apply delta to v1");
    assert_eq!(reconstructed, fs::read(&dpk_v2).unwrap());
}

#[test]
fn submit_watch_sse_poll_fallback_rejection_and_status_cli() {
    let tmp = TempDirGuard(temp_dir("submit"));
    let hub_sse = MockHubServer::start(MockStreamMode::SsePass);

    let key_res = run_keygen(KeygenOptions {
        out_dir: Some(tmp.0.join("keys")),
        publisher_id: "org.dinoforge.dev".to_owned(),
        register: true,
        hub_url: hub_sse.base_url.clone(),
        force: false,
        json: false,
    })
    .unwrap();
    let cert_path = key_res.cert_path.clone().unwrap();

    // 1. Submit pre-packed .dpk with --watch (SSE streaming Gates 1..=6)
    let proj = run_init(InitOptions {
        template: ProjectTemplate::Python,
        name: "watch-app".to_owned(),
        parent_dir: Some(tmp.0.clone()),
        publisher_id: None,
        force: false,
    })
    .unwrap();
    let dpk_path = tmp.0.join("watch-app.dpk");
    run_pack(PackOptions {
        root_dir: proj.project_dir,
        manifest_path: None,
        out_path: Some(dpk_path.clone()),
        key_path: Some(key_res.private_key_path.clone()),
        delta_from: None,
        delta_out: None,
    })
    .unwrap();

    let sub_res = run_submit(SubmitOptions {
        input_path: dpk_path.clone(),
        cert_path: cert_path.clone(),
        key_path: Some(key_res.private_key_path.clone()),
        manifest_path: None,
        hub_url: hub_sse.base_url.clone(),
        watch: true,
        json: false,
        ..Default::default()
    })
    .expect("submit --watch via SSE succeeds");
    assert_eq!(sub_res.status, "accepted");

    let st = run_status(StatusOptions {
        submission_id: sub_res.submission_id.clone(),
        hub_url: hub_sse.base_url.clone(),
        watch: false,
        json: false,
    })
    .expect("status query succeeds");
    assert_eq!(st.status, "accepted");
    assert_eq!(st.final_gate, Some(6));

    // 2. Submit a raw ELF64 binary directly via CLI dispatcher
    let raw_elf = tmp.0.join("raw-tool");
    fs::write(
        &raw_elf,
        build_test_elf64_aarch64(&aarch64_syscall_code(48), b"raw-elf\0", false),
    )
    .unwrap();
    run_with_args([
        "dinopkg",
        "submit",
        raw_elf.to_str().unwrap(),
        "--cert",
        cert_path.to_str().unwrap(),
        "--key",
        key_res.private_key_path.to_str().unwrap(),
        "--hub",
        &hub_sse.base_url,
        "--watch",
    ])
    .expect("submit raw ELF64 binary via CLI succeeds");

    // 3. Test WebSocket (/v1/submissions/:id/ws) streaming when SSE /stream returns 404
    let hub_ws = MockHubServer::start(MockStreamMode::WsPass);
    let ws_res = run_submit(SubmitOptions {
        input_path: dpk_path.clone(),
        cert_path: cert_path.clone(),
        key_path: Some(key_res.private_key_path.clone()),
        manifest_path: None,
        hub_url: hub_ws.base_url,
        watch: true,
        json: false,
        ..Default::default()
    })
    .expect("submit --watch via WebSocket succeeds");
    assert_eq!(ws_res.status, "accepted");

    // 4. Test polling fallback when both /stream and /ws return 404
    let hub_poll = MockHubServer::start(MockStreamMode::PollFallback);
    let poll_res = run_submit(SubmitOptions {
        input_path: dpk_path.clone(),
        cert_path: cert_path.clone(),
        key_path: Some(key_res.private_key_path.clone()),
        manifest_path: None,
        hub_url: hub_poll.base_url,
        watch: true,
        json: false,
        ..Default::default()
    })
    .expect("submit --watch falls back cleanly to polling");
    assert_eq!(poll_res.status, "accepted");

    // 5. Test gate rejection propagates SubmissionRejected
    let hub_rej = MockHubServer::start(MockStreamMode::SseReject);
    let rej_err = run_submit(SubmitOptions {
        input_path: dpk_path,
        cert_path,
        key_path: Some(key_res.private_key_path),
        manifest_path: None,
        hub_url: hub_rej.base_url,
        watch: true,
        json: false,
        ..Default::default()
    })
    .expect_err("rejected gate must fail submit --watch");
    assert!(matches!(rej_err, CliError::SubmissionRejected { .. }));
}

#[test]
fn cmake_package_plugin_contains_required_macros_and_targets() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let cmake_mod = repo_root.join("ports/cmake/Modules/DinoForgePackage.cmake");
    let content = fs::read_to_string(&cmake_mod).expect("read DinoForgePackage.cmake");
    assert!(content.contains("function(dinoforge_package)"));
    assert!(content.contains("\"dpk\""));
    assert!(content.contains("\"dpk-check\""));
    assert!(content.contains("\"dpk-submit\""));
    assert!(content.contains("[[loom_shaders]]"));
}
