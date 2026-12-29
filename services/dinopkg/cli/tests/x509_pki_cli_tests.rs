use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use dinopkg::cert::{
    CertIssueOptions, CertRevokeOptions, cert_issue_transcript, cert_revoke_transcript,
    run_cert_issue, run_cert_revoke,
};
use dinopkg::check::{CheckOptions, run_check};
use dinopkg::http::resolve_https_ca_bundle;
use dinopkg::init::{InitOptions, ProjectTemplate, run_init};
use dinopkg::keys::{KeygenOptions, run_keygen};
use dinopkg::pack::{PackOptions, run_pack};
use dinopkg::pki::{load_local_pki_store, now_unix_secs};
use dinopkg::submit::{SubmitOptions, run_submit};
use dinopkg_core::x509_pki::{
    ArtifactClass, OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2,
    OID_DINOFORGE_TIER_3, OID_DINOFORGE_TIER_4, X509Certificate,
};
use dinopkg_core::{DinopkgError, DpkArchive, verify_ed25519_strict};
use serde_json::Value;

static PKI_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> TempDirGuard {
    let n = PKI_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("dinopkg-pki-cli-{tag}-{nanos}-{n}"));
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn run_openssl(args: &[&str], cwd: &Path) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("openssl CLI must be available");
    assert!(
        out.status.success(),
        "openssl {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn issue_ca_or_leaf(
    dir: &Path,
    name: &str,
    cn: &str,
    ext_cfg: &str,
    ca_cert: Option<&str>,
    ca_key: Option<&str>,
    serial_hex: &str,
) {
    let key_path = format!("{name}.key");
    let csr_path = format!("{name}.csr");
    let crt_path = format!("{name}.crt");
    let ext_path = format!("{name}.ext");

    run_openssl(
        &[
            "ecparam",
            "-name",
            "secp384r1",
            "-genkey",
            "-noout",
            "-out",
            &key_path,
        ],
        dir,
    );
    fs::write(dir.join(&ext_path), ext_cfg).unwrap();
    run_openssl(
        &[
            "req",
            "-new",
            "-sha384",
            "-key",
            &key_path,
            "-subj",
            &format!("/O=DinoForgeOS/CN={cn}"),
            "-out",
            &csr_path,
        ],
        dir,
    );

    match (ca_cert, ca_key) {
        (None, None) => {
            run_openssl(
                &[
                    "x509",
                    "-req",
                    "-sha384",
                    "-in",
                    &csr_path,
                    "-signkey",
                    &key_path,
                    "-set_serial",
                    serial_hex,
                    "-days",
                    "3650",
                    "-extfile",
                    &ext_path,
                    "-out",
                    &crt_path,
                ],
                dir,
            );
        }
        (Some(cc), Some(ck)) => {
            run_openssl(
                &[
                    "x509",
                    "-req",
                    "-sha384",
                    "-in",
                    &csr_path,
                    "-CA",
                    cc,
                    "-CAkey",
                    ck,
                    "-set_serial",
                    serial_hex,
                    "-days",
                    "365",
                    "-extfile",
                    &ext_path,
                    "-out",
                    &crt_path,
                ],
                dir,
            );
        }
        _ => unreachable!(),
    }
}

fn build_five_tier_ca_fixture(dir: &Path) {
    issue_ca_or_leaf(
        dir,
        "root-ca",
        "DinoForgeOS Root CA",
        "basicConstraints = critical, CA:TRUE, pathlen:1\n\
         keyUsage = critical, keyCertSign, cRLSign\n",
        None,
        None,
        "0x01",
    );

    for (tier, oid, cn) in [
        (0, OID_DINOFORGE_TIER_0, "DinoForgeOS Tier 0 Kernel CA"),
        (1, OID_DINOFORGE_TIER_1, "DinoForgeOS Tier 1 Driver CA"),
        (2, OID_DINOFORGE_TIER_2, "DinoForgeOS Tier 2 System CA"),
        (3, OID_DINOFORGE_TIER_3, "DinoForgeOS Tier 3 App CA"),
    ] {
        let ca_ext = format!(
            "basicConstraints = critical, CA:TRUE, pathlen:0\n\
             keyUsage = critical, keyCertSign, cRLSign\n\
             certificatePolicies = {oid}\n"
        );
        issue_ca_or_leaf(
            dir,
            &format!("tier{tier}"),
            cn,
            &ca_ext,
            Some("root-ca.crt"),
            Some("root-ca.key"),
            &format!("0x1{tier}"),
        );
    }

    // Tier-4 TLS CA + TLS Leaf (forbidden from code signing!)
    let t4_ext = format!(
        "basicConstraints = critical, CA:TRUE, pathlen:0\n\
         keyUsage = critical, keyCertSign, cRLSign\n\
         certificatePolicies = {OID_DINOFORGE_TIER_4}\n"
    );
    issue_ca_or_leaf(
        dir,
        "tier4",
        "DinoForgeOS Tier 4 TLS CA",
        &t4_ext,
        Some("root-ca.crt"),
        Some("root-ca.key"),
        "0x14",
    );
    let tls_leaf_ext = format!(
        "basicConstraints = critical, CA:FALSE\n\
         keyUsage = critical, digitalSignature, keyEncipherment\n\
         extendedKeyUsage = critical, serverAuth, clientAuth\n\
         certificatePolicies = {OID_DINOFORGE_TIER_4}\n"
    );
    issue_ca_or_leaf(
        dir,
        "leaf_tier4_tls",
        "hub.dinoforge.org",
        &tls_leaf_ext,
        Some("tier4.crt"),
        Some("tier4.key"),
        "0x44",
    );

    // Initialize OpenSSL CRL database for tier3 CA.
    fs::create_dir_all(dir.join("crl_db")).unwrap();
    fs::write(dir.join("crl_db/index.txt"), "").unwrap();
    fs::write(dir.join("crl_db/crlnumber"), "01\n").unwrap();
    let ca_cnf = format!(
        "[ ca ]\n\
         default_ca = CA_default\n\
         [ CA_default ]\n\
         database = {db}/index.txt\n\
         crlnumber = {db}/crlnumber\n\
         default_md = sha384\n\
         default_crl_days = 30\n",
        db = dir.join("crl_db").display()
    );
    fs::write(dir.join("ca.cnf"), ca_cnf).unwrap();
    run_openssl(
        &[
            "ca",
            "-config",
            "ca.cnf",
            "-gencrl",
            "-cert",
            "tier3.crt",
            "-keyfile",
            "tier3.key",
            "-out",
            "tier3.crl.pem",
        ],
        dir,
    );
}

struct MockPkiHubState {
    pki_dir: PathBuf,
    next_serial: u64,
    publisher_pubkey: [u8; 32],
    issued_certs: BTreeMap<String, PathBuf>,
    revoked_serials: Vec<String>,
    submissions: Vec<Value>,
}

struct MockPkiHub {
    base_url: String,
    state: Arc<Mutex<MockPkiHubState>>,
}

impl MockPkiHub {
    fn start(pki_dir: PathBuf, publisher_pubkey: [u8; 32]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pki hub");
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockPkiHubState {
            pki_dir,
            next_serial: 0x5000,
            publisher_pubkey,
            issued_certs: BTreeMap::new(),
            revoked_serials: Vec::new(),
            submissions: Vec::new(),
        }));
        let bg = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let st = Arc::clone(&bg);
                thread::spawn(move || handle_pki_hub_conn(stream, st));
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            state,
        }
    }
}

fn handle_pki_hub_conn(mut stream: std::net::TcpStream, state: Arc<Mutex<MockPkiHubState>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or(parts[1]);

    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().unwrap_or(0);
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }

    if method == "POST" && path == "/v1/certs/issue" {
        let req_val: Value = serde_json::from_slice(&body).unwrap();
        let publisher_id = req_val["publisher_id"].as_str().unwrap();
        let common_name = req_val["common_name"].as_str().unwrap();
        let csr_pem = req_val["csr_pem"].as_str().expect("csr_pem required");
        let validity_days = req_val["validity_days"].as_u64().unwrap_or(365) as u32;
        let nonce = req_val["nonce"].as_str().unwrap();
        let ts = req_val["timestamp_ms"].as_u64().unwrap();
        let sig_bytes: [u8; 64] = hex::decode(req_val["signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

        let mut guard = state.lock().unwrap();
        let transcript = cert_issue_transcript(
            publisher_id,
            common_name,
            csr_pem,
            validity_days,
            nonce,
            ts,
        );
        verify_ed25519_strict(&guard.publisher_pubkey, &transcript, &sig_bytes)
            .expect("valid DINOPKG-CERT-ISSUE-V1 signature");

        let serial_num = guard.next_serial;
        guard.next_serial += 1;
        let serial_hex = format!("{serial_num:04x}");
        let pki_dir = guard.pki_dir.clone();

        let csr_file = format!("issued_{serial_hex}.csr");
        let ext_file = format!("issued_{serial_hex}.ext");
        let crt_file = format!("issued_{serial_hex}.crt");
        fs::write(pki_dir.join(&csr_file), csr_pem.as_bytes()).unwrap();
        run_openssl(&["req", "-in", &csr_file, "-noout", "-verify"], &pki_dir);

        let ext_cfg = format!(
            "basicConstraints = critical, CA:FALSE\n\
             keyUsage = critical, digitalSignature\n\
             extendedKeyUsage = critical, codeSigning\n\
             certificatePolicies = {OID_DINOFORGE_TIER_3}\n"
        );
        fs::write(pki_dir.join(&ext_file), ext_cfg).unwrap();
        run_openssl(
            &[
                "x509",
                "-req",
                "-sha384",
                "-in",
                &csr_file,
                "-CA",
                "tier3.crt",
                "-CAkey",
                "tier3.key",
                "-set_serial",
                &format!("0x{serial_hex}"),
                "-days",
                "365",
                "-extfile",
                &ext_file,
                "-out",
                &crt_file,
            ],
            &pki_dir,
        );

        let cert_pem = fs::read_to_string(pki_dir.join(&crt_file)).unwrap();
        let tier3_pem = fs::read_to_string(pki_dir.join("tier3.crt")).unwrap();
        let root_pem = fs::read_to_string(pki_dir.join("root-ca.crt")).unwrap();
        let chain_pem = format!("{tier3_pem}{root_pem}");

        let parsed = X509Certificate::from_pem_or_der(cert_pem.as_bytes()).unwrap();
        let actual_serial = parsed.serial_hex();
        guard
            .issued_certs
            .insert(actual_serial.clone(), pki_dir.join(&crt_file));

        let resp = serde_json::json!({
            "serial_hex": actual_serial,
            "publisher_id": publisher_id,
            "subject_cn": common_name,
            "tier": 3,
            "policy_oid": OID_DINOFORGE_TIER_3,
            "spki_sha256": "00",
            "cert_pem": cert_pem,
            "chain_pem": chain_pem,
            "crl_url": "/v1/pki/crl.pem",
            "issued_at_ms": ts,
            "expires_at_ms": ts + 86_400_000,
        });
        write_resp(&mut stream, 201, "application/json", &serde_json::to_vec(&resp).unwrap());
        return;
    }

    if method == "POST" && path == "/v1/certs/revoke" {
        let req_val: Value = serde_json::from_slice(&body).unwrap();
        let publisher_id = req_val["publisher_id"].as_str().unwrap();
        let serial = req_val["serial_hex"].as_str().unwrap().to_ascii_lowercase();
        let reason = req_val["reason"].as_str().unwrap_or("");
        let nonce = req_val["nonce"].as_str().unwrap();
        let ts = req_val["timestamp_ms"].as_u64().unwrap();
        let sig_bytes: [u8; 64] = hex::decode(req_val["signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

        let mut guard = state.lock().unwrap();
        let transcript = cert_revoke_transcript(publisher_id, &serial, reason, nonce, ts);
        verify_ed25519_strict(&guard.publisher_pubkey, &transcript, &sig_bytes)
            .expect("valid DINOPKG-CERT-REVOKE-V1 signature");

        let pki_dir = guard.pki_dir.clone();
        let cert_path = guard
            .issued_certs
            .get(&serial)
            .cloned()
            .expect("issued cert exists for serial");
        let cert_rel = cert_path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();

        run_openssl(
            &[
                "ca",
                "-config",
                "ca.cnf",
                "-revoke",
                &cert_rel,
                "-cert",
                "tier3.crt",
                "-keyfile",
                "tier3.key",
            ],
            &pki_dir,
        );
        run_openssl(
            &[
                "ca",
                "-config",
                "ca.cnf",
                "-gencrl",
                "-cert",
                "tier3.crt",
                "-keyfile",
                "tier3.key",
                "-out",
                "tier3.crl.pem",
            ],
            &pki_dir,
        );
        guard.revoked_serials.push(serial.clone());
        let resp = serde_json::json!({
            "serial_hex": serial,
            "publisher_id": publisher_id,
            "revoked_at_ms": ts,
            "revoke_reason": reason,
            "crl_number": 2u64,
            "crl_url": "/v1/pki/crl.pem",
        });
        write_resp(&mut stream, 200, "application/json", &serde_json::to_vec(&resp).unwrap());
        return;
    }

    if method == "GET" && path == "/v1/pki/crl.pem" {
        let guard = state.lock().unwrap();
        let crl_bytes = fs::read(guard.pki_dir.join("tier3.crl.pem")).unwrap();
        write_resp(&mut stream, 200, "application/x-pem-file", &crl_bytes);
        return;
    }

    if method == "POST" && path == "/v1/submissions" {
        let req_val: Value = serde_json::from_slice(&body).unwrap();
        let cert_pem = req_val["x509_cert_pem"].as_str().expect("x509_cert_pem");
        let chain_pem = req_val["x509_chain_pem"].as_str().expect("x509_chain_pem");
        let x509_sig_hex = req_val["x509_signature"].as_str().expect("x509_signature");
        assert_eq!(req_val["artifact_class"].as_str(), Some("tier3_app"));
        let dpk_b64 = req_val["dpk_base64"].as_str().expect("dpk_base64");

        let dpk_bytes = base64::engine::general_purpose::STANDARD
            .decode(dpk_b64)
            .unwrap();
        let _archive = DpkArchive::from_dpk_bytes(&dpk_bytes).unwrap();
        let sig_der = hex::decode(x509_sig_hex).unwrap();

        let leaf = X509Certificate::from_pem_or_der(cert_pem.as_bytes()).unwrap();
        let mut intermediates = Vec::new();
        for der in dinopkg_core::x509_pki::parse_pem_blocks(chain_pem, "CERTIFICATE").unwrap() {
            let c = X509Certificate::from_der(&der).unwrap();
            if c.issuer_raw != c.subject_raw {
                intermediates.push(c);
            }
        }

        let mut guard = state.lock().unwrap();
        let store = load_local_pki_store(&guard.pki_dir, now_unix_secs()).unwrap();
        store
            .verify_artifact_signature(
                &leaf,
                &intermediates,
                ArtifactClass::Tier3App,
                &dpk_bytes,
                &sig_der,
                now_unix_secs(),
            )
            .expect("x509 submission signature over raw .dpk bytes & 5-tier chain verify");

        guard.submissions.push(req_val);
        let resp = serde_json::json!({
            "submission_id": "sub-x509-001",
            "status": "accepted",
            "stream_url": "/v1/submissions/sub-x509-001/stream",
            "ws_url": "/v1/submissions/sub-x509-001/ws",
            "status_url": "/v1/submissions/sub-x509-001",
        });
        write_resp(&mut stream, 202, "application/json", &serde_json::to_vec(&resp).unwrap());
        return;
    }

    write_resp(&mut stream, 404, "application/json", b"{\"error\":\"not found\"}");
}

fn write_resp(stream: &mut std::net::TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

#[test]
fn cert_issue_submit_x509_and_crl_revocation_end_to_end() {
    let pki_tmp = temp_dir("ca");
    build_five_tier_ca_fixture(&pki_tmp.0);
    let work = temp_dir("work");

    let ed_res = run_keygen(KeygenOptions {
        out_dir: Some(work.0.join("ed_keys")),
        publisher_id: "org.dinoforge.dev".to_owned(),
        register: false,
        hub_url: String::new(),
        force: false,
        json: false,
    })
    .unwrap();
    let ed_pk: [u8; 32] = hex::decode(&ed_res.ed25519_pubkey)
        .unwrap()
        .try_into()
        .unwrap();
    let hub = MockPkiHub::start(pki_tmp.0.clone(), ed_pk);

    let key_path = work.0.join("pub-x509.key");
    let cert_path = work.0.join("pub-x509.crt");

    // 1. Issue Tier-3 X.509 certificate via `dinopkg cert issue`
    let issued = run_cert_issue(CertIssueOptions {
        publisher_id: "org.dinoforge.dev".to_owned(),
        cn: Some("org.dinoforge.dev".to_owned()),
        key_path: Some(key_path.clone()),
        ed25519_key_path: Some(ed_res.private_key_path.clone()),
        out_path: Some(cert_path.clone()),
        pki_dir: Some(pki_tmp.0.clone()),
        validity_days: Some(365),
        hub_url: hub.base_url.clone(),
    })
    .expect("dinopkg cert issue succeeds");

    assert_eq!(issued.tier_oid, OID_DINOFORGE_TIER_3);
    assert!(issued.cert_path.is_file());
    assert!(issued.chain_path.is_file());
    assert!(issued.key_path.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. Scaffold + pack a project, verify `dinopkg check --cert` passes
    let proj = run_init(InitOptions {
        template: ProjectTemplate::Python,
        name: "pki-demo".to_owned(),
        parent_dir: Some(work.0.clone()),
        publisher_id: None,
        force: false,
    })
    .unwrap();

    let check_rep = run_check(&CheckOptions {
        root_dir: proj.project_dir.clone(),
        target_isas: Some(vec!["gfx1151".to_owned()]),
        cert_path: Some(cert_path.clone()),
        pki_dir: Some(pki_tmp.0.clone()),
        hub_url: Some(hub.base_url.clone()),
        ..Default::default()
    })
    .expect("dinopkg check --cert passes with Tier-3 cert");
    assert_eq!(
        check_rep.pki.as_ref().unwrap().tier_oid,
        OID_DINOFORGE_TIER_3
    );

    let dpk_path = work.0.join("pki-demo.dpk");
    run_pack(PackOptions {
        root_dir: proj.project_dir.clone(),
        manifest_path: None,
        out_path: Some(dpk_path.clone()),
        key_path: None,
        delta_from: None,
        delta_out: None,
    })
    .unwrap();

    // 3. Submit using X.509 cert + ECDSA key -> attaches x509_cert_pem, x509_chain_pem, x509_signature
    let sub = run_submit(SubmitOptions {
        input_path: dpk_path.clone(),
        cert_path: cert_path.clone(),
        key_path: Some(key_path.clone()),
        ed25519_key_path: Some(ed_res.private_key_path.clone()),
        pki_dir: Some(pki_tmp.0.clone()),
        hub_url: hub.base_url.clone(),
        watch: false,
        ..Default::default()
    })
    .expect("dinopkg submit --cert <x509.crt> succeeds");
    assert_eq!(sub.status, "accepted");
    assert_eq!(hub.state.lock().unwrap().submissions.len(), 1);

    // 4. Revoke the issued serial via `dinopkg cert revoke` -> subsequent check & submit MUST FAIL!
    let rev = run_cert_revoke(CertRevokeOptions {
        serial: issued.serial_hex.clone(),
        reason: "key_compromise".to_owned(),
        publisher_id: Some("org.dinoforge.dev".to_owned()),
        ed25519_key_path: Some(ed_res.private_key_path.clone()),
        hub_url: hub.base_url.clone(),
    })
    .expect("dinopkg cert revoke succeeds");
    assert_eq!(rev.serial_hex, issued.serial_hex);

    let check_rev_err = run_check(&CheckOptions {
        root_dir: proj.project_dir,
        target_isas: Some(vec!["gfx1151".to_owned()]),
        cert_path: Some(cert_path.clone()),
        pki_dir: Some(pki_tmp.0.clone()),
        hub_url: Some(hub.base_url.clone()),
        ..Default::default()
    })
    .expect_err("revoked cert must fail dinopkg check");
    assert!(
        matches!(
            check_rev_err,
            dinopkg::error::CliError::Core(DinopkgError::CertificateRevoked(_))
        ),
        "expected CertificateRevoked, got: {check_rev_err}"
    );

    let submit_rev_err = run_submit(SubmitOptions {
        input_path: dpk_path,
        cert_path,
        key_path: Some(key_path),
        pki_dir: Some(pki_tmp.0.clone()),
        hub_url: hub.base_url,
        watch: false,
        ..Default::default()
    })
    .expect_err("revoked cert must fail dinopkg submit");
    assert!(
        matches!(
            submit_rev_err,
            dinopkg::error::CliError::Core(DinopkgError::CertificateRevoked(_))
        ),
        "expected CertificateRevoked, got: {submit_rev_err}"
    );
}

#[test]
fn check_and_submit_enforce_five_tier_policy_rejections() {
    let pki_tmp = temp_dir("policy");
    build_five_tier_ca_fixture(&pki_tmp.0);
    let work = temp_dir("policy-work");

    let ed_res = run_keygen(KeygenOptions {
        out_dir: Some(work.0.join("ed_keys")),
        publisher_id: "org.dinoforge.dev".to_owned(),
        register: false,
        hub_url: String::new(),
        force: false,
        json: false,
    })
    .unwrap();
    let ed_pk: [u8; 32] = hex::decode(&ed_res.ed25519_pubkey)
        .unwrap()
        .try_into()
        .unwrap();
    let hub = MockPkiHub::start(pki_tmp.0.clone(), ed_pk);

    let key3 = work.0.join("tier3.key");
    let cert3 = work.0.join("tier3.crt");

    run_cert_issue(CertIssueOptions {
        publisher_id: "org.dinoforge.dev".to_owned(),
        cn: Some("org.dinoforge.dev".to_owned()),
        key_path: Some(key3.clone()),
        ed25519_key_path: Some(ed_res.private_key_path),
        out_path: Some(cert3.clone()),
        pki_dir: Some(pki_tmp.0.clone()),
        validity_days: Some(365),
        hub_url: hub.base_url,
    })
    .unwrap();

    let proj = run_init(InitOptions {
        template: ProjectTemplate::Python,
        name: "policy-app".to_owned(),
        parent_dir: Some(work.0.clone()),
        publisher_id: None,
        force: false,
    })
    .unwrap();
    let dpk_path = work.0.join("policy-app.dpk");
    run_pack(PackOptions {
        root_dir: proj.project_dir.clone(),
        manifest_path: None,
        out_path: Some(dpk_path.clone()),
        key_path: None,
        delta_from: None,
        delta_out: None,
    })
    .unwrap();

    // 1. Tier-4 TLS certificate MUST be hard-rejected for code signing in `check` & `submit`.
    let tls_cert = pki_tmp.0.join("leaf_tier4_tls.crt");
    let tls_key = pki_tmp.0.join("leaf_tier4_tls.key");

    let tls_check_err = run_check(&CheckOptions {
        root_dir: proj.project_dir.clone(),
        target_isas: Some(vec!["gfx1151".to_owned()]),
        cert_path: Some(tls_cert.clone()),
        pki_dir: Some(pki_tmp.0.clone()),
        ..Default::default()
    })
    .expect_err("Tier-4 TLS cert must be rejected for code signing");
    assert!(
        matches!(
            tls_check_err,
            dinopkg::error::CliError::Core(DinopkgError::PkiPolicyViolation(_))
        ),
        "expected PkiPolicyViolation, got: {tls_check_err}"
    );

    let tls_submit_err = run_submit(SubmitOptions {
        input_path: dpk_path.clone(),
        cert_path: tls_cert,
        key_path: Some(tls_key),
        pki_dir: Some(pki_tmp.0.clone()),
        hub_url: "http://127.0.0.1:1".to_owned(), // Must fail locally BEFORE network!
        watch: false,
        ..Default::default()
    })
    .expect_err("Tier-4 TLS cert must be rejected before upload");
    assert!(
        matches!(
            tls_submit_err,
            dinopkg::error::CliError::Core(DinopkgError::PkiPolicyViolation(_))
        ),
        "expected PkiPolicyViolation, got: {tls_submit_err}"
    );

    // 2. Tier-3 App certificate MUST be hard-rejected on Tier 0 / Tier 1 / Tier 2 artifacts.
    for forbidden_tier in ["tier0", "tier1", "tier2"] {
        let tier_check_err = run_check(&CheckOptions {
            root_dir: proj.project_dir.clone(),
            target_isas: Some(vec!["gfx1151".to_owned()]),
            cert_path: Some(cert3.clone()),
            pki_dir: Some(pki_tmp.0.clone()),
            tier: Some(forbidden_tier.to_owned()),
            ..Default::default()
        })
        .expect_err("Tier-3 cert must not sign Tier 0/1/2");
        assert!(
            matches!(
                tier_check_err,
                dinopkg::error::CliError::Core(DinopkgError::PkiPolicyViolation(_))
            ),
            "expected PkiPolicyViolation for {forbidden_tier}, got: {tier_check_err}"
        );

        let tier_sub_err = run_submit(SubmitOptions {
            input_path: dpk_path.clone(),
            cert_path: cert3.clone(),
            key_path: Some(key3.clone()),
            pki_dir: Some(pki_tmp.0.clone()),
            tier: Some(forbidden_tier.to_owned()),
            hub_url: "http://127.0.0.1:1".to_owned(),
            watch: false,
            ..Default::default()
        })
        .expect_err("Tier-3 cert must be rejected before upload for Tier 0/1/2");
        assert!(
            matches!(
                tier_sub_err,
                dinopkg::error::CliError::Core(DinopkgError::PkiPolicyViolation(_))
            ),
            "expected PkiPolicyViolation for {forbidden_tier}, got: {tier_sub_err}"
        );
    }

    // 3. Direct PkiTrustStore check also confirms Tier-3 cannot verify against Tier0/1/2.
    let store = load_local_pki_store(&pki_tmp.0, now_unix_secs()).unwrap();
    let leaf3 = X509Certificate::from_pem_or_der(&fs::read(&cert3).unwrap()).unwrap();
    assert!(
        store
            .verify_code_signing_chain(&leaf3, &[], ArtifactClass::Tier0Kernel, now_unix_secs())
            .is_err()
    );
}

#[test]
fn repo_config_certs_loads_all_five_tiers_and_resolves_https_ca_bundle() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let certs_dir = repo_root.join("config/certs");
    let now = now_unix_secs();

    let store = load_local_pki_store(&certs_dir, now).expect("load config/certs 5-Tier PKI");
    assert_eq!(store.tier_cas.len(), 5, "all 5 tier CAs must load");

    let ca_bundle = resolve_https_ca_bundle().expect("resolve HTTPS CA bundle");
    let pem = fs::read_to_string(&ca_bundle).expect("read resolved CA bundle");
    assert!(pem.contains("-----BEGIN CERTIFICATE-----"));
}
