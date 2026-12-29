use dinocfgc::cli::run_dinoctl_args;
use dinocfgc::service::{
    ServiceCmdOptions, ServicePaths, roundtrip_stream, run_service_command_with,
};
use runtime_service_mgr::{DEFAULT_SSHD_UNIT_TOML, GRANTS_DB_PATH, SshAuthMode, parse_ssh_grant};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        / 1_000
        % 1_000_000) as u64;
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let short_tag: String = tag.chars().take(4).collect();
    let dir = std::env::temp_dir().join(format!("df_{short_tag}_{nanos}_{seq}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn dinoctl_service_sshd_offline_fallback_and_grants_preservation() {
    let root = unique_tmp_dir("svc_offline");
    let root_str = root.to_string_lossy().into_owned();
    let services_dir = root.join("config/services");
    let grants_path = root.join(GRANTS_DB_PATH);
    fs::create_dir_all(&services_dir).unwrap();
    fs::create_dir_all(grants_path.parent().unwrap()).unwrap();
    fs::create_dir_all(root.join("run")).unwrap();

    fs::write(services_dir.join("sshd.toml"), DEFAULT_SSHD_UNIT_TOML).unwrap();
    fs::write(
        &grants_path,
        "# grants\ncom.example.browser:net\ncom.example.editor:path:/users/admin/docs\n!deny:com.bad.app:net\n",
    )
    .unwrap();

    // 1. Default status is disabled & consent denied
    let st0 = run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "service".into(),
        "status".into(),
        "sshd".into(),
    ])
    .unwrap();
    assert!(st0.contains("name=sshd"));
    assert!(st0.contains("unit=org.dinoforge.sshd"));
    assert!(st0.contains("enabled=false"));
    assert!(st0.contains("state=Disabled"));
    assert!(st0.contains("consent=denied"));
    assert!(st0.contains("fp=pending"));

    // 2. Reject invalid pubkey or unknown service
    assert!(
        run_dinoctl_args(&[
            "dinoctl".into(),
            "--root".into(),
            root_str.clone(),
            "service".into(),
            "enable".into(),
            "sshd".into(),
            "--pubkey".into(),
            "not-a-valid-key".into(),
        ])
        .is_err()
    );
    assert!(
        run_dinoctl_args(&[
            "dinoctl".into(),
            "--root".into(),
            root_str.clone(),
            "service".into(),
            "status".into(),
            "nonexistent-svc".into(),
        ])
        .is_err()
    );

    // 3. Enable sshd with pubkey & password_and_keys mode
    let pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyForDinoForgeOS admin@test";
    let en = run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "service".into(),
        "enable".into(),
        "sshd".into(),
        "--mode".into(),
        "password_and_keys".into(),
        "--pubkey".into(),
        pubkey.into(),
    ])
    .unwrap();
    assert!(en.contains("OK ENABLED sshd"));

    // Verify grants.db preserves existing kernel grants and adds ssh consent
    let db_txt = fs::read_to_string(&grants_path).unwrap();
    assert!(db_txt.contains("com.example.browser:net"));
    assert!(db_txt.contains("com.example.editor:path:/users/admin/docs"));
    assert!(db_txt.contains("!deny:com.bad.app:net"));
    let rec = parse_ssh_grant(&db_txt, "admin");
    assert!(rec.granted);
    assert_eq!(rec.mode, SshAuthMode::PasswordAndKeys);

    // Verify authorized_keys in both vault and home, and deduplication on repeat
    let vault_ak = root.join("users/admin/vault/.ssh/authorized_keys");
    let home_ak = root.join("users/admin/.ssh/authorized_keys");
    assert_eq!(fs::read_to_string(&vault_ak).unwrap().trim(), pubkey);
    assert_eq!(fs::read_to_string(&home_ak).unwrap().trim(), pubkey);

    run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "service".into(),
        "enable".into(),
        "sshd".into(),
        "--pubkey".into(),
        pubkey.into(),
    ])
    .unwrap();
    assert_eq!(fs::read_to_string(&vault_ak).unwrap().lines().count(), 1);

    // Verify sshd.toml persisted enabled = true & hostkey fp displayed when present
    let unit_txt = fs::read_to_string(services_dir.join("sshd.toml")).unwrap();
    assert!(unit_txt.contains("enabled = true"));
    fs::write(
        root.join("run/ssh_host_ed25519.fp"),
        "SHA256:DinoForgeMockHostKeyFp\n",
    )
    .unwrap();

    let st1 = run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "service".into(),
        "status".into(),
        "org.dinoforge.sshd".into(),
    ])
    .unwrap();
    assert!(st1.contains("enabled=true"));
    assert!(st1.contains("consent=granted"));
    assert!(st1.contains("fp=SHA256:DinoForgeMockHostKeyFp"));

    // 4. Disable sshd revokes consent and sets enabled = false
    let dis = run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "service".into(),
        "disable".into(),
        "sshd".into(),
    ])
    .unwrap();
    assert!(dis.contains("OK DISABLED sshd"));

    let db_after = fs::read_to_string(&grants_path).unwrap();
    assert!(db_after.contains("com.example.browser:net"));
    assert!(!parse_ssh_grant(&db_after, "admin").granted);
    assert!(fs::read_to_string(services_dir.join("sshd.toml"))
        .unwrap()
        .contains("enabled = false"));

    // 5. Subprocess binary invocation
    let bin_out = Command::new(env!("CARGO_BIN_EXE_dinoctl"))
        .args(["--root", &root_str, "service", "status", "sshd"])
        .output()
        .unwrap();
    assert!(bin_out.status.success());
    assert!(String::from_utf8_lossy(&bin_out.stdout).contains("consent=denied"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dinoctl_service_unix_socket_wire_protocol_roundtrip() {
    let root = unique_tmp_dir("svc_sock");
    let run_dir = root.join("run");
    let services_dir = root.join("config/services");
    fs::create_dir_all(&run_dir).unwrap();
    fs::create_dir_all(&services_dir).unwrap();
    fs::write(services_dir.join("sshd.toml"), DEFAULT_SSHD_UNIT_TOML).unwrap();

    let paths = ServicePaths::under_root(&root);
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let log_c = Arc::clone(&log);
    let mut serviced_calls = 0usize;
    let userd_online = Arc::new(AtomicBool::new(true));
    let userd_online_c = Arc::clone(&userd_online);

    let mut roundtrip = |sock: &std::path::Path, req: &str| -> anyhow::Result<Option<String>> {
        let name = sock.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "userd.sock" {
            if !userd_online_c.load(Ordering::Acquire) {
                return Ok(None);
            }
            let (mut client, mut server) = UnixStream::pair()?;
            let log_u = Arc::clone(&log_c);
            let h = thread::spawn(move || {
                let mut buf = [0u8; 512];
                let n = server.read(&mut buf).unwrap();
                let r = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                log_u.lock().unwrap().push(format!("userd:{r}"));
                if r.starts_with("AUTHKEY_ADD ") {
                    server.write_all(b"OK added\n").unwrap();
                } else if r.starts_with("SET_SSH_GRANT ") {
                    server.write_all(b"OK granted=1 mode=keys_only\n").unwrap();
                } else {
                    server.write_all(b"ERR UNKNOWN\n").unwrap();
                }
            });
            let resp = roundtrip_stream(&mut client, req)?;
            h.join().unwrap();
            return Ok(Some(resp));
        }

        if name == "serviced.sock" {
            let idx = serviced_calls;
            serviced_calls += 1;
            let (mut client, mut server) = UnixStream::pair()?;
            let log_s = Arc::clone(&log_c);
            let h = thread::spawn(move || {
                let mut buf = [0u8; 512];
                let n = server.read(&mut buf).unwrap();
                let r = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                log_s.lock().unwrap().push(format!("serviced:{r}"));
                let reply = match idx {
                    0 => "OK ENABLED sshd pid=42 fp=SHA256:TestFp\n",
                    1 => "OK name=sshd unit=org.dinoforge.sshd enabled=true state=Running pid=42 class=background vis=system_only quota=50% wake_ms=2000 crashes=0 consent=granted mode=keys_only fp=SHA256:TestFp\n",
                    2 => "OK DISABLED sshd\n",
                    _ => "ERR CONSENT_REQUIRED\n",
                };
                server.write_all(reply.as_bytes()).unwrap();
            });
            let resp = roundtrip_stream(&mut client, req)?;
            h.join().unwrap();
            return Ok(Some(resp));
        }

        Ok(None)
    };

    let pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockSocketPubKeyTest admin@sock";
    let en = run_service_command_with(
        &paths,
        "enable",
        "sshd",
        &ServiceCmdOptions {
            user: "admin".into(),
            mode: SshAuthMode::KeysOnly,
            pubkey: Some(pubkey.into()),
        },
        &mut roundtrip,
    )
    .unwrap();
    assert!(en.contains("OK ENABLED sshd pid=42 fp=SHA256:TestFp"));

    let st = run_service_command_with(
        &paths,
        "status",
        "sshd",
        &ServiceCmdOptions::default(),
        &mut roundtrip,
    )
    .unwrap();
    assert!(st.contains("state=Running pid=42"));

    userd_online.store(false, Ordering::Release);
    let dis = run_service_command_with(
        &paths,
        "disable",
        "sshd",
        &ServiceCmdOptions::default(),
        &mut roundtrip,
    )
    .unwrap();
    assert!(dis.contains("OK DISABLED sshd"));

    let err = run_service_command_with(
        &paths,
        "enable",
        "sshd",
        &ServiceCmdOptions::default(),
        &mut roundtrip,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("ERR CONSENT_REQUIRED"), "got err: {err}");

    let recorded = log.lock().unwrap();
    assert!(recorded[0].starts_with("userd:AUTHKEY_ADD admin ssh-ed25519 "));
    assert!(recorded[1].starts_with("userd:SET_SSH_GRANT admin enable keys_only "));
    assert_eq!(recorded[2], "serviced:ENABLE sshd");
    assert_eq!(recorded[3], "serviced:STATUS sshd");
    assert_eq!(recorded[4], "serviced:DISABLE sshd");

    let _ = fs::remove_dir_all(&root);
}
