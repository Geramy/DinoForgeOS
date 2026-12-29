use core::fmt::Write;
use runtime_loom_ui::{DinoShell, decode_hex, encode_hex};
use runtime_service_mgr::{SSHD_HOSTKEY_FP_PATH, SshAuthMode};
use runtime_syslib::{Console, File};

use crate::util::{FixedBuf, unix_ipc_roundtrip};

pub fn persist_lock_pin_config(shell: &DinoShell) {
    if !shell.pin_configured {
        return;
    }
    let mut salt_hex = [0u8; 32];
    let mut ver_hex = [0u8; 64];
    encode_hex(&shell.pin_salt, &mut salt_hex);
    encode_hex(&shell.pin_verifier, &mut ver_hex);
    let salt_s = core::str::from_utf8(&salt_hex).unwrap_or("");
    let ver_s = core::str::from_utf8(&ver_hex).unwrap_or("");
    let mut out_cfg = FixedBuf::<224>::new();
    let _ = writeln!(out_cfg, "salt = {:?}", salt_s);
    let _ = writeln!(out_cfg, "verifier = {:?}", ver_s);
    let _ = writeln!(out_cfg, "fp = {}", shell.fp_progress >= 100);
    if let Ok(f) = File::create("config/lock.pin") {
        let _ = f.write(out_cfg.as_str().as_bytes());
    }
}

pub fn load_lock_pin_config(shell: &mut DinoShell) -> bool {
    let mut raw = [0u8; 256];
    let Ok(f) = File::open("config/lock.pin") else {
        return false;
    };
    let Ok(n) = f.read(&mut raw, 0) else {
        return false;
    };
    let text = core::str::from_utf8(&raw[..n]).unwrap_or("");
    let mut salt = [0u8; 16];
    let mut ver = [0u8; 32];
    let mut has_salt = false;
    let mut has_ver = false;
    let mut fp_on = true;
    for line in text.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            if key == "salt" {
                has_salt = decode_hex(val, &mut salt);
            } else if key == "verifier" {
                has_ver = decode_hex(val, &mut ver);
            } else if key == "fp" {
                fp_on = val == "true";
            }
        }
    }
    if has_salt && has_ver {
        shell.load_persisted_pin(salt, ver, fp_on);
        true
    } else {
        false
    }
}

pub fn refresh_ssh_status_from_daemons(shell: &mut DinoShell) {
    let mut fp_buf = [0u8; 96];
    let mut fp_val = FixedBuf::<64>::new();
    if let Ok(f) = File::open(SSHD_HOSTKEY_FP_PATH)
        && let Ok(n) = f.read(&mut fp_buf, 0)
        && let Ok(s) = core::str::from_utf8(&fp_buf[..n])
    {
        let t = s.trim();
        if !t.is_empty() {
            let _ = fp_val.write_str(t);
        }
    }
    let mut resp = [0u8; 256];
    if let Some(n) = unix_ipc_roundtrip("/run/serviced.sock", "STATUS sshd\n", &mut resp)
        && let Ok(line) = core::str::from_utf8(&resp[..n])
    {
        let enabled = line.contains("enabled=true");
        let running = line.contains("state=Running") || line.contains("state=Throttled");
        let pwd_auth = line.contains("mode=password_and_keys");
        if let Some(pos) = line.find("fp=") {
            let raw_fp = line[pos + 3..].split_whitespace().next().unwrap_or("");
            if !raw_fp.is_empty() && raw_fp != "pending" && raw_fp != "-" {
                fp_val.len = 0;
                let _ = fp_val.write_str(raw_fp);
            }
        }
        let fp_opt = if fp_val.len > 0 { Some(fp_val.as_str()) } else { None };
        shell.sync_ssh_status(enabled, pwd_auth, running, fp_opt);
    } else if fp_val.len > 0 {
        shell.set_ssh_host_fp(fp_val.as_str());
    }
}

pub fn apply_ssh_configuration(
    shell: &mut DinoShell,
    enabled: bool,
    password_auth: bool,
    pubkey: &str,
    out: &mut Console,
) {
    let mode = if password_auth {
        SshAuthMode::PasswordAndKeys
    } else {
        SshAuthMode::KeysOnly
    };
    let mut resp = [0u8; 256];
    let pk = pubkey.trim();
    if !pk.is_empty() {
        let mut kreq = FixedBuf::<224>::new();
        let _ = writeln!(kreq, "AUTHKEY_ADD admin {}", pk);
        let _ = unix_ipc_roundtrip("/run/userd.sock", kreq.as_str(), &mut resp);
    }
    let mut greq = FixedBuf::<128>::new();
    let _ = writeln!(
        greq,
        "SET_SSH_GRANT admin {} {}",
        if enabled { "enable" } else { "disable" },
        mode.as_str()
    );
    let grant_ok = unix_ipc_roundtrip("/run/userd.sock", greq.as_str(), &mut resp).is_some();

    let svc_cmd = if enabled { "ENABLE sshd\n" } else { "DISABLE sshd\n" };
    let svc_ok = unix_ipc_roundtrip("/run/serviced.sock", svc_cmd, &mut resp).is_some();
    refresh_ssh_status_from_daemons(shell);
    if !svc_ok {
        shell.sync_ssh_status(enabled, password_auth, false, None);
    }
    let _ = writeln!(
        out,
        "[ssh/ui] Remote Access SSH -> enabled={} mode={} grant_ipc={} serviced_ipc={} fp={}",
        enabled,
        mode.as_str(),
        grant_ok,
        svc_ok,
        shell.ssh_host_fp_str()
    );
}
