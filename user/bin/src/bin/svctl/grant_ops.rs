use core::fmt::Write;
use runtime_service_mgr::{
    GRANTS_DB_PATH, SSHD_HOSTKEY_FP_PATH, ServiceSupervisor, SshAuthMode, parse_ssh_grant,
    upsert_ssh_grant,
};
use runtime_syslib::{Console, File, clock_now_ns, fs};

use crate::service_cmds::cmd_status;
use crate::unit_load::unix_roundtrip;
use crate::util::SmallBuf;

pub const USERD_SOCKET_PATH: &str = "/run/userd.sock";
pub const SERVICED_SOCKET_PATH: &str = "/run/serviced.sock";

fn persist_sshd_toml_enabled(enabled: bool) {
    let _ = fs::mkdir("config");
    let _ = fs::mkdir("config/services");
    let mut body = SmallBuf::<512>::new();
    let _ = writeln!(body, "# DinoForgeOS OpenSSH Server (Explicit User Opt-In Required)");
    let _ = writeln!(body, "[service]");
    let _ = writeln!(body, "name = \"sshd\"");
    let _ = writeln!(body, "service_id = \"org.dinoforge.sshd\"");
    let _ = writeln!(body, "exec = \"/sbin/sshd\"");
    let _ = writeln!(body, "args = [\"-D\", \"-e\"]");
    let _ = writeln!(body, "after = [\"userd\"]");
    let _ = writeln!(body, "enabled = {}", if enabled { "true" } else { "false" });
    let _ = writeln!(body, "power_class = \"background\"");
    let _ = writeln!(body, "restart_policy = \"on_failure\"");
    let _ = writeln!(body, "visibility = \"system_only\"");
    let _ = writeln!(body, "owner_uid = 0");
    let _ = writeln!(body, "required_caps = 0x05");
    let _ = writeln!(body, "cpu_quota_pct = 50");
    let _ = writeln!(body, "wake_interval_ms = 2000");
    let _ = File::create("config/services/sshd.toml").and_then(|f| f.write(body.as_str().as_bytes()));
}

fn upsert_grants_direct(granted: bool, mode: SshAuthMode) {
    let _ = fs::mkdir("data");
    let _ = fs::mkdir("data/services");
    let _ = fs::mkdir("data/services/userd");
    let mut raw = [0u8; 4096];
    let text = if let Ok(f) = File::open(GRANTS_DB_PATH)
        && let Ok(n) = f.read(&mut raw, 0)
    {
        core::str::from_utf8(&raw[..n]).unwrap_or("")
    } else {
        ""
    };
    let mut out = [0u8; 4096];
    let n = upsert_ssh_grant(text, "admin", granted, mode, clock_now_ns(), &mut out);
    if n > 0 {
        let _ = File::create(GRANTS_DB_PATH).and_then(|f| f.write(&out[..n]));
    }
}

pub fn cmd_service(
    sup: &mut ServiceSupervisor,
    sub: &str,
    name: &str,
    extra: &[&str],
    out: &mut Console,
) -> i32 {
    let Some((_, svc)) = sup.find_by_name_or_id(name) else {
        let _ = writeln!(out, "svctl: service '{}' not found", name);
        return 1;
    };
    let is_ssh = svc.unit.name_str() == "sshd";
    let mut mode = SshAuthMode::KeysOnly;
    let mut pubkey: Option<&str> = None;
    let mut i = 0usize;
    while i < extra.len() {
        if extra[i] == "--mode" && i + 1 < extra.len() {
            if let Some(m) = SshAuthMode::parse(extra[i + 1]) {
                mode = m;
            }
            i += 2;
        } else if extra[i] == "--pubkey" && i + 1 < extra.len() {
            pubkey = Some(extra[i + 1]);
            i += 2;
        } else {
            i += 1;
        }
    }

    let mut resp = [0u8; 256];
    match sub {
        "status" => {
            let mut req = SmallBuf::<96>::new();
            let _ = writeln!(req, "STATUS {}", name);
            if let Some(n) = unix_roundtrip(SERVICED_SOCKET_PATH, req.as_str(), &mut resp) {
                let s = core::str::from_utf8(&resp[..n]).unwrap_or("").trim();
                let _ = writeln!(out, "{}", s);
                return if s.starts_with("OK") { 0 } else { 1 };
            }
            let rc = cmd_status(sup, svc.unit.name_str(), out);
            if is_ssh {
                let mut db_raw = [0u8; 4096];
                let db_txt = if let Ok(f) = File::open(GRANTS_DB_PATH)
                    && let Ok(n) = f.read(&mut db_raw, 0)
                {
                    core::str::from_utf8(&db_raw[..n]).unwrap_or("")
                } else {
                    ""
                };
                let grant = parse_ssh_grant(db_txt, "admin");
                let mut fp_buf = [0u8; 96];
                let fp = if let Ok(f) = File::open(SSHD_HOSTKEY_FP_PATH)
                    && let Ok(n) = f.read(&mut fp_buf, 0)
                {
                    core::str::from_utf8(&fp_buf[..n]).unwrap_or("pending").trim()
                } else {
                    "pending"
                };
                let _ = writeln!(
                    out,
                    "Enabled:        {}\nState:          {}\nConsent:        {} (mode={})\nHostKey FP:     {}",
                    svc.enabled,
                    svc.state.as_str(),
                    if grant.granted { "granted" } else { "denied" },
                    grant.mode.as_str(),
                    fp
                );
            }
            rc
        }
        "enable" => {
            if is_ssh {
                if let Some(pk) = pubkey {
                    let mut kreq = SmallBuf::<256>::new();
                    let _ = writeln!(kreq, "AUTHKEY_ADD admin {}", pk);
                    let _ = unix_roundtrip(USERD_SOCKET_PATH, kreq.as_str(), &mut resp);
                }
                let mut greq = SmallBuf::<128>::new();
                let _ = writeln!(greq, "SET_SSH_GRANT admin enable {} {}", mode.as_str(), clock_now_ns());
                if unix_roundtrip(USERD_SOCKET_PATH, greq.as_str(), &mut resp).is_none() {
                    upsert_grants_direct(true, mode);
                }
                persist_sshd_toml_enabled(true);
            }
            let _ = sup.set_enabled(name, true);
            let mut sreq = SmallBuf::<96>::new();
            let _ = writeln!(sreq, "ENABLE {}", name);
            if let Some(n) = unix_roundtrip(SERVICED_SOCKET_PATH, sreq.as_str(), &mut resp) {
                let s = core::str::from_utf8(&resp[..n]).unwrap_or("").trim();
                let _ = writeln!(out, "{}", s);
                if s.starts_with("OK") { 0 } else { 1 }
            } else {
                let _ = writeln!(
                    out,
                    "OK ENABLED {} (persisted enabled=true, consent={}, mode={})",
                    name, is_ssh, mode.as_str()
                );
                0
            }
        }
        "disable" => {
            if is_ssh {
                let mut greq = SmallBuf::<128>::new();
                let _ = writeln!(greq, "SET_SSH_GRANT admin disable {} {}", mode.as_str(), clock_now_ns());
                if unix_roundtrip(USERD_SOCKET_PATH, greq.as_str(), &mut resp).is_none() {
                    upsert_grants_direct(false, mode);
                }
                persist_sshd_toml_enabled(false);
            }
            let _ = sup.set_enabled(name, false);
            let mut sreq = SmallBuf::<96>::new();
            let _ = writeln!(sreq, "DISABLE {}", name);
            if let Some(n) = unix_roundtrip(SERVICED_SOCKET_PATH, sreq.as_str(), &mut resp) {
                let s = core::str::from_utf8(&resp[..n]).unwrap_or("").trim();
                let _ = writeln!(out, "{}", s);
                if s.starts_with("OK") { 0 } else { 1 }
            } else {
                let _ = writeln!(out, "OK DISABLED {} (persisted enabled=false)", name);
                0
            }
        }
        other => {
            let _ = writeln!(out, "svctl: unknown service action '{}' (use enable|disable|status)", other);
            1
        }
    }
}
