use core::fmt::Write;
use runtime_service_mgr::{GRANTS_DB_PATH, SSHD_HOSTKEY_FP_PATH, SSHD_HOSTKEY_PUB_PATH, parse_ssh_grant};
use runtime_syslib::{File, fs};

use crate::util::SmallBuf;

pub fn check_sshd_consent_granted() -> (bool, &'static str) {
    let mut buf = [0u8; 4096];
    let text = if let Ok(f) = File::open(GRANTS_DB_PATH)
        && let Ok(n) = f.read(&mut buf, 0)
    {
        core::str::from_utf8(&buf[..n]).unwrap_or("")
    } else {
        ""
    };
    let rec = parse_ssh_grant(text, "admin");
    (rec.granted, rec.mode.as_str())
}

pub fn read_sshd_fingerprint(out: &mut SmallBuf<64>) {
    let mut buf = [0u8; 128];
    if let Ok(f) = File::open(SSHD_HOSTKEY_FP_PATH)
        && let Ok(n) = f.read(&mut buf, 0)
        && let Ok(s) = core::str::from_utf8(&buf[..n])
    {
        let t = s.trim();
        if !t.is_empty() {
            let _ = out.write_str(t);
            return;
        }
    }
    if let Ok(f) = File::open(SSHD_HOSTKEY_PUB_PATH)
        && let Ok(n) = f.read(&mut buf, 0)
        && n > 0
    {
        let _ = out.write_str("present(ed25519)");
        return;
    }
    let _ = out.write_str("pending");
}

pub fn persist_sshd_unit_enabled(enabled: bool) {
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
