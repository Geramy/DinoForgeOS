use core::fmt::Write;
use runtime_loom_ui::{decode_hex, derive_pin_verifier};
use runtime_service_mgr::GRANTS_DB_PATH;
use runtime_syslib::{File, sec};

use crate::util::SmallBuf;

pub struct UserRecord {
    pub uid: u16,
    pub gid: u16,
    pub name: SmallBuf<32>,
    pub home: SmallBuf<64>,
    pub shell: SmallBuf<32>,
    pub has_pass_hash: bool,
    pub pass_salt: [u8; 16],
    pub pass_verifier: [u8; 32],
}

impl UserRecord {
    pub const fn empty() -> Self {
        Self {
            uid: 1000,
            gid: 1000,
            name: SmallBuf::new(),
            home: SmallBuf::new(),
            shell: SmallBuf::new(),
            has_pass_hash: false,
            pass_salt: [0; 16],
            pass_verifier: [0; 32],
        }
    }
}

pub fn load_primary_user(name_out: &mut SmallBuf<32>) -> (u16, bool) {
    let mut raw = [0u8; 512];
    let Ok(f) = File::open("config/users.toml") else {
        let _ = name_out.write_str("admin");
        return (1000, false);
    };
    let Ok(n) = f.read(&mut raw, 0) else {
        let _ = name_out.write_str("admin");
        return (1000, false);
    };
    let text = core::str::from_utf8(&raw[..n]).unwrap_or("");
    let mut uid = 1000u16;
    let mut found_name = false;
    let mut in_user = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            if in_user && found_name {
                break;
            }
            in_user = t == "[[user]]" || t == "[user]";
            continue;
        }
        if !in_user {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            if key == "uid"
                && let Ok(parsed) = val.parse::<u16>()
            {
                uid = parsed;
            } else if key == "name" && !val.is_empty() && !found_name {
                let _ = name_out.write_str(val);
                found_name = true;
            }
        }
    }
    if !found_name {
        let _ = name_out.write_str("admin");
    }
    (uid, true)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

pub fn find_user_by_name(target: &str) -> Option<UserRecord> {
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    let mut raw = [0u8; 2048];
    if let Ok(f) = File::open("config/users.toml")
        && let Ok(n) = f.read(&mut raw, 0)
    {
        let text = core::str::from_utf8(&raw[..n]).unwrap_or("");
        let mut cur = UserRecord::empty();
        let mut in_user = false;
        let mut has_salt = false;
        let mut has_ver = false;

        let finalize = |mut rec: UserRecord, hs: bool, hv: bool| -> Option<UserRecord> {
            if rec.name.as_str() != target {
                return None;
            }
            if rec.home.len == 0 {
                let _ = write!(rec.home, "/users/{}", rec.name.as_str());
            }
            if rec.shell.len == 0 {
                let _ = rec.shell.write_str("/bin/sh");
            }
            rec.has_pass_hash = hs && hv;
            Some(rec)
        };

        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                if in_user && let Some(found) = finalize(cur, has_salt, has_ver) {
                    return Some(found);
                }
                cur = UserRecord::empty();
                has_salt = false;
                has_ver = false;
                in_user = t == "[[user]]" || t == "[user]";
                continue;
            }
            if !in_user {
                continue;
            }
            if let Some((k, v)) = t.split_once('=') {
                let key = k.trim();
                let val = v.trim().trim_matches('"');
                match key {
                    "uid" => {
                        if let Ok(u) = val.parse::<u16>() {
                            cur.uid = u;
                        }
                    }
                    "gid" => {
                        if let Ok(g) = val.parse::<u16>() {
                            cur.gid = g;
                        }
                    }
                    "name" => {
                        cur.name = SmallBuf::new();
                        let _ = cur.name.write_str(val);
                    }
                    "home" => {
                        cur.home = SmallBuf::new();
                        let _ = cur.home.write_str(val);
                    }
                    "shell" => {
                        cur.shell = SmallBuf::new();
                        let _ = cur.shell.write_str(val);
                    }
                    "pass_salt" | "salt" => has_salt = decode_hex(val, &mut cur.pass_salt),
                    "pass_verifier" | "verifier" => has_ver = decode_hex(val, &mut cur.pass_verifier),
                    _ => {}
                }
            }
        }
        if in_user && let Some(found) = finalize(cur, has_salt, has_ver) {
            return Some(found);
        }
    }

    if target == "admin" {
        let mut rec = UserRecord::empty();
        let _ = rec.name.write_str("admin");
        let _ = rec.home.write_str("/users/admin");
        let _ = rec.shell.write_str("/bin/sh");
        return Some(rec);
    }
    None
}

fn verify_lock_pin_file(pass: &str) -> Option<bool> {
    let mut raw = [0u8; 256];
    let f = File::open("config/lock.pin").ok()?;
    let n = f.read(&mut raw, 0).ok()?;
    let text = core::str::from_utf8(&raw[..n]).unwrap_or("");
    let mut salt = [0u8; 16];
    let mut ver = [0u8; 32];
    let mut has_salt = false;
    let mut has_ver = false;
    for line in text.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            if key == "salt" {
                has_salt = decode_hex(val, &mut salt);
            } else if key == "verifier" {
                has_ver = decode_hex(val, &mut ver);
            }
        }
    }
    if has_salt && has_ver {
        let derived = derive_pin_verifier(&salt, pass.as_bytes());
        Some(ct_eq_32(&derived, &ver))
    } else {
        None
    }
}

pub fn verify_user_password(rec: &UserRecord, pass: &str) -> bool {
    if pass.is_empty() {
        return false;
    }
    if rec.has_pass_hash {
        let derived = derive_pin_verifier(&rec.pass_salt, pass.as_bytes());
        return ct_eq_32(&derived, &rec.pass_verifier);
    }
    if rec.uid == 1000
        && let Some(pin_ok) = verify_lock_pin_file(pass)
    {
        if pin_ok {
            let _ = sec::unlock_user(rec.uid, pass);
        }
        return pin_ok;
    }
    sec::unlock_user(rec.uid, pass).is_ok()
}

pub fn read_grants_db_str(buf: &mut [u8; 4096]) -> &str {
    if let Ok(f) = File::open(GRANTS_DB_PATH)
        && let Ok(n) = f.read(buf, 0)
    {
        return core::str::from_utf8(&buf[..n]).unwrap_or("");
    }
    ""
}
