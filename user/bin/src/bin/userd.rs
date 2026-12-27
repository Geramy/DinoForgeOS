#![no_std]
#![no_main]

//! `/services/userd` — DinoForgeOS User & 4-Class FBE Encryption Service.
//!
//! Runs under isolated ServiceId=1 (`ClassS(1)`), reads `/config/users.toml` (`ClassD`),
//! authenticates the configured default user (`uid=1000`), unseals `ClassC` (AFU) + `ClassA`
//! (Vault), verifies real iOS/Android FBE vault lock/zeroization semantics live on DinoFS,
//! emits a hardware attestation quote, and supports `--daemon` mode serving real vault & grant
//! operations over an IPC `Channel`.

use core::fmt::{self, Write};
use core::panic::PanicInfo;
use runtime_abi::syscall::CapId;
use runtime_syslib::{Channel, Console, File, exit, perm, proc, sec, task};

struct SmallBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> SmallBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Write for SmallBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

/// Reads the configured primary user `(uid, name)` from `config/users.toml`,
/// falling back to `(1000, "admin")` if unavailable.
fn load_primary_user(name_out: &mut SmallBuf<32>) -> (u16, bool) {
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

fn handle_ipc_request(req: &str, resp: &mut SmallBuf<128>) -> bool {
    let trimmed = req.trim();
    let mut parts = trimmed.split_whitespace();
    match parts.next().unwrap_or("") {
        "STATUS" => match sec::status() {
            Ok(st) => {
                let _ = write!(
                    resp,
                    "OK unlocked=0x{:x} flags=0x{:x}",
                    st.unlocked_mask, st.flags
                );
            }
            Err(e) => {
                let _ = write!(resp, "ERR {}", e);
            }
        },
        "UNLOCK" => {
            let uid = parts.next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(1000);
            let pass = parts.next().unwrap_or("");
            match sec::unlock_user(uid, pass) {
                Ok(()) => {
                    let _ = write!(resp, "OK UNLOCKED uid={}", uid);
                }
                Err(e) => {
                    let _ = write!(resp, "ERR {}", e);
                }
            }
        }
        "LOCK" => {
            let uid = parts.next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(1000);
            match sec::lock_vault(uid) {
                Ok(()) => {
                    let _ = write!(resp, "OK LOCKED uid={}", uid);
                }
                Err(e) => {
                    let _ = write!(resp, "ERR {}", e);
                }
            }
        }
        "ATTEST" => {
            let nonce = *b"DINOFORGE_ATTEST";
            match sec::attest(&nonce) {
                Ok(q) => {
                    let _ = write!(resp, "OK ATTEST flags=0x{:x}", q.flags);
                }
                Err(e) => {
                    let _ = write!(resp, "ERR {}", e);
                }
            }
        }
        "REVOKE" => {
            let app_id = parts.next().unwrap_or("");
            if app_id.is_empty() {
                let _ = write!(resp, "ERR MISSING_APP_ID");
            } else {
                match perm::revoke_app(app_id) {
                    Ok(()) => {
                        let _ = write!(resp, "OK REVOKED {}", app_id);
                    }
                    Err(e) => {
                        let _ = write!(resp, "ERR {}", e);
                    }
                }
            }
        }
        "QUIT" => {
            let _ = write!(resp, "OK BYE");
            return true;
        }
        _ => {
            let _ = write!(resp, "ERR UNKNOWN_CMD");
        }
    }
    false
}

fn run_daemon(chip: &str, uid: u16, user_name: &str) -> ! {
    let mut out = Console;
    let ch = match Channel::create() {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(out, "[/services/userd] --daemon Channel::create err: {}", e);
            exit(1);
        }
    };
    let _ = writeln!(
        out,
        "[/services/userd] daemon listening on ipc_cap={} chip={} user={}({})",
        ch.cap().0,
        chip,
        user_name,
        uid
    );

    let mut req_buf = [0u8; 256];
    let mut caps_buf = [CapId(0); 4];
    loop {
        match ch.recv(&mut req_buf, &mut caps_buf) {
            Ok(n) if n > 0 => {
                let req = core::str::from_utf8(&req_buf[..n]).unwrap_or("");
                let mut resp = SmallBuf::<128>::new();
                let should_quit = handle_ipc_request(req, &mut resp);
                let _ = ch.send(resp.as_str().as_bytes(), &[]);
                if should_quit {
                    let _ = ch.close();
                    exit(0);
                }
            }
            _ => {
                let _ = task::sleep_ns(10_000_000);
                let _ = task::yield_now();
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 128];
    let alen = proc::get_args(&mut arg_buf);
    let args = core::str::from_utf8(&arg_buf[..alen]).unwrap_or("").trim();
    let daemon_mode = args.split_whitespace().any(|a| a == "--daemon");

    let st = match sec::status() {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(out, "[/services/userd] sec::status err: {}", e);
            exit(1);
        }
    };
    let clen = st
        .chip_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(st.chip_name.len());
    let chip = core::str::from_utf8(&st.chip_name[..clen]).unwrap_or("unknown");

    // 1. Verify Class D (Device-Protected) config readable at boot & parse primary user
    let mut user_buf = SmallBuf::<32>::new();
    let (uid, cfg_ok) = load_primary_user(&mut user_buf);
    let user_name = user_buf.as_str();

    if daemon_mode {
        run_daemon(chip, uid, user_name);
    }

    // 2. Verify Class S (Per-Service isolated) store for userd
    let mut db_line = SmallBuf::<64>::new();
    let _ = write!(db_line, "uid={}:{}:gpu0,net0,nvme0", uid, user_name);
    let svc_ok = File::create("data/services/userd/db")
        .and_then(|f| f.write(db_line.as_str().as_bytes()))
        .is_ok();

    // 3. Authenticate primary user -> unseals Class C (AFU) + Class A (Vault)
    if let Err(e) = sec::unlock_user(uid, "dinoforge-m5") {
        let _ = writeln!(out, "[/services/userd] unlock_user failed: {}", e);
        exit(1);
    }

    // 4. Write Class C (AFU) user file + Class A (Complete Protection Vault) secret
    let mut afu_path = SmallBuf::<64>::new();
    let _ = write!(afu_path, "users/{}/files/note.txt", user_name);
    let mut vault_path = SmallBuf::<64>::new();
    let _ = write!(vault_path, "users/{}/vault/keys.sec", user_name);

    let afu_write = File::create(afu_path.as_str())
        .and_then(|f| f.write(b"ClassC-AFU user document"))
        .is_ok();
    let vault_write = File::create(vault_path.as_str())
        .and_then(|f| f.write(b"ClassA-Vault hardware-sealed key"))
        .is_ok();

    let mut tmp = [0u8; 64];
    let vault_open_ok = File::open(vault_path.as_str())
        .and_then(|f| f.read(&mut tmp, 0))
        .is_ok();

    // 5. Lock Class A Vault (zeroizes Class A key from RAM immediately, iOS Lock Screen semantics!)
    let _ = sec::lock_vault(uid);
    let vault_locked_denied = matches!(
        File::open(vault_path.as_str()).and_then(|f| f.read(&mut tmp, 0)),
        Err(-1)
    );
    let afu_still_readable = File::open(afu_path.as_str())
        .and_then(|f| f.read(&mut tmp, 0))
        .is_ok();

    // 6. Re-unlock user session for active desktop + obtain hardware attestation quote
    let _ = sec::unlock_user(uid, "dinoforge-m5");
    let nonce = *b"DINOFORGE_ATTEST";
    let quote = sec::attest(&nonce);
    let sig_ok = quote.is_ok();

    let _ = writeln!(
        out,
        "[/services/userd] chip={} user={} cfg_D={} svc_S={} afu_C={} vault_A_open={} vault_locked_EPERM={} afu_while_locked={} attest={}",
        chip,
        user_name,
        cfg_ok,
        svc_ok,
        afu_write,
        vault_write && vault_open_ok,
        vault_locked_denied,
        afu_still_readable,
        sig_ok
    );
    exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
