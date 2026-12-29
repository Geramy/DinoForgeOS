#![no_std]
#![no_main]

//! `/services/userd` — DinoForgeOS User & 4-Class FBE Encryption Service.

mod auth;
mod ipc;
mod ssh_keys;
mod util;

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_syslib::{Console, File, exit, proc, sec};

use crate::auth::load_primary_user;
use crate::ipc::run_daemon;
use crate::util::SmallBuf;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 512];
    let alen = proc::get_args(&mut arg_buf);
    let raw = core::str::from_utf8(&arg_buf[..alen.min(arg_buf.len())]).unwrap_or("");
    let daemon_mode = if raw.contains('\0') {
        raw.split('\0').any(|a| a == "--daemon")
    } else {
        raw.trim().split_whitespace().any(|a| a == "--daemon")
    };

    let st = match sec::status() {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(out, "[/services/userd] sec::status err: {}", e);
            exit(1);
        }
    };
    let clen = st.chip_name.iter().position(|&b| b == 0).unwrap_or(st.chip_name.len());
    let chip = core::str::from_utf8(&st.chip_name[..clen]).unwrap_or("unknown");

    let mut user_buf = SmallBuf::<32>::new();
    let (uid, cfg_ok) = load_primary_user(&mut user_buf);
    let user_name = user_buf.as_str();

    if daemon_mode {
        run_daemon(chip, uid, user_name);
    }

    let mut db_line = SmallBuf::<64>::new();
    let _ = write!(db_line, "uid={}:{}:gpu0,net0,nvme0", uid, user_name);
    let svc_ok = File::create("data/services/userd/db")
        .and_then(|f| f.write(db_line.as_str().as_bytes()))
        .is_ok();

    if let Err(e) = sec::unlock_user(uid, "dinoforge-m5") {
        let _ = writeln!(out, "[/services/userd] unlock_user failed: {}", e);
        exit(1);
    }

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

    let _ = sec::lock_vault(uid);
    let vault_locked_denied = matches!(
        File::open(vault_path.as_str()).and_then(|f| f.read(&mut tmp, 0)),
        Err(-1)
    );
    let afu_still_readable = File::open(afu_path.as_str())
        .and_then(|f| f.read(&mut tmp, 0))
        .is_ok();

    let _ = sec::unlock_user(uid, "dinoforge-m5");
    let nonce = *b"DINOFORGE_ATTEST";
    let sig_ok = sec::attest(&nonce).is_ok();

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
