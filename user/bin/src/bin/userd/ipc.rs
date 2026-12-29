use core::fmt::Write;
use runtime_abi::syscall::{
    AF_UNIX, CapId, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_STREAM, SyscallNr,
};
use runtime_service_mgr::{GRANTS_DB_PATH, SshAuthMode, parse_ssh_grant, upsert_ssh_grant};
use runtime_syslib::{Channel, Console, File, clock_now_ns, exit, fs, net, perm, sec, syscall6, task};

use crate::auth::{find_user_by_name, read_grants_db_str, verify_user_password};
use crate::ssh_keys::{add_authorized_key_to_path, ensure_user_ssh_dirs, is_valid_ssh_pubkey};
use crate::util::SmallBuf;

const USERD_SOCKET_PATH: &str = "/run/userd.sock";

fn unix_socket_create(flags: u32) -> Result<CapId, isize> {
    let r = unsafe { syscall6(SyscallNr::NetSocket, AF_UNIX as u64, flags as u64, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(CapId(r as u32)) }
}

fn close_cap(cap: CapId) {
    unsafe {
        let _ = syscall6(SyscallNr::FsClose, cap.0 as u64, 0, 0, 0, 0, 0);
    }
}

fn handle_ipc_request(req: &str, resp: &mut SmallBuf<1024>) -> bool {
    let trimmed = req.trim();
    let mut parts = trimmed.split_whitespace();
    let cmd = parts.next().unwrap_or("");
    let after_cmd = trimmed.get(cmd.len()..).unwrap_or("").trim_start();
    match cmd {
        "STATUS" => match sec::status() {
            Ok(st) => {
                let _ = write!(resp, "OK unlocked=0x{:x} flags=0x{:x}", st.unlocked_mask, st.flags);
            }
            Err(e) => {
                let _ = write!(resp, "ERR {}", e);
            }
        },
        "USER" => {
            let name = parts.next().unwrap_or("");
            if let Some(rec) = find_user_by_name(name) {
                let _ = write!(
                    resp,
                    "OK uid={} gid={} home={} shell={}",
                    rec.uid,
                    rec.gid,
                    rec.home.as_str(),
                    rec.shell.as_str()
                );
            } else {
                let _ = write!(resp, "ERR NOT_FOUND");
            }
        }
        "AUTH" => {
            let name = parts.next().unwrap_or("");
            let pass = if name.is_empty() {
                ""
            } else {
                after_cmd.strip_prefix(name).unwrap_or("").trim_start()
            };
            if let Some(rec) = find_user_by_name(name) {
                if verify_user_password(&rec, pass) {
                    let _ = write!(resp, "OK uid={} home={}", rec.uid, rec.home.as_str());
                } else {
                    let _ = write!(resp, "ERR AUTH_FAILED");
                }
            } else {
                let _ = write!(resp, "ERR NOT_FOUND");
            }
        }
        "CHECK_GRANT" => {
            let user = parts.next().unwrap_or("");
            let cap_key = parts.next().unwrap_or("");
            if cap_key != "ssh_server_remote_access" || find_user_by_name(user).is_none() {
                let _ = write!(resp, "ERR DENIED");
            } else {
                let mut db_buf = [0u8; 4096];
                let rec = parse_ssh_grant(read_grants_db_str(&mut db_buf), user);
                if rec.granted {
                    let _ = write!(resp, "OK mode={}", rec.mode.as_str());
                } else {
                    let _ = write!(resp, "ERR DENIED");
                }
            }
        }
        "SET_SSH_GRANT" => {
            let user = parts.next().unwrap_or("admin");
            let action = parts.next().unwrap_or("");
            let mode_str = parts.next().unwrap_or("keys_only");
            let granted = match action {
                "enable" | "grant" | "1" | "true" => true,
                "disable" | "deny" | "0" | "false" => false,
                _ => {
                    let _ = write!(resp, "ERR BAD_ACTION");
                    return false;
                }
            };
            let mode = SshAuthMode::parse(mode_str).unwrap_or(SshAuthMode::KeysOnly);
            let ts = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or_else(clock_now_ns);
            let _ = fs::mkdir("data");
            let _ = fs::mkdir("data/services");
            let _ = fs::mkdir("data/services/userd");
            let mut db_buf = [0u8; 4096];
            let db_text = read_grants_db_str(&mut db_buf);
            let mut out_buf = [0u8; 4096];
            let n = upsert_ssh_grant(db_text, user, granted, mode, ts, &mut out_buf);
            if n == 0 {
                let _ = write!(resp, "ERR INVALID_GRANT");
            } else if File::create(GRANTS_DB_PATH).and_then(|f| f.write(&out_buf[..n])).is_ok() {
                let _ = write!(resp, "OK granted={} mode={}", if granted { 1 } else { 0 }, mode.as_str());
            } else {
                let _ = write!(resp, "ERR IO_WRITE");
            }
        }
        "AUTHKEY_ADD" | "ADD_AUTHKEY" => {
            let user = parts.next().unwrap_or("");
            let Some(after_user) = (!user.is_empty()).then(|| after_cmd.strip_prefix(user)).flatten() else {
                let _ = write!(resp, "ERR MISSING_USER");
                return false;
            };
            let pubkey = after_user.trim();
            if find_user_by_name(user).is_none() {
                let _ = write!(resp, "ERR NOT_FOUND");
            } else if !is_valid_ssh_pubkey(pubkey) {
                let _ = write!(resp, "ERR INVALID_PUBKEY");
            } else {
                ensure_user_ssh_dirs(user);
                let mut vault_ak = SmallBuf::<96>::new();
                let _ = write!(vault_ak, "users/{}/vault/.ssh/authorized_keys", user);
                let mut home_ak = SmallBuf::<96>::new();
                let _ = write!(home_ak, "users/{}/.ssh/authorized_keys", user);
                let _ = add_authorized_key_to_path(home_ak.as_str(), pubkey);
                match add_authorized_key_to_path(vault_ak.as_str(), pubkey) {
                    Ok(cnt) => {
                        let _ = write!(resp, "OK keys={}", cnt);
                    }
                    Err(e) => {
                        let _ = write!(resp, "ERR {}", e);
                    }
                }
            }
        }
        "AUTHKEY_LIST" | "LIST_AUTHKEYS" => {
            let user = parts.next().unwrap_or("admin");
            let mut vault_ak = SmallBuf::<96>::new();
            let _ = write!(vault_ak, "users/{}/vault/.ssh/authorized_keys", user);
            let mut buf = [0u8; 2048];
            let count = if let Ok(f) = File::open(vault_ak.as_str())
                && let Ok(n) = f.read(&mut buf, 0)
            {
                core::str::from_utf8(&buf[..n])
                    .unwrap_or("")
                    .lines()
                    .filter(|l| {
                        let lt = l.trim();
                        !lt.is_empty() && !lt.starts_with('#')
                    })
                    .count()
            } else {
                0
            };
            let _ = write!(resp, "OK keys={}", count);
        }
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
        "GRANTS_LIST" => {
            let mut db_buf = [0u8; 4096];
            let db_text = read_grants_db_str(&mut db_buf);
            let _ = write!(resp, "OK GRANTS\n{}", db_text);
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

pub fn run_daemon(chip: &str, uid: u16, user_name: &str) -> ! {
    let mut out = Console;
    let ch = match Channel::create() {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(out, "[/services/userd] --daemon Channel::create err: {}", e);
            exit(1);
        }
    };
    let _ = fs::mkdir("run");
    let sock_srv = unix_socket_create(SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC).ok();
    let sock_bound = if let Some(srv) = sock_srv {
        if net::bind(srv, USERD_SOCKET_PATH.as_bytes()).is_ok() && net::listen(srv, 16).is_ok() {
            true
        } else {
            close_cap(srv);
            false
        }
    } else {
        false
    };

    let _ = writeln!(
        out,
        "[/services/userd] daemon listening on ipc_cap={} sock={}({}) chip={} user={}({})",
        ch.cap().0,
        USERD_SOCKET_PATH,
        sock_bound,
        chip,
        user_name,
        uid
    );

    let mut req_buf = [0u8; 512];
    let mut caps_buf = [CapId(0); 4];
    loop {
        let mut did_work = false;
        if let Ok(n) = ch.recv(&mut req_buf, &mut caps_buf)
            && n > 0
        {
            did_work = true;
            let req = core::str::from_utf8(&req_buf[..n]).unwrap_or("");
            let mut resp = SmallBuf::<1024>::new();
            let should_quit = handle_ipc_request(req, &mut resp);
            let _ = ch.send(resp.as_str().as_bytes(), &[]);
            if should_quit {
                if sock_bound && let Some(srv) = sock_srv {
                    close_cap(srv);
                }
                let _ = ch.close();
                exit(0);
            }
        }

        if sock_bound && let Some(srv) = sock_srv {
            while let Ok(cli_cap) = net::accept(srv, None, None, SOCK_NONBLOCK | SOCK_CLOEXEC) {
                did_work = true;
                let cli = net::Socket::from_raw(cli_cap);
                let mut sbuf = [0u8; 512];
                let mut got = 0usize;
                for attempt in 0..100 {
                    match cli.recv(&mut sbuf) {
                        Ok(n) if n > 0 => {
                            got = n;
                            break;
                        }
                        Err(-11) => {
                            if attempt >= 4 {
                                let _ = task::sleep_ns(1_000_000);
                            }
                            let _ = task::yield_now();
                        }
                        _ => break,
                    }
                }
                if got > 0 {
                    let req_all = core::str::from_utf8(&sbuf[..got]).unwrap_or("");
                    for line in req_all.lines() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        let mut resp = SmallBuf::<1024>::new();
                        let should_quit = handle_ipc_request(line, &mut resp);
                        let _ = resp.write_str("\n");
                        for _ in 0..50 {
                            match cli.send(resp.as_str().as_bytes()) {
                                Err(-11) => {
                                    let _ = task::sleep_ns(1_000_000);
                                    let _ = task::yield_now();
                                }
                                _ => break,
                            }
                        }
                        if should_quit {
                            let _ = cli.close();
                            close_cap(srv);
                            let _ = ch.close();
                            exit(0);
                        }
                    }
                }
                let _ = cli.close();
            }
        }

        if !did_work {
            let _ = task::sleep_ns(10_000_000);
            let _ = task::yield_now();
        }
    }
}
