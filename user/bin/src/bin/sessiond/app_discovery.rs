use core::fmt::Write;
use runtime_abi::syscall::SyscallNr;
use runtime_loom_ui::{DesktopSession, DinoShell, SessionAction};
use runtime_syslib::{File, SpawnExDesc, fs, proc, sec, syscall6};

use crate::util::FixedBuf;

pub fn spawn_session_command(cmd_line: &str) -> Result<i32, isize> {
    let trimmed = cmd_line.trim();
    let (cmd, args) = match trimmed.find(' ') {
        Some(idx) => (&trimmed[..idx], trimmed[idx + 1..].trim()),
        None => (trimmed, ""),
    };
    let clean = cmd.trim_start_matches('/');
    let mut path_buf = [0u8; 128];
    let path_str = if clean.contains('/') {
        cmd
    } else {
        let prefix = b"/bin/";
        if prefix.len() + clean.len() > path_buf.len() {
            return Err(-22);
        }
        path_buf[..prefix.len()].copy_from_slice(prefix);
        path_buf[prefix.len()..prefix.len() + clean.len()].copy_from_slice(clean.as_bytes());
        core::str::from_utf8(&path_buf[..prefix.len() + clean.len()]).unwrap_or("")
    };

    let mut argv_buf = [0u8; 512];
    if path_str.len() + 1 > argv_buf.len() {
        return Err(-22);
    }
    argv_buf[..path_str.len()].copy_from_slice(path_str.as_bytes());
    argv_buf[path_str.len()] = 0;
    let mut w = path_str.len() + 1;
    for tok in args.split_whitespace() {
        if w + tok.len() + 1 > argv_buf.len() {
            return Err(-22);
        }
        argv_buf[w..w + tok.len()].copy_from_slice(tok.as_bytes());
        w += tok.len();
        argv_buf[w] = 0;
        w += 1;
    }

    let desc = SpawnExDesc {
        path_ptr: path_str.as_ptr() as u64,
        path_len: path_str.len() as u64,
        argv_ptr: argv_buf.as_ptr() as u64,
        argv_len: w as u64,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: 0,
        stdout_h: 0,
        stderr_h: 0,
    };
    let pid = proc::spawn_ex(&desc).map_err(|e| e as isize)?;
    proc::wait(pid).map_err(|e| e as isize)
}

pub fn dispatch_terminal_action(sess: &mut DesktopSession) -> bool {
    let mut cmd_copy = [0u8; 64];
    let mut cmd_len = 0usize;
    let action_kind = match sess.handle_terminal_command() {
        SessionAction::SpawnCommand(cmd) => {
            let n = cmd.len().min(cmd_copy.len());
            cmd_copy[..n].copy_from_slice(&cmd.as_bytes()[..n]);
            cmd_len = n;
            1u8
        }
        SessionAction::LockVault => {
            let _ = sec::lock_vault(1000);
            2u8
        }
        SessionAction::ClearTerminal => 3u8,
        SessionAction::OpenWindow(_) => 4u8,
        SessionAction::None => 0u8,
    };

    if action_kind == 1 {
        let cmd_str = core::str::from_utf8(&cmd_copy[..cmd_len]).unwrap_or("");
        let mut msg = FixedBuf::<48>::new();
        match spawn_session_command(cmd_str) {
            Ok(rc) => {
                let _ = write!(msg, "OK({}) {}", rc, cmd_str);
                sess.push_terminal_output(msg.as_str());
                return true;
            }
            Err(e) => {
                let _ = write!(msg, "ERR({}) {}", e, cmd_str);
                sess.push_terminal_output(msg.as_str());
                return false;
            }
        }
    }
    action_kind != 0
}

pub fn spawn_app_async(exec_path: &str, arg: Option<&str>) -> Result<u64, i64> {
    let clean = exec_path.trim();
    if clean.is_empty() {
        return Err(-22);
    }
    let mut argv_buf = [0u8; 160];
    let mut argv_len = 0usize;
    let pb = clean.as_bytes();
    let pn = pb.len().min(90);
    argv_buf[..pn].copy_from_slice(&pb[..pn]);
    argv_len += pn;
    if let Some(a) = arg
        && !a.is_empty()
        && argv_len + 1 < argv_buf.len()
    {
        argv_buf[argv_len] = 0;
        argv_len += 1;
        let ab = a.as_bytes();
        let an = ab.len().min(argv_buf.len() - argv_len);
        argv_buf[argv_len..argv_len + an].copy_from_slice(&ab[..an]);
        argv_len += an;
    }
    let env_str = b"DINO_COMPOSITOR_SOCK=/run/loom-compositor.sock\0";
    let desc = SpawnExDesc {
        path_ptr: clean.as_ptr() as u64,
        path_len: clean.len() as u64,
        argv_ptr: argv_buf.as_ptr() as u64,
        argv_len: argv_len as u64,
        envp_ptr: env_str.as_ptr() as u64,
        envp_len: env_str.len() as u64,
        stdin_h: u32::MAX,
        stdout_h: 0,
        stderr_h: 0,
    };
    proc::spawn_ex(&desc)
}

pub fn find_installed_firefox(shell: &DinoShell) -> Option<FixedBuf<64>> {
    for i in 0..shell.installed_app_count {
        let slot = &shell.installed_apps[i];
        let id = slot.id_str();
        let path = slot.exec_path_str();
        if id.contains("firefox") || path.contains("firefox") {
            let mut buf = FixedBuf::<64>::new();
            let _ = write!(buf, "{}", path);
            return Some(buf);
        }
    }
    for candidate in ["/apps/firefox/app", "/apps/firefox/firefox", "bin/firefox"] {
        let rel = candidate.trim_start_matches('/');
        if File::open(rel).is_ok() {
            let mut buf = FixedBuf::<64>::new();
            let _ = write!(buf, "/{}", rel);
            return Some(buf);
        }
    }
    None
}

pub fn discover_installed_apps(shell: &mut DinoShell) -> usize {
    shell.clear_installed_apps();
    let mut ls_raw = [0u8; 4096];
    let apps_dir = "/apps";
    let dir_r = unsafe {
        syscall6(
            SyscallNr::FsList,
            ls_raw.as_mut_ptr() as u64,
            ls_raw.len() as u64,
            apps_dir.as_ptr() as u64,
            apps_dir.len() as u64,
            0,
            0,
        )
    };
    let (ls_len, scoped_apps) = if dir_r > 0 {
        ((dir_r as usize).min(ls_raw.len()), true)
    } else {
        (fs::list(&mut ls_raw).unwrap_or(0), false)
    };
    let ls_str = core::str::from_utf8(&ls_raw[..ls_len]).unwrap_or("");

    let mut seen_dirs = [[0u8; 32]; 8];
    let mut seen_lens = [0usize; 8];
    let mut seen_count = 0usize;
    let mut man_buf = [0u8; 1024];
    let mut elf_buf = [0u8; 4096];

    for raw_line in ls_str.lines() {
        let clean = raw_line.trim().trim_start_matches('/');
        let rest = if let Some(r) = clean.strip_prefix("apps/") {
            r
        } else if scoped_apps {
            clean
        } else {
            continue;
        };
        let Some((dir, file)) = rest.split_once('/') else {
            continue;
        };
        if dir.is_empty() || file != "manifest.toml" {
            continue;
        }
        if seen_count < seen_dirs.len() {
            let n = dir.len().min(32);
            seen_dirs[seen_count][..n].copy_from_slice(&dir.as_bytes()[..n]);
            seen_lens[seen_count] = n;
            seen_count += 1;
        }
        let mut man_path = FixedBuf::<64>::new();
        let _ = write!(man_path, "apps/{}/manifest.toml", dir);
        let Ok(mf) = File::open(man_path.as_str()) else { continue; };
        let Ok(mn) = mf.read(&mut man_buf, 0) else { continue; };
        let Ok(manifest_str) = core::str::from_utf8(&man_buf[..mn]) else { continue; };
        let parsed = runtime_loom_ui::app_registry::parse_manifest_toml(manifest_str);

        let mut exec_buf = FixedBuf::<64>::new();
        if !parsed.exec_str().is_empty() {
            let _ = write!(exec_buf, "{}", parsed.exec_str());
        } else {
            let _ = write!(exec_buf, "/apps/{}/app", dir);
        }
        let open_exec = exec_buf.as_str().trim_start_matches('/');
        let elf_slice = if let Ok(ef) = File::open(open_exec)
            && let Ok(en) = ef.read(&mut elf_buf, 0)
            && en > 0
        {
            Some(&elf_buf[..en])
        } else {
            None
        };
        let _ = shell.register_app_from_elf_and_manifest(
            exec_buf.as_str(),
            elf_slice,
            Some(manifest_str),
        );
    }

    for raw_line in ls_str.lines() {
        let clean = raw_line.trim().trim_start_matches('/');
        let rest = if let Some(r) = clean.strip_prefix("apps/") {
            r
        } else if scoped_apps {
            clean
        } else {
            continue;
        };
        let Some((dir, file)) = rest.split_once('/') else { continue; };
        if dir.is_empty() || file != "app" {
            continue;
        }
        let already_seen = (0..seen_count).any(|i| {
            core::str::from_utf8(&seen_dirs[i][..seen_lens[i]]).unwrap_or("") == dir
        });
        if already_seen {
            continue;
        }
        let mut app_path = FixedBuf::<64>::new();
        let _ = write!(app_path, "apps/{}/app", dir);
        let elf_slice = if let Ok(ef) = File::open(app_path.as_str())
            && let Ok(en) = ef.read(&mut elf_buf, 0)
            && en > 0
        {
            Some(&elf_buf[..en])
        } else {
            None
        };
        let mut exec_buf = FixedBuf::<64>::new();
        let _ = write!(exec_buf, "/{}", app_path.as_str());
        let _ = shell.register_app_from_elf_and_manifest(exec_buf.as_str(), elf_slice, None);
    }

    shell.installed_app_count
}
