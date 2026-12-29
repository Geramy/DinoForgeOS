use core::fmt::Write;
use runtime_abi::syscall::SpawnExDesc;
use runtime_syslib::{Console, proc};

use crate::builtins::exec_builtin;
use crate::shell_state::{
    MAX_LINE_LEN, SHELL_PATH, ShellState, expand_env, pack_argv, pack_envp, split_first_token,
};

pub fn spawn_background_ex(state: &ShellState, full_path: &str, args: &str) -> Result<u64, isize> {
    let mut argv_buf = [0u8; 2048];
    let argv_len = pack_argv(full_path, args, &mut argv_buf)?;
    let mut env_buf = [0u8; 2048];
    let env_len = pack_envp(state, &mut env_buf)?;

    let desc = SpawnExDesc {
        path_ptr: full_path.as_ptr() as u64,
        path_len: full_path.len() as u64,
        argv_ptr: argv_buf.as_ptr() as u64,
        argv_len: argv_len as u64,
        envp_ptr: if env_len > 0 { env_buf.as_ptr() as u64 } else { 0 },
        envp_len: env_len as u64,
        stdin_h: 0,
        stdout_h: 0,
        stderr_h: 0,
    };
    proc::spawn_ex(&desc).map_err(|e| e as isize)
}

pub fn spawn_and_wait(state: &ShellState, full_path: &str, args: &str) -> Result<i32, isize> {
    let pid = spawn_background_ex(state, full_path, args)?;
    proc::wait(pid).map_err(|e| e as isize)
}

pub fn spawn_from_path(state: &ShellState, cmd: &str, args: &str) -> Result<i32, isize> {
    if cmd.contains('/') {
        return spawn_and_wait(state, cmd, args);
    }
    let path_env = state.get_env("PATH").unwrap_or(SHELL_PATH);
    let mut last_err: isize = -2;
    for dir in path_env.split(':') {
        let prefix = dir.trim().trim_end_matches('/');
        if prefix.is_empty() {
            continue;
        }
        let mut path_buf = [0u8; 256];
        let needed = prefix.len() + 1 + cmd.len();
        if needed > path_buf.len() {
            return Err(-22);
        }
        path_buf[..prefix.len()].copy_from_slice(prefix.as_bytes());
        path_buf[prefix.len()] = b'/';
        path_buf[prefix.len() + 1..needed].copy_from_slice(cmd.as_bytes());
        let path_str = core::str::from_utf8(&path_buf[..needed]).unwrap_or("");
        match spawn_and_wait(state, path_str, args) {
            Ok(code) => return Ok(code),
            Err(-2) => last_err = -2,
            Err(e) => return Err(e),
        }
    }
    Err(last_err)
}

pub fn exec_single_cmd(state: &mut ShellState, raw_cmd: &str) -> bool {
    let mut out = Console;
    let mut expanded_buf = [0u8; MAX_LINE_LEN];
    let expanded = expand_env(state, raw_cmd, &mut expanded_buf);
    let (cmd, rest) = split_first_token(expanded);
    if cmd.is_empty() {
        return false;
    }
    state.commands_run = state.commands_run.saturating_add(1);

    if let Some(should_exit) = exec_builtin(state, cmd, rest) {
        return should_exit;
    }

    if let Some(bg_cmd) = expanded.trim().strip_suffix('&') {
        let (bg_bin, bg_rest) = split_first_token(bg_cmd.trim());
        if !bg_bin.is_empty() {
            if bg_bin.contains('/') {
                match spawn_background_ex(state, bg_bin, bg_rest) {
                    Ok(pid) => {
                        let _ = writeln!(out, "[bg] {} started (pid={})", bg_bin, pid);
                    }
                    Err(e) => {
                        let _ = writeln!(out, "spawn {} failed: {}", bg_bin, e);
                    }
                }
            } else {
                let _ = writeln!(out, "{}: background launch requires path or PATH lookup", bg_bin);
            }
            return false;
        }
    }
    match spawn_from_path(state, cmd, rest) {
        Ok(_code) => {}
        Err(-2) => {
            let _ = writeln!(
                out,
                "{}: command not found in PATH={}",
                cmd,
                state.get_env("PATH").unwrap_or(SHELL_PATH)
            );
        }
        Err(e) => {
            let _ = writeln!(out, "spawn {} failed: {}", cmd, e);
        }
    }
    false
}

pub fn exec_line(state: &mut ShellState, line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b';' && !in_quotes {
            let seg = line[start..i].trim();
            if !seg.is_empty() && exec_single_cmd(state, seg) {
                return true;
            }
            start = i + 1;
        }
    }
    let tail = line[start..].trim();
    if !tail.is_empty() && exec_single_cmd(state, tail) {
        return true;
    }
    false
}
