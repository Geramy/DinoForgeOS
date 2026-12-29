use runtime_syslib::{clock_now_ns, fs};

pub const SHELL_PATH: &str = "/bin";
pub const MAX_LINE_LEN: usize = 512;
const MAX_ENV_VARS: usize = 16;
const MAX_ENV_KEY: usize = 32;
const MAX_ENV_VAL: usize = 96;

#[derive(Clone, Copy)]
pub struct EnvEntry {
    pub used: bool,
    pub key: [u8; MAX_ENV_KEY],
    pub key_len: usize,
    pub val: [u8; MAX_ENV_VAL],
    pub val_len: usize,
}

impl EnvEntry {
    pub const fn empty() -> Self {
        Self {
            used: false,
            key: [0; MAX_ENV_KEY],
            key_len: 0,
            val: [0; MAX_ENV_VAL],
            val_len: 0,
        }
    }

    pub fn key_str(&self) -> &str {
        core::str::from_utf8(&self.key[..self.key_len]).unwrap_or("")
    }

    pub fn val_str(&self) -> &str {
        core::str::from_utf8(&self.val[..self.val_len]).unwrap_or("")
    }
}

pub struct ShellState {
    pub env: [EnvEntry; MAX_ENV_VARS],
    pub pwd: [u8; 128],
    pub pwd_len: usize,
    pub boot_ns: u64,
    pub commands_run: u32,
}

impl ShellState {
    pub fn new() -> Self {
        let mut st = Self {
            env: [EnvEntry::empty(); MAX_ENV_VARS],
            pwd: [0; 128],
            pwd_len: 1,
            boot_ns: clock_now_ns(),
            commands_run: 0,
        };
        st.pwd[0] = b'/';
        st.set_env("PATH", SHELL_PATH);
        st.set_env("SHELL", "/init");
        st.set_env("PWD", "/");
        st.set_env("HOME", "/users/admin");
        st
    }

    pub fn pwd_str(&self) -> &str {
        core::str::from_utf8(&self.pwd[..self.pwd_len]).unwrap_or("/")
    }

    pub fn get_env(&self, key: &str) -> Option<&str> {
        for e in &self.env {
            if e.used && e.key_str() == key {
                return Some(e.val_str());
            }
        }
        None
    }

    pub fn set_env(&mut self, key: &str, val: &str) -> bool {
        let k = key.trim();
        if k.is_empty() || k.len() > MAX_ENV_KEY {
            return false;
        }
        for e in &mut self.env {
            if e.used && e.key_str() == k {
                let vlen = val.len().min(MAX_ENV_VAL);
                e.val[..vlen].copy_from_slice(&val.as_bytes()[..vlen]);
                e.val_len = vlen;
                return true;
            }
        }
        for e in &mut self.env {
            if !e.used {
                e.used = true;
                e.key[..k.len()].copy_from_slice(k.as_bytes());
                e.key_len = k.len();
                let vlen = val.len().min(MAX_ENV_VAL);
                e.val[..vlen].copy_from_slice(&val.as_bytes()[..vlen]);
                e.val_len = vlen;
                return true;
            }
        }
        false
    }

    pub fn change_dir(&mut self, target: &str) {
        let t = target.trim();
        if t.is_empty() || t == "/" || t == "~" {
            if t == "~"
                && let Some(home) = self.get_env("HOME")
            {
                let mut tmp = [0u8; 128];
                let n = home.len().min(tmp.len());
                tmp[..n].copy_from_slice(&home.as_bytes()[..n]);
                self.pwd[..n].copy_from_slice(&tmp[..n]);
                self.pwd_len = n;
                self.set_env("PWD", core::str::from_utf8(&tmp[..n]).unwrap_or("/"));
                return;
            }
            self.pwd[0] = b'/';
            self.pwd_len = 1;
            self.set_env("PWD", "/");
            return;
        }

        let mut parts: [&str; 16] = [""; 16];
        let mut depth = 0usize;
        let mut base_buf = [0u8; 128];
        let base_len = self.pwd_len;
        base_buf[..base_len].copy_from_slice(&self.pwd[..base_len]);
        let base_str = core::str::from_utf8(&base_buf[..base_len]).unwrap_or("/");

        if !t.starts_with('/') {
            for seg in base_str.split('/') {
                if !seg.is_empty() && depth < parts.len() {
                    parts[depth] = seg;
                    depth += 1;
                }
            }
        }
        for seg in t.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            } else if seg == ".." {
                if depth > 0 {
                    depth -= 1;
                }
            } else if depth < parts.len() {
                parts[depth] = seg;
                depth += 1;
            }
        }

        let mut out_buf = [0u8; 128];
        let mut out_len = 0usize;
        if depth == 0 {
            out_buf[0] = b'/';
            out_len = 1;
        } else {
            for seg in &parts[..depth] {
                if out_len + 1 + seg.len() > out_buf.len() {
                    break;
                }
                out_buf[out_len] = b'/';
                out_len += 1;
                out_buf[out_len..out_len + seg.len()].copy_from_slice(seg.as_bytes());
                out_len += seg.len();
            }
        }

        self.pwd[..out_len].copy_from_slice(&out_buf[..out_len]);
        self.pwd_len = out_len;
        let pwd_s = core::str::from_utf8(&out_buf[..out_len]).unwrap_or("/");
        self.set_env("PWD", pwd_s);
        let _ = fs::chdir(pwd_s);
    }
}

pub fn strip_quotes(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

pub fn split_first_token(s: &str) -> (&str, &str) {
    let s = s.trim();
    if s.is_empty() {
        return ("", "");
    }
    let bytes = s.as_bytes();
    if bytes[0] == b'"' {
        for i in 1..bytes.len() {
            if bytes[i] == b'"' {
                return (&s[1..i], s[i + 1..].trim());
            }
        }
        return (&s[1..], "");
    }
    for (i, &b) in bytes.iter().enumerate() {
        if b == b' ' || b == b'\t' {
            return (&s[..i], s[i + 1..].trim());
        }
    }
    (s, "")
}

pub fn expand_env<'a>(state: &ShellState, input: &str, out: &'a mut [u8; MAX_LINE_LEN]) -> &'a str {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut w = 0usize;
    while i < bytes.len() && w < out.len() {
        if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
            {
                end += 1;
            }
            if end > start {
                let name = core::str::from_utf8(&bytes[start..end]).unwrap_or("");
                if let Some(val) = state.get_env(name) {
                    let vb = val.as_bytes();
                    let n = vb.len().min(out.len() - w);
                    out[w..w + n].copy_from_slice(&vb[..n]);
                    w += n;
                }
                i = end;
                continue;
            }
        }
        out[w] = bytes[i];
        w += 1;
        i += 1;
    }
    core::str::from_utf8(&out[..w]).unwrap_or("")
}

pub fn pack_argv(full_path: &str, args: &str, buf: &mut [u8; 2048]) -> Result<usize, isize> {
    let pb = full_path.as_bytes();
    if pb.is_empty() || pb.len() + 1 > buf.len() {
        return Err(-22);
    }
    buf[..pb.len()].copy_from_slice(pb);
    buf[pb.len()] = 0;
    let mut w = pb.len() + 1;

    let bytes = args.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let tok_start = w;
        let mut quote: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            match quote {
                None => {
                    if b.is_ascii_whitespace() {
                        break;
                    } else if b == b'\'' || b == b'"' {
                        quote = Some(b);
                    } else if b == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        if w >= buf.len() {
                            return Err(-22);
                        }
                        buf[w] = bytes[i];
                        w += 1;
                    } else {
                        if w >= buf.len() {
                            return Err(-22);
                        }
                        buf[w] = b;
                        w += 1;
                    }
                }
                Some(q) => {
                    if b == q {
                        quote = None;
                    } else if q == b'"'
                        && b == b'\\'
                        && i + 1 < bytes.len()
                        && (bytes[i + 1] == b'"' || bytes[i + 1] == b'\\')
                    {
                        i += 1;
                        if w >= buf.len() {
                            return Err(-22);
                        }
                        buf[w] = bytes[i];
                        w += 1;
                    } else {
                        if w >= buf.len() {
                            return Err(-22);
                        }
                        buf[w] = b;
                        w += 1;
                    }
                }
            }
            i += 1;
        }
        if w > tok_start {
            if w >= buf.len() {
                return Err(-22);
            }
            buf[w] = 0;
            w += 1;
        }
    }
    Ok(w)
}

pub fn pack_envp(state: &ShellState, buf: &mut [u8; 2048]) -> Result<usize, isize> {
    let mut w = 0usize;
    for e in &state.env {
        if !e.used {
            continue;
        }
        let needed = e.key_len + 1 + e.val_len + 1;
        if w + needed > buf.len() {
            return Err(-22);
        }
        buf[w..w + e.key_len].copy_from_slice(&e.key[..e.key_len]);
        w += e.key_len;
        buf[w] = b'=';
        w += 1;
        buf[w..w + e.val_len].copy_from_slice(&e.val[..e.val_len]);
        w += e.val_len;
        buf[w] = 0;
        w += 1;
    }
    Ok(w)
}
