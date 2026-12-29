//! Zero-alloc `#![no_std]` `grants.db` parser & serializer for explicit OS capability & SSH consent.
//!
//! Preserves all kernel-written `grants.db` records (`<app>:dev:<n>`, `<app>:net`, `<app>:path:<p>`,
//! `!deny:...`) while managing `ssh_server_remote_access` opt-in consent.
//!
//! Security guarantee: SSH Remote Access is **NEVER** silently auto-approved; `parse_ssh_grant`
//! returns `granted: false` unless an explicit non-denied `ssh_server_remote_access:<user>:...`
//! record is present in `data/services/userd/grants.db`.

/// DinoFS relative path to the Class-S encrypted consent grant store.
pub const GRANTS_DB_PATH: &str = "data/services/userd/grants.db";

/// Canonical grant capability key for the OpenSSH Remote Access server.
pub const SSH_GRANT_KEY: &str = "ssh_server_remote_access";

/// Canonical systemd-style reverse-DNS service unit ID for `sshd`.
pub const SSHD_UNIT_ID: &str = "org.dinoforge.sshd";

/// Path where `sshd` writes the SHA-256 fingerprint (`SHA256:...`) of its Ed25519 host key.
pub const SSHD_HOSTKEY_FP_PATH: &str = "run/ssh_host_ed25519.fp";

/// Class-A FBE vault path where `sshd` stores `ssh_host_ed25519_key.pub`.
pub const SSHD_HOSTKEY_PUB_PATH: &str = "users/admin/vault/ssh/ssh_host_ed25519_key.pub";

/// Allowed SSH authentication modes persisted in `grants.db`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshAuthMode {
    KeysOnly,
    PasswordAndKeys,
}

impl SshAuthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeysOnly => "keys_only",
            Self::PasswordAndKeys => "password_and_keys",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::KeysOnly => "Keys-Only",
            Self::PasswordAndKeys => "Password+Keys",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let t = s.trim();
        if t.eq_ignore_ascii_case("keys_only")
            || t.eq_ignore_ascii_case("keys-only")
            || t.eq_ignore_ascii_case("keysonly")
        {
            Some(Self::KeysOnly)
        } else if t.eq_ignore_ascii_case("password_and_keys")
            || t.eq_ignore_ascii_case("password-and-keys")
            || t.eq_ignore_ascii_case("password+keys")
            || t.eq_ignore_ascii_case("password")
        {
            Some(Self::PasswordAndKeys)
        } else {
            None
        }
    }
}

/// Parsed SSH Server Remote Access consent entry from `grants.db`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshConsentRecord {
    pub granted: bool,
    pub explicit_denied: bool,
    pub mode: SshAuthMode,
    pub timestamp_ns: u64,
}

impl SshConsentRecord {
    pub const fn default_denied() -> Self {
        Self {
            granted: false,
            explicit_denied: false,
            mode: SshAuthMode::KeysOnly,
            timestamp_ns: 0,
        }
    }
}

fn parse_mode_and_ts(tail: &str) -> (SshAuthMode, u64) {
    let mut mode = SshAuthMode::KeysOnly;
    let mut ts = 0u64;
    for part in tail.split(':') {
        if let Some(m) = part.strip_prefix("mode=") {
            if let Some(parsed) = SshAuthMode::parse(m) {
                mode = parsed;
            }
        } else if let Some(t) = part.strip_prefix("ts=") {
            if let Ok(parsed) = t.trim().parse::<u64>() {
                ts = parsed;
            }
        }
    }
    (mode, ts)
}

/// Reads the `ssh_server_remote_access` consent record for `user` from `grants.db` contents.
///
/// Fails closed (`granted = false`) if absent, malformed, or explicitly denied (`!deny:...`).
pub fn parse_ssh_grant(db_text: &str, user: &str) -> SshConsentRecord {
    let u = user.trim();
    if u.is_empty() || u.contains(':') || u.contains('\n') || u.contains('\r') {
        return SshConsentRecord::default_denied();
    }

    let mut out = SshConsentRecord::default_denied();
    for raw in db_text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("!deny:") {
            if let Some(after_key) = rest.strip_prefix(SSH_GRANT_KEY).and_then(|s| s.strip_prefix(':'))
                && let Some(after_user) = after_key.strip_prefix(u)
                && (after_user.is_empty() || after_user.starts_with(':'))
            {
                let (mode, ts) = parse_mode_and_ts(after_user.trim_start_matches(':'));
                out = SshConsentRecord {
                    granted: false,
                    explicit_denied: true,
                    mode,
                    timestamp_ns: ts,
                };
            }
        } else if let Some(after_key) = line
            .strip_prefix(SSH_GRANT_KEY)
            .and_then(|s| s.strip_prefix(':'))
            && let Some(after_user) = after_key.strip_prefix(u)
            && (after_user.is_empty() || after_user.starts_with(':'))
        {
            let (mode, ts) = parse_mode_and_ts(after_user.trim_start_matches(':'));
            out = SshConsentRecord {
                granted: true,
                explicit_denied: false,
                mode,
                timestamp_ns: ts,
            };
        }
    }
    out
}

fn is_user_ssh_grant_line(line: &str, user: &str) -> bool {
    let body = line.strip_prefix("!deny:").unwrap_or(line);
    if let Some(after_key) = body
        .strip_prefix(SSH_GRANT_KEY)
        .and_then(|s| s.strip_prefix(':'))
        && let Some(after_user) = after_key.strip_prefix(user)
    {
        return after_user.is_empty() || after_user.starts_with(':');
    }
    false
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> bool {
        if self.pos + bytes.len() > self.buf.len() {
            return false;
        }
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        true
    }

    fn push_str(&mut self, s: &str) -> bool {
        self.push_bytes(s.as_bytes())
    }

    fn push_u64(&mut self, mut v: u64) -> bool {
        let mut tmp = [0u8; 20];
        let mut idx = tmp.len();
        if v == 0 {
            return self.push_bytes(b"0");
        }
        while v > 0 {
            idx -= 1;
            tmp[idx] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        self.push_bytes(&tmp[idx..])
    }
}

/// Rewrites `db_text` into `out`, preserving all other kernel/service grants and updating the
/// `ssh_server_remote_access` consent record for `user`. Returns bytes written (`0` on invalid
/// user or buffer overflow).
pub fn upsert_ssh_grant(
    db_text: &str,
    user: &str,
    granted: bool,
    mode: SshAuthMode,
    timestamp_ns: u64,
    out: &mut [u8],
) -> usize {
    let u = user.trim();
    if u.is_empty() || u.contains(':') || u.contains('\n') || u.contains('\r') {
        return 0;
    }

    let mut w = SliceWriter::new(out);
    let mut saw_header = false;
    for raw in db_text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line == "# grants" {
            saw_header = true;
        }
        if is_user_ssh_grant_line(line, u) {
            continue;
        }
        if !w.push_str(line) || !w.push_bytes(b"\n") {
            return 0;
        }
    }

    if w.pos == 0 && !saw_header && !w.push_str("# grants\n") {
        return 0;
    }

    if !granted && !w.push_str("!deny:") {
        return 0;
    }
    if !w.push_str(SSH_GRANT_KEY)
        || !w.push_bytes(b":")
        || !w.push_str(u)
        || !w.push_str(":mode=")
        || !w.push_str(mode.as_str())
        || !w.push_str(":ts=")
        || !w.push_u64(timestamp_ns)
        || !w.push_bytes(b"\n")
    {
        return 0;
    }
    w.pos
}
