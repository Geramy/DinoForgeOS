//! Declarative service unit specification and zero-alloc `/config/services/<name>.toml` parser.

/// Maximum byte length of a service name or dependency name.
pub const MAX_NAME_LEN: usize = 24;

/// Maximum byte length of a service executable path.
pub const MAX_EXEC_LEN: usize = 48;

/// Maximum number of `after` DAG dependencies per service unit.
pub const MAX_DEPS: usize = 4;

/// Power and battery scheduling class for a managed service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerClass {
    /// Never throttled or paused (e.g., `userd`, `sessiond`, `serviced`).
    Critical,
    /// Full speed in Balanced/Perf/Turbo, 60% in BatterySaver, 30% in UltraSaver.
    Interactive,
    /// 50% in Balanced, 15% in BatterySaver, paused in UltraSaver or <15% unplugged.
    Background,
    /// Paused whenever on battery; runs ONLY when charging / AC power.
    Opportunistic,
}

impl PowerClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Interactive => "interactive",
            Self::Background => "background",
            Self::Opportunistic => "opportunistic",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let t = s.trim();
        if eq_ignore_ascii_case(t, "critical") {
            Some(Self::Critical)
        } else if eq_ignore_ascii_case(t, "interactive") {
            Some(Self::Interactive)
        } else if eq_ignore_ascii_case(t, "background") {
            Some(Self::Background)
        } else if eq_ignore_ascii_case(t, "opportunistic") {
            Some(Self::Opportunistic)
        } else {
            None
        }
    }
}

/// Restart supervision policy when a managed child exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPolicy {
    Always,
    OnFailure,
    Never,
}

impl RestartPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::OnFailure => "on_failure",
            Self::Never => "never",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let t = s.trim();
        if eq_ignore_ascii_case(t, "always") {
            Some(Self::Always)
        } else if eq_ignore_ascii_case(t, "on_failure")
            || eq_ignore_ascii_case(t, "on-failure")
            || eq_ignore_ascii_case(t, "onfailure")
        {
            Some(Self::OnFailure)
        } else if eq_ignore_ascii_case(t, "never") {
            Some(Self::Never)
        } else {
            None
        }
    }
}

/// IPC visibility & publisher/user isolation policy for a service endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceVisibility {
    /// Accessible only to UID 0 callers matching the service's publisher key.
    SystemOnly,
    /// Strictly isolated to `owner_uid`; cross-publisher same-user callers require consent.
    UserIsolated,
    /// Accessible only to callers sharing the same publisher key; cross-user requires consent.
    SamePublisher,
    /// Accessible across publishers or users with explicit user consent (never auto-approved).
    CrossUserPrompt,
}

impl ServiceVisibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemOnly => "system_only",
            Self::UserIsolated => "user_isolated",
            Self::SamePublisher => "same_publisher",
            Self::CrossUserPrompt => "cross_user_prompt",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let t = s.trim();
        if eq_ignore_ascii_case(t, "system_only")
            || eq_ignore_ascii_case(t, "system-only")
            || eq_ignore_ascii_case(t, "systemonly")
        {
            Some(Self::SystemOnly)
        } else if eq_ignore_ascii_case(t, "user_isolated")
            || eq_ignore_ascii_case(t, "user-isolated")
            || eq_ignore_ascii_case(t, "userisolated")
        {
            Some(Self::UserIsolated)
        } else if eq_ignore_ascii_case(t, "same_publisher")
            || eq_ignore_ascii_case(t, "same-publisher")
            || eq_ignore_ascii_case(t, "samepublisher")
        {
            Some(Self::SamePublisher)
        } else if eq_ignore_ascii_case(t, "cross_user_prompt")
            || eq_ignore_ascii_case(t, "cross-user-prompt")
            || eq_ignore_ascii_case(t, "crossuserprompt")
        {
            Some(Self::CrossUserPrompt)
        } else {
            None
        }
    }
}

/// Declarative specification of a DinoForgeOS managed service unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceUnit {
    pub name: [u8; MAX_NAME_LEN],
    pub exec: [u8; MAX_EXEC_LEN],
    pub after: [[u8; MAX_NAME_LEN]; MAX_DEPS],
    pub after_count: u8,
    pub power_class: PowerClass,
    pub restart_policy: RestartPolicy,
    pub visibility: ServiceVisibility,
    pub owner_uid: u32,
    pub publisher_key_sha256: [u8; 32],
    pub required_caps: u64,
    pub cpu_quota_pct: u8,
    pub wake_interval_ms: u32,
}

impl ServiceUnit {
    /// Returns a zeroed default service unit (`Interactive`, `OnFailure`, `UserIsolated`, 100% quota).
    pub const fn empty() -> Self {
        Self {
            name: [0; MAX_NAME_LEN],
            exec: [0; MAX_EXEC_LEN],
            after: [[0; MAX_NAME_LEN]; MAX_DEPS],
            after_count: 0,
            power_class: PowerClass::Interactive,
            restart_policy: RestartPolicy::OnFailure,
            visibility: ServiceVisibility::UserIsolated,
            owner_uid: 0,
            publisher_key_sha256: [0; 32],
            required_caps: 0,
            cpu_quota_pct: 100,
            wake_interval_ms: 1_000,
        }
    }

    /// Parses a service unit from a TOML string without heap allocation.
    pub fn parse_toml(src: &str) -> Result<Self, UnitParseError> {
        parse_unit_toml(src)
    }

    pub fn name_str(&self) -> &str {
        cstr_slice(&self.name)
    }

    pub fn exec_str(&self) -> &str {
        cstr_slice(&self.exec)
    }

    pub fn dep_count(&self) -> usize {
        (self.after_count as usize).min(MAX_DEPS)
    }

    pub fn dep_str(&self, idx: usize) -> Option<&str> {
        if idx < self.dep_count() {
            Some(cstr_slice(&self.after[idx]))
        } else {
            None
        }
    }

    pub fn set_name(&mut self, name: &str) -> Result<(), UnitParseError> {
        let bytes = name.as_bytes();
        if bytes.is_empty() {
            return Err(UnitParseError::MissingName);
        }
        if bytes.len() > MAX_NAME_LEN {
            return Err(UnitParseError::NameTooLong);
        }
        self.name = [0; MAX_NAME_LEN];
        self.name[..bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    pub fn set_exec(&mut self, exec: &str) -> Result<(), UnitParseError> {
        let bytes = exec.as_bytes();
        if bytes.is_empty() {
            return Err(UnitParseError::MissingExec);
        }
        if bytes.len() > MAX_EXEC_LEN {
            return Err(UnitParseError::ExecTooLong);
        }
        self.exec = [0; MAX_EXEC_LEN];
        self.exec[..bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    pub fn add_dep(&mut self, dep: &str) -> Result<(), UnitParseError> {
        let trimmed = dep.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let idx = self.after_count as usize;
        if idx >= MAX_DEPS {
            return Err(UnitParseError::TooManyDeps);
        }
        let bytes = trimmed.as_bytes();
        if bytes.len() > MAX_NAME_LEN {
            return Err(UnitParseError::NameTooLong);
        }
        self.after[idx] = [0; MAX_NAME_LEN];
        self.after[idx][..bytes.len()].copy_from_slice(bytes);
        self.after_count += 1;
        Ok(())
    }
}

/// Errors returned while parsing a declarative service unit TOML file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitParseError {
    MissingName,
    MissingExec,
    NameTooLong,
    ExecTooLong,
    TooManyDeps,
    InvalidPowerClass,
    InvalidRestartPolicy,
    InvalidVisibility,
    InvalidNumber,
    InvalidSha256Hex,
    InvalidQuota,
    InvalidArraySyntax,
}

/// Parses a 64-character hexadecimal SHA-256 digest into 32 raw bytes.
pub fn parse_hex_sha256(hex: &str) -> Result<[u8; 32], UnitParseError> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != 64 {
        return Err(UnitParseError::InvalidSha256Hex);
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let hi = hex_nibble(bytes[i * 2]).ok_or(UnitParseError::InvalidSha256Hex)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(UnitParseError::InvalidSha256Hex)?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(out)
}

/// Zero-alloc TOML parser for `/config/services/<name>.toml`.
pub fn parse_unit_toml(src: &str) -> Result<ServiceUnit, UnitParseError> {
    let mut unit = ServiceUnit::empty();
    let mut has_name = false;
    let mut has_exec = false;

    for raw_line in src.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        match key {
            "name" => {
                let s = unquote(val);
                unit.set_name(s)?;
                has_name = true;
            }
            "exec" => {
                let s = unquote(val);
                unit.set_exec(s)?;
                has_exec = true;
            }
            "after" => {
                parse_after_array(val, &mut unit)?;
            }
            "power_class" => {
                unit.power_class =
                    PowerClass::parse(unquote(val)).ok_or(UnitParseError::InvalidPowerClass)?;
            }
            "restart_policy" | "restart" => {
                unit.restart_policy = RestartPolicy::parse(unquote(val))
                    .ok_or(UnitParseError::InvalidRestartPolicy)?;
            }
            "visibility" => {
                unit.visibility = ServiceVisibility::parse(unquote(val))
                    .ok_or(UnitParseError::InvalidVisibility)?;
            }
            "owner_uid" => {
                let v = parse_u64_auto(unquote(val))?;
                unit.owner_uid = u32::try_from(v).map_err(|_| UnitParseError::InvalidNumber)?;
            }
            "publisher_key_sha256" => {
                let s = unquote(val);
                if !s.is_empty() {
                    unit.publisher_key_sha256 = parse_hex_sha256(s)?;
                }
            }
            "required_caps" => {
                unit.required_caps = parse_u64_auto(unquote(val))?;
            }
            "cpu_quota_pct" => {
                let v = parse_u64_auto(unquote(val))?;
                if v == 0 || v > 100 {
                    return Err(UnitParseError::InvalidQuota);
                }
                unit.cpu_quota_pct = v as u8;
            }
            "wake_interval_ms" => {
                let v = parse_u64_auto(unquote(val))?;
                unit.wake_interval_ms =
                    u32::try_from(v).map_err(|_| UnitParseError::InvalidNumber)?;
            }
            _ => {}
        }
    }

    if !has_name {
        return Err(UnitParseError::MissingName);
    }
    if !has_exec {
        return Err(UnitParseError::MissingExec);
    }
    Ok(unit)
}

fn parse_after_array(val: &str, unit: &mut ServiceUnit) -> Result<(), UnitParseError> {
    let trimmed = val.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Err(UnitParseError::InvalidArraySyntax);
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Ok(());
    }
    for item in inner.split(',') {
        let dep = unquote(item.trim());
        if !dep.is_empty() {
            unit.add_dep(dep)?;
        }
    }
    Ok(())
}

fn parse_u64_auto(s: &str) -> Result<u64, UnitParseError> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| UnitParseError::InvalidNumber)
    } else {
        t.parse::<u64>().map_err(|_| UnitParseError::InvalidNumber)
    }
}

fn unquote(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_double && !in_single => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn cstr_slice(buf: &[u8]) -> &str {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..len]).unwrap_or("")
}

pub(crate) fn eq_ignore_ascii_case(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0;
    while i < ab.len() {
        if ab[i].to_ascii_lowercase() != bb[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}
