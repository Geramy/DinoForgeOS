//! Core unit types, constants, and zero-alloc accessors.

/// Maximum byte length of a service name or dependency name.
pub const MAX_NAME_LEN: usize = 24;

/// Maximum byte length of a reverse-DNS unit identifier (e.g. `org.dinoforge.sshd`).
pub const MAX_UNIT_ID_LEN: usize = 32;

/// Maximum byte length of a service executable path.
pub const MAX_EXEC_LEN: usize = 48;

/// Maximum number of CLI arguments per service unit.
pub const MAX_ARGS: usize = 4;

/// Maximum byte length per service CLI argument.
pub const MAX_ARG_LEN: usize = 24;

/// Maximum number of `after` DAG dependencies per service unit.
pub const MAX_DEPS: usize = 4;

/// Canonical default unit TOML for core user/vault daemon (`userd`).
pub const DEFAULT_USERD_UNIT_TOML: &str = "\
# DinoForgeOS Core User & FBE Vault Service
[service]
name = \"userd\"
exec = \"/services/userd\"
after = []
enabled = true
power_class = \"critical\"
restart_policy = \"always\"
visibility = \"system_only\"
owner_uid = 0
required_caps = 0x01
cpu_quota_pct = 100
wake_interval_ms = 500
";

/// Canonical default unit TOML for OpenSSH Server (`org.dinoforge.sshd`, disabled at boot).
pub const DEFAULT_SSHD_UNIT_TOML: &str = "\
# DinoForgeOS OpenSSH Server (Explicit User Opt-In Required via OOBE/Settings/dinoctl)
[service]
name = \"sshd\"
service_id = \"org.dinoforge.sshd\"
exec = \"/sbin/sshd\"
args = [\"-D\", \"-e\"]
after = [\"userd\"]
enabled = false
power_class = \"background\"
restart_policy = \"on_failure\"
visibility = \"system_only\"
owner_uid = 0
required_caps = 0x05
cpu_quota_pct = 50
wake_interval_ms = 2000
";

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
    pub service_id: [u8; MAX_UNIT_ID_LEN],
    pub exec: [u8; MAX_EXEC_LEN],
    pub args: [[u8; MAX_ARG_LEN]; MAX_ARGS],
    pub args_count: u8,
    pub enabled: bool,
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
            service_id: [0; MAX_UNIT_ID_LEN],
            exec: [0; MAX_EXEC_LEN],
            args: [[0; MAX_ARG_LEN]; MAX_ARGS],
            args_count: 0,
            enabled: true,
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
        super::parse::parse_unit_toml(src)
    }

    pub fn name_str(&self) -> &str {
        cstr_slice(&self.name)
    }

    pub fn service_id_str(&self) -> &str {
        let id = cstr_slice(&self.service_id);
        if id.is_empty() {
            self.name_str()
        } else {
            id
        }
    }

    pub fn matches_name_or_id(&self, query: &str) -> bool {
        let q = query.trim();
        !q.is_empty() && (self.name_str() == q || self.service_id_str() == q)
    }

    pub fn exec_str(&self) -> &str {
        cstr_slice(&self.exec)
    }

    pub fn arg_count(&self) -> usize {
        (self.args_count as usize).min(MAX_ARGS)
    }

    pub fn arg_str(&self, idx: usize) -> Option<&str> {
        if idx < self.arg_count() {
            Some(cstr_slice(&self.args[idx]))
        } else {
            None
        }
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

    pub fn set_service_id(&mut self, id: &str) -> Result<(), UnitParseError> {
        let bytes = id.trim().as_bytes();
        if bytes.len() > MAX_UNIT_ID_LEN {
            return Err(UnitParseError::NameTooLong);
        }
        self.service_id = [0; MAX_UNIT_ID_LEN];
        self.service_id[..bytes.len()].copy_from_slice(bytes);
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

    pub fn add_arg(&mut self, arg: &str) -> Result<(), UnitParseError> {
        let trimmed = arg.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let idx = self.args_count as usize;
        if idx >= MAX_ARGS {
            return Err(UnitParseError::TooManyDeps);
        }
        let bytes = trimmed.as_bytes();
        if bytes.len() > MAX_ARG_LEN {
            return Err(UnitParseError::NameTooLong);
        }
        self.args[idx] = [0; MAX_ARG_LEN];
        self.args[idx][..bytes.len()].copy_from_slice(bytes);
        self.args_count += 1;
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
