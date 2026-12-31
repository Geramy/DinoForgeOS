//! Built-in service units used when protected configuration is unavailable at boot.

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

/// Boot-time desktop unit used when its protected on-disk config cannot be read yet.
pub const DEFAULT_SESSIOND_UNIT_TOML: &str = "\
# DinoForgeOS Desktop & Window Compositor Session Daemon
[service]
name = \"sessiond\"
exec = \"/services/sessiond\"
after = [\"userd\"]
enabled = true
power_class = \"critical\"
restart_policy = \"always\"
visibility = \"same_publisher\"
owner_uid = 0
publisher_key_sha256 = \"d10f0a9e00000000000000000000000000000000000000000000000000000001\"
required_caps = 0x03
cpu_quota_pct = 100
wake_interval_ms = 16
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
