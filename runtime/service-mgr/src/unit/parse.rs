//! Zero-alloc TOML parser and unit entry scanner for `/config/services/*.toml`.

use super::defaults::{DEFAULT_SESSIOND_UNIT_TOML, DEFAULT_SSHD_UNIT_TOML, DEFAULT_USERD_UNIT_TOML};
use super::types::{
    PowerClass, RestartPolicy, ServiceUnit, ServiceVisibility, UnitParseError, eq_ignore_ascii_case,
};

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
            "service_id" | "unit_id" => {
                unit.set_service_id(unquote(val))?;
            }
            "exec" => {
                let s = unquote(val);
                unit.set_exec(s)?;
                has_exec = true;
            }
            "args" => {
                parse_args_array(val, &mut unit)?;
            }
            "enabled" => {
                let s = unquote(val);
                unit.enabled = eq_ignore_ascii_case(s, "true") || s == "1";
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

/// Returns the default core `userd` unit when `/config/services/userd.toml` is absent.
pub fn default_userd_unit() -> ServiceUnit {
    parse_unit_toml(DEFAULT_USERD_UNIT_TOML).unwrap_or_else(|_| {
        let mut u = ServiceUnit::empty();
        let _ = u.set_name("userd");
        let _ = u.set_exec("/services/userd");
        u.enabled = true;
        u.power_class = PowerClass::Critical;
        u.restart_policy = RestartPolicy::Always;
        u.visibility = ServiceVisibility::SystemOnly;
        u
    })
}

/// Returns the core desktop unit when its protected config is unavailable at boot.
pub fn default_sessiond_unit() -> ServiceUnit {
    parse_unit_toml(DEFAULT_SESSIOND_UNIT_TOML).expect("built-in sessiond unit must parse")
}

/// Returns the default `org.dinoforge.sshd` unit (`enabled = false` by default at boot).
pub fn default_sshd_unit() -> ServiceUnit {
    parse_unit_toml(DEFAULT_SSHD_UNIT_TOML).unwrap_or_else(|_| {
        let mut u = ServiceUnit::empty();
        let _ = u.set_name("sshd");
        let _ = u.set_service_id("org.dinoforge.sshd");
        let _ = u.set_exec("/sbin/sshd");
        let _ = u.add_arg("-D");
        let _ = u.add_arg("-e");
        u.enabled = false;
        u.power_class = PowerClass::Background;
        u.restart_policy = RestartPolicy::OnFailure;
        u.visibility = ServiceVisibility::SystemOnly;
        u
    })
}

fn parse_args_array(val: &str, unit: &mut ServiceUnit) -> Result<(), UnitParseError> {
    let trimmed = val.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Err(UnitParseError::InvalidArraySyntax);
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Ok(());
    }
    for item in inner.split(',') {
        let arg = unquote(item.trim());
        if !arg.is_empty() {
            unit.add_arg(arg)?;
        }
    }
    Ok(())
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

/// Extract `.toml` unit entry names from either a directory-scoped `list_dir("/config/services")`
/// output (`sshd.toml`) or a root `FsList` output (`config/services/sshd.toml`), handling arbitrarily
/// large rootfs listings (>2 KiB / >4 KiB).
pub fn collect_service_unit_entries<'a>(
    listing: &'a str,
    scoped_dir: bool,
    out: &mut [&'a str],
) -> usize {
    let mut count = 0usize;
    for line in listing.lines() {
        let entry = line.trim().trim_start_matches('/');
        if entry.is_empty() || !entry.ends_with(".toml") {
            continue;
        }
        let name = if let Some(rest) = entry.strip_prefix("config/services/") {
            rest
        } else if scoped_dir && !entry.contains('/') {
            entry
        } else {
            continue;
        };
        if name.is_empty() || name.contains('/') {
            continue;
        }
        if count < out.len() {
            out[count] = name;
            count += 1;
        }
    }
    count
}
