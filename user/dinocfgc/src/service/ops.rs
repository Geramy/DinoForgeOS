use anyhow::{Context, Result, bail};
use runtime_service_mgr::{
    DEFAULT_SSHD_UNIT_TOML, SSHD_UNIT_ID, SshAuthMode, parse_ssh_grant, parse_unit_toml,
    upsert_ssh_grant,
};
use std::fs;
use std::path::{Path, PathBuf};

use crate::atomic_lkg::atomic_write_file;

use super::{ServiceCmdOptions, ServicePaths, now_ns, unix_roundtrip};

fn find_unit_toml_path(paths: &ServicePaths, name_or_id: &str) -> Option<(PathBuf, String)> {
    let direct = paths.services_dir.join(format!("{name_or_id}.toml"));
    if direct.is_file()
        && let Ok(text) = fs::read_to_string(&direct)
        && let Ok(unit) = parse_unit_toml(&text)
    {
        return Some((direct, unit.name_str().to_string()));
    }

    if let Ok(rd) = fs::read_dir(&paths.services_dir) {
        let mut candidates: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("toml"))
            .collect();
        candidates.sort();
        for p in candidates {
            if let Ok(text) = fs::read_to_string(&p)
                && let Ok(unit) = parse_unit_toml(&text)
                && (unit.name_str() == name_or_id || unit.service_id_str() == name_or_id)
            {
                return Some((p, unit.name_str().to_string()));
            }
        }
    }

    if name_or_id == "sshd" || name_or_id == SSHD_UNIT_ID {
        return Some((paths.services_dir.join("sshd.toml"), "sshd".to_string()));
    }
    None
}

fn persist_unit_enabled(unit_path: &Path, is_ssh: bool, enabled: bool) -> Result<()> {
    let existing = if unit_path.is_file() {
        fs::read_to_string(unit_path)?
    } else if is_ssh {
        DEFAULT_SSHD_UNIT_TOML.to_string()
    } else {
        bail!("unit file {} not found", unit_path.display());
    };

    let mut out = String::with_capacity(existing.len() + 32);
    let mut saw_enabled = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("enabled")
            && trimmed
                .strip_prefix("enabled")
                .is_some_and(|rest| rest.trim_start().starts_with('='))
        {
            out.push_str(&format!("enabled = {}\n", if enabled { "true" } else { "false" }));
            saw_enabled = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !saw_enabled {
        out.push_str(&format!("enabled = {}\n", if enabled { "true" } else { "false" }));
    }
    atomic_write_file(unit_path, out.as_bytes())
}

fn parse_unit_enabled_flag(text: &str) -> bool {
    for line in text.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == "enabled"
        {
            return v.trim() == "true";
        }
    }
    false
}

fn upsert_grants_direct(
    grants_db: &Path,
    user: &str,
    granted: bool,
    mode: SshAuthMode,
) -> Result<()> {
    let existing = if grants_db.is_file() {
        fs::read_to_string(grants_db)?
    } else {
        String::new()
    };
    let mut out = vec![0u8; existing.len() + 512];
    let n = upsert_ssh_grant(&existing, user, granted, mode, now_ns(), &mut out);
    if n == 0 {
        bail!("failed to update ssh grant in {}", grants_db.display());
    }
    atomic_write_file(grants_db, &out[..n])
}

fn is_valid_ssh_pubkey(pk: &str) -> bool {
    let t = pk.trim();
    if t.is_empty() || t.contains('\n') || t.contains('\r') || t.len() > 512 {
        return false;
    }
    let mut parts = t.split_whitespace();
    let Some(algo) = parts.next() else {
        return false;
    };
    let Some(blob) = parts.next() else {
        return false;
    };
    matches!(algo, "ssh-ed25519" | "ssh-rsa" | "ecdsa-sha2-nistp256") && blob.len() >= 16
}

fn add_authkey_direct(root: &Path, user: &str, pubkey: &str) -> Result<()> {
    if !is_valid_ssh_pubkey(pubkey) {
        bail!("invalid SSH public key format");
    }
    let clean = pubkey.trim();
    for rel in [
        format!("users/{user}/vault/.ssh/authorized_keys"),
        format!("users/{user}/.ssh/authorized_keys"),
    ] {
        let p = root.join(rel);
        let existing = if p.is_file() {
            fs::read_to_string(&p)?
        } else {
            String::new()
        };
        if existing.lines().any(|l| l.trim() == clean) {
            continue;
        }
        let mut next = existing;
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        next.push_str(clean);
        next.push('\n');
        atomic_write_file(&p, next.as_bytes())?;
    }
    Ok(())
}

/// Executes `dinoctl service <enable|disable|status> <name>` against `/run/serviced.sock`
/// and `/run/userd.sock` (with atomic file fallback when daemons are offline).
pub fn run_service_command(
    paths: &ServicePaths,
    action: &str,
    name: &str,
    opts: &ServiceCmdOptions,
) -> Result<String> {
    run_service_command_with(paths, action, name, opts, unix_roundtrip)
}

/// Static-dispatch variant of [`run_service_command`] accepting a custom socket roundtrip transport.
pub fn run_service_command_with<F>(
    paths: &ServicePaths,
    action: &str,
    name: &str,
    opts: &ServiceCmdOptions,
    mut roundtrip: F,
) -> Result<String>
where
    F: FnMut(&Path, &str) -> Result<Option<String>>,
{
    let (unit_path, unit_name) = find_unit_toml_path(paths, name)
        .with_context(|| format!("service '{name}' not found under {}", paths.services_dir.display()))?;
    let is_ssh = unit_name == "sshd";

    match action {
        "status" => handle_service_status(paths, name, &unit_path, is_ssh, opts, &mut roundtrip),
        "enable" => {
            if is_ssh {
                if let Some(ref pk) = opts.pubkey {
                    if !is_valid_ssh_pubkey(pk) {
                        bail!("invalid SSH public key");
                    }
                    let kreq = format!("AUTHKEY_ADD {} {}\n", opts.user, pk.trim());
                    match roundtrip(&paths.userd_sock, &kreq)? {
                        Some(resp) if resp.starts_with("OK") => {}
                        Some(resp) => bail!("userd rejected AUTHKEY_ADD: {resp}"),
                        None => add_authkey_direct(&paths.root, &opts.user, pk)?,
                    }
                }
                let greq = format!("SET_SSH_GRANT {} enable {} {}\n", opts.user, opts.mode.as_str(), now_ns());
                match roundtrip(&paths.userd_sock, &greq)? {
                    Some(resp) if resp.starts_with("OK") => {}
                    Some(resp) => bail!("userd rejected SET_SSH_GRANT: {resp}"),
                    None => upsert_grants_direct(&paths.grants_db, &opts.user, true, opts.mode)?,
                }
            }
            persist_unit_enabled(&unit_path, is_ssh, true)?;
            let sreq = format!("ENABLE {name}\n");
            if let Some(resp) = roundtrip(&paths.serviced_sock, &sreq)? {
                if resp.starts_with("OK") {
                    return Ok(format!("{resp}\n"));
                }
                bail!("{resp}");
            }
            Ok(format!(
                "OK ENABLED {} (persisted enabled=true, consent={}, mode={})\n",
                name,
                is_ssh,
                opts.mode.as_str()
            ))
        }
        "disable" => {
            if is_ssh {
                let greq = format!("SET_SSH_GRANT {} disable {} {}\n", opts.user, opts.mode.as_str(), now_ns());
                match roundtrip(&paths.userd_sock, &greq)? {
                    Some(resp) if resp.starts_with("OK") => {}
                    Some(resp) => bail!("userd rejected SET_SSH_GRANT: {resp}"),
                    None => upsert_grants_direct(&paths.grants_db, &opts.user, false, opts.mode)?,
                }
            }
            persist_unit_enabled(&unit_path, is_ssh, false)?;
            let sreq = format!("DISABLE {name}\n");
            if let Some(resp) = roundtrip(&paths.serviced_sock, &sreq)? {
                if resp.starts_with("OK") {
                    return Ok(format!("{resp}\n"));
                }
                bail!("{resp}");
            }
            Ok(format!("OK DISABLED {} (persisted enabled=false)\n", name))
        }
        other => bail!("unknown service action '{other}' (expected enable|disable|status)"),
    }
}

fn handle_service_status<F>(
    paths: &ServicePaths,
    name: &str,
    unit_path: &Path,
    is_ssh: bool,
    opts: &ServiceCmdOptions,
    roundtrip: &mut F,
) -> Result<String>
where
    F: FnMut(&Path, &str) -> Result<Option<String>>,
{
    let req = format!("STATUS {name}\n");
    if let Some(resp) = roundtrip(&paths.serviced_sock, &req)? {
        if resp.starts_with("OK") {
            return Ok(format!("{resp}\n"));
        }
        bail!("{resp}");
    }

    let raw_unit = if unit_path.is_file() {
        fs::read_to_string(unit_path)?
    } else if is_ssh {
        DEFAULT_SSHD_UNIT_TOML.to_string()
    } else {
        bail!("unit {} not found", unit_path.display());
    };
    let unit = parse_unit_toml(&raw_unit)
        .map_err(|e| anyhow::anyhow!("invalid unit {}: {e:?}", unit_path.display()))?;
    let enabled = parse_unit_enabled_flag(&raw_unit);
    let state_str = if enabled { "Stopped" } else { "Disabled" };

    if is_ssh {
        let db_txt = if paths.grants_db.is_file() {
            fs::read_to_string(&paths.grants_db).unwrap_or_default()
        } else {
            String::new()
        };
        let grant = parse_ssh_grant(&db_txt, &opts.user);
        let fp = if paths.sshd_fp.is_file() {
            fs::read_to_string(&paths.sshd_fp)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "pending".to_string())
        } else {
            "pending".to_string()
        };
        return Ok(format!(
            "OK name={} unit={} enabled={} state={} pid=0 class={} vis={} quota={}% wake_ms={} crashes=0 consent={} mode={} fp={}\n",
            unit.name_str(),
            unit.service_id_str(),
            enabled,
            state_str,
            unit.power_class.as_str(),
            unit.visibility.as_str(),
            unit.cpu_quota_pct,
            unit.wake_interval_ms,
            if grant.granted { "granted" } else { "denied" },
            grant.mode.as_str(),
            fp
        ));
    }

    Ok(format!(
        "OK name={} unit={} enabled={} state={} pid=0 class={} vis={} quota={}% wake_ms={}\n",
        unit.name_str(),
        unit.service_id_str(),
        enabled,
        state_str,
        unit.power_class.as_str(),
        unit.visibility.as_str(),
        unit.cpu_quota_pct,
        unit.wake_interval_ms
    ))
}
