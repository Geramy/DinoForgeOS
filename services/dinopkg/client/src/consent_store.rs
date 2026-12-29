use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::consent::{ElevatedCap, PendingConsentQueue, PendingConsentRequest, sanitize_user};
use crate::error::{IoContextExt, Result, ensure_dir_tree};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantState {
    Unset,
    Granted,
    Denied,
}

pub(crate) fn load_queue(queue_path: &Path) -> Result<PendingConsentQueue> {
    if !queue_path.exists() {
        return Ok(PendingConsentQueue::default());
    }
    let raw = fs::read_to_string(queue_path)
        .io_ctx(|| format!("read consent queue '{}'", queue_path.display()))?;
    if raw.trim().is_empty() {
        return Ok(PendingConsentQueue::default());
    }
    Ok(serde_json::from_str(&raw)?)
}

pub(crate) fn record_grants(
    grants_path: &Path,
    package: &str,
    caps: &[ElevatedCap],
    user: &str,
    granted: bool,
) -> Result<()> {
    let user = sanitize_user(user)?;
    let ts = now_ns();
    let existing = if grants_path.exists() {
        fs::read_to_string(grants_path)
            .io_ctx(|| format!("read grants db '{}'", grants_path.display()))?
    } else {
        String::new()
    };

    let cap_names: BTreeSet<&str> = caps.iter().map(|c| c.as_str()).collect();
    let mut lines: Vec<String> = Vec::new();
    let mut saw_header = false;

    for raw in existing.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line == "# grants" {
            saw_header = true;
        }
        if let Some((pkg_name, cap_name, rec_user)) = parse_pkg_grant_prefix(line)
            && pkg_name == package
            && rec_user == user
            && cap_names.contains(cap_name)
        {
            continue;
        }
        lines.push(line.to_owned());
    }

    if lines.is_empty() && !saw_header {
        lines.push("# grants".to_owned());
    }

    for cap in caps {
        let prefix = if granted { "" } else { "!deny:" };
        lines.push(format!(
            "{prefix}pkg:{package}:{}:{user}:ts={ts}",
            cap.as_str()
        ));
    }

    let mut body = lines.join("\n");
    body.push('\n');
    atomic_write_bytes(grants_path, body.as_bytes())
}

pub(crate) fn enqueue_pending(queue_path: &Path, req: PendingConsentRequest) -> Result<()> {
    let mut queue = load_queue(queue_path)?;
    if let Some(existing) = queue
        .requests
        .iter_mut()
        .find(|r| r.request_id == req.request_id)
    {
        *existing = req;
    } else {
        queue.requests.push(req);
    }
    save_queue(queue_path, &queue)
}

pub(crate) fn remove_from_queue(queue_path: &Path, request_id: &str) -> Result<()> {
    if !queue_path.exists() {
        return Ok(());
    }
    let mut queue = load_queue(queue_path)?;
    let orig = queue.requests.len();
    queue.requests.retain(|r| r.request_id != request_id);
    if queue.requests.len() != orig {
        save_queue(queue_path, &queue)?;
    }
    Ok(())
}

pub(crate) fn save_queue(queue_path: &Path, queue: &PendingConsentQueue) -> Result<()> {
    let json = serde_json::to_vec_pretty(queue)?;
    atomic_write_bytes(queue_path, &json)
}

pub(crate) fn lookup_pkg_grant(
    db_text: &str,
    package: &str,
    cap: ElevatedCap,
    user: &str,
) -> GrantState {
    let mut state = GrantState::Unset;
    for raw in db_text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (is_deny, body) = if let Some(rest) = line.strip_prefix("!deny:") {
            (true, rest)
        } else {
            (false, line)
        };
        if let Some((pkg_name, cap_name, rec_user)) = parse_pkg_grant_prefix(body)
            && pkg_name == package
            && cap_name == cap.as_str()
            && rec_user == user
        {
            state = if is_deny {
                GrantState::Denied
            } else {
                GrantState::Granted
            };
        }
    }
    state
}

fn parse_pkg_grant_prefix(line: &str) -> Option<(&str, &str, &str)> {
    let body = line.strip_prefix("!deny:").unwrap_or(line);
    let rest = body.strip_prefix("pkg:")?;
    let mut parts = rest.split(':');
    let pkg = parts.next()?;
    let cap = parts.next()?;
    let user = parts.next()?;
    Some((pkg, cap, user))
}

pub(crate) fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir_tree(parent)?;
    }
    let nanos = now_ns();
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("tmp");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{nanos}"));
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp_path)
            .io_ctx(|| format!("create temp file '{}'", tmp_path.display()))?;
        f.write_all(bytes)
            .io_ctx(|| format!("write temp file '{}'", tmp_path.display()))?;
        f.sync_all()
            .io_ctx(|| format!("sync temp file '{}'", tmp_path.display()))?;
    }
    fs::rename(&tmp_path, path).io_ctx(|| {
        format!(
            "rename '{}' -> '{}'",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}

pub(crate) fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}
