//! Live SSE/WebSocket submission gate watcher, fallback polling loop, and formatters.

use std::ops::ControlFlow;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{SubmissionStatus, fetch_status};
use crate::error::{CliError, Result};
use crate::http::{join_url, stream_sse, stream_ws};

pub fn watch_submission(
    hub_url: &str,
    submission_id: &str,
    stream_url_override: Option<&str>,
    ws_url_override: Option<&str>,
    json_mode: bool,
) -> Result<SubmissionStatus> {
    let sse_url = match stream_url_override {
        Some(path)
            if path.starts_with("http://")
                || path.starts_with("https://")
                || path.starts_with("ws://")
                || path.starts_with("wss://") =>
        {
            path.to_owned()
        }
        Some(path) => join_url(hub_url, path),
        None => join_url(hub_url, &format!("/v1/submissions/{submission_id}/stream")),
    };

    let mut terminal_reached = false;
    let mut rejected_reason: Option<String> = None;

    let mut streamed = stream_sse(&sse_url, |event_name, data| {
        if json_mode {
            println!("{data}");
        }
        if let Ok(val) = serde_json::from_str::<Value>(data) {
            if !json_mode {
                print_gate_event(&val);
            }
            if let Some(term) = check_terminal_event(event_name, &val) {
                terminal_reached = true;
                rejected_reason = term;
                return Ok(ControlFlow::Break(()));
            }
        } else if !json_mode && !data.trim().is_empty() {
            println!("[{event_name}] {data}");
        }
        Ok(ControlFlow::Continue(()))
    })?;

    // If SSE stream endpoint was unavailable, try RFC 6455 WebSocket `/v1/submissions/:id/ws`
    // (supporting both ws:// and wss:// / https:// TLS upgrade) before falling back to polling.
    if !streamed {
        let ws_url = match ws_url_override {
            Some(path)
                if path.starts_with("ws://")
                    || path.starts_with("wss://")
                    || path.starts_with("http://")
                    || path.starts_with("https://") =>
            {
                path.to_owned()
            }
            Some(path) => join_url(hub_url, path),
            None => join_url(hub_url, &format!("/v1/submissions/{submission_id}/ws")),
        };
        streamed = stream_ws(&ws_url, |data| {
            if json_mode {
                println!("{data}");
            }
            if let Ok(val) = serde_json::from_str::<Value>(data) {
                if !json_mode {
                    print_gate_event(&val);
                }
                if let Some(term) = check_terminal_event("message", &val) {
                    terminal_reached = true;
                    rejected_reason = term;
                    return Ok(ControlFlow::Break(()));
                }
            }
            Ok(ControlFlow::Continue(()))
        })?;
    }

    if !streamed || !terminal_reached {
        // Fallback cleanly to polling `GET /v1/submissions/:id`.
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut last_status = String::new();
        loop {
            let st = fetch_status(hub_url, submission_id)?;
            if st.status != last_status {
                if json_mode {
                    println!("{}", serde_json::to_string(&st)?);
                } else {
                    print_status_summary(&st);
                }
                last_status = st.status.clone();
            }
            if is_terminal_status(&st.status) {
                if is_rejected_status(&st.status) {
                    return Err(CliError::SubmissionRejected {
                        submission_id: st.submission_id,
                        reason: st
                            .reason
                            .unwrap_or_else(|| format!("verification status '{}'", st.status)),
                    });
                }
                return Ok(st);
            }
            if Instant::now() >= deadline {
                return Err(CliError::Http {
                    status: 504,
                    message: format!("timed out waiting for submission '{submission_id}'"),
                });
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    if let Some(reason) = rejected_reason {
        return Err(CliError::SubmissionRejected {
            submission_id: submission_id.to_owned(),
            reason,
        });
    }

    // Fetch final status snapshot if available; if hub hasn't persisted final status yet, poll briefly.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match fetch_status(hub_url, submission_id) {
            Ok(st) if is_terminal_status(&st.status) => {
                if is_rejected_status(&st.status) {
                    return Err(CliError::SubmissionRejected {
                        submission_id: st.submission_id,
                        reason: st
                            .reason
                            .unwrap_or_else(|| format!("verification status '{}'", st.status)),
                    });
                }
                return Ok(st);
            }
            Ok(st) if Instant::now() >= deadline => return Ok(st),
            Ok(_) => thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                return Ok(SubmissionStatus {
                    submission_id: submission_id.to_owned(),
                    status: "accepted".to_owned(),
                    package_name: None,
                    version: None,
                    arch: None,
                    publisher_id: None,
                    final_gate: Some(6),
                    reason: None,
                    package_blake3: None,
                    gates: Vec::new(),
                    diagnostics: Vec::new(),
                });
            }
        }
    }
}

pub fn print_status_summary(st: &SubmissionStatus) {
    println!(
        "Submission {} status={} (final_gate={})",
        st.submission_id,
        st.status,
        st.final_gate
            .map(|g| g.to_string())
            .unwrap_or_else(|| "-".to_owned())
    );
    for g in &st.gates {
        println!(
            "  [Gate {}] {:<24} {} {}",
            g.gate,
            g.gate_name,
            g.status,
            g.summary.as_deref().unwrap_or("")
        );
    }
    for d in &st.diagnostics {
        println!(
            "  {} {}:{}: {} [{}] {}",
            d.severity.to_uppercase(),
            d.file,
            d.line,
            d.code,
            d.gate,
            d.message
        );
    }
}

fn print_gate_event(val: &Value) {
    let kind = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let gate = val.get("gate").and_then(|v| v.as_u64()).unwrap_or(0);
    match kind {
        "started" => {
            let name = val
                .get("gate_name")
                .and_then(|v| v.as_str())
                .unwrap_or("gate");
            println!("[Gate {gate}] started: {name}");
        }
        "log" => {
            let msg = val.get("message").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(pct) = val.get("progress_pct").and_then(|v| v.as_u64()) {
                println!("[Gate {gate}] ({pct}%) {msg}");
            } else {
                println!("[Gate {gate}] {msg}");
            }
        }
        "diagnostic" => {
            if let Some(d) = val.get("diagnostic") {
                let sev = d
                    .get("severity")
                    .and_then(|v| v.as_str())
                    .unwrap_or("info");
                let file = d.get("file").and_then(|v| v.as_str()).unwrap_or("");
                let line = d.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
                let code = d.get("code").and_then(|v| v.as_str()).unwrap_or("");
                let msg = d.get("message").and_then(|v| v.as_str()).unwrap_or("");
                println!("[Gate {gate}] {sev} {file}:{line} [{code}] {msg}");
            }
        }
        "passed" => {
            let name = val
                .get("gate_name")
                .and_then(|v| v.as_str())
                .unwrap_or("gate");
            let summary = val.get("summary").and_then(|v| v.as_str()).unwrap_or("");
            println!("[Gate {gate}] PASSED ({name}): {summary}");
        }
        "rejected" => {
            let name = val
                .get("gate_name")
                .and_then(|v| v.as_str())
                .unwrap_or("gate");
            let reason = val.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            println!("[Gate {gate}] REJECTED ({name}): {reason}");
        }
        _ => {
            if let Some(status) = val.get("status").and_then(|v| v.as_str()) {
                println!("[hub] status={status}");
            }
        }
    }
}

/// Returns `Some(None)` if terminal accepted, `Some(Some(reason))` if terminal rejected,
/// or `None` if streaming should continue.
fn check_terminal_event(event_name: &str, val: &Value) -> Option<Option<String>> {
    let kind = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if kind == "rejected" {
        let reason = val
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("gate rejected submission")
            .to_owned();
        return Some(Some(reason));
    }
    if kind == "passed" {
        let gate = val.get("gate").and_then(|v| v.as_u64()).unwrap_or(0);
        let is_final = val
            .get("final")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if is_final || gate >= 6 {
            return Some(None);
        }
    }
    if let Some(status) = val.get("status").and_then(|v| v.as_str()) {
        if is_rejected_status(status) {
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("submission rejected")
                .to_owned();
            return Some(Some(reason));
        }
        if is_terminal_status(status) {
            return Some(None);
        }
    }
    if matches!(event_name, "done" | "complete" | "accepted") {
        return Some(None);
    }
    None
}

pub fn is_terminal_status(status: &str) -> bool {
    matches!(
        status.to_ascii_lowercase().as_str(),
        "accepted" | "published" | "verified" | "rejected" | "failed" | "error"
    )
}

pub fn is_rejected_status(status: &str) -> bool {
    matches!(
        status.to_ascii_lowercase().as_str(),
        "rejected" | "failed" | "error"
    )
}
