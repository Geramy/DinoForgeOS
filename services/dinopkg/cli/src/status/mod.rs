//! Submission status types, snapshot polling, and live SSE/WS watch helpers.

mod watch;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::Result;
use crate::http::{get_json, join_url};

pub use watch::{is_rejected_status, is_terminal_status, print_status_summary, watch_submission};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticView {
    #[serde(default)]
    pub gate: u8,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub line: u32,
    #[serde(default)]
    pub column: Option<u32>,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateSummaryView {
    pub gate: u8,
    pub gate_name: String,
    pub status: String,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionStatus {
    pub submission_id: String,
    pub status: String,
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub publisher_id: Option<String>,
    #[serde(default, alias = "current_gate")]
    pub final_gate: Option<u8>,
    #[serde(default, alias = "error_message")]
    pub reason: Option<String>,
    #[serde(default)]
    pub package_blake3: Option<String>,
    #[serde(default)]
    pub gates: Vec<GateSummaryView>,
    #[serde(default)]
    pub diagnostics: Vec<DiagnosticView>,
}

#[derive(Debug, Clone)]
pub struct StatusOptions {
    pub submission_id: String,
    pub hub_url: String,
    pub watch: bool,
    pub json: bool,
}

pub fn fetch_status(hub_url: &str, submission_id: &str) -> Result<SubmissionStatus> {
    let url = join_url(hub_url, &format!("/v1/submissions/{submission_id}"));
    let val = get_json(&url)?;
    parse_status_value(submission_id, val)
}

pub fn run_status(opts: StatusOptions) -> Result<SubmissionStatus> {
    if !opts.watch {
        return fetch_status(&opts.hub_url, &opts.submission_id);
    }
    watch_submission(&opts.hub_url, &opts.submission_id, None, None, opts.json)
}

fn parse_status_value(submission_id: &str, val: Value) -> Result<SubmissionStatus> {
    if let Ok(mut parsed) = serde_json::from_value::<SubmissionStatus>(val.clone()) {
        if parsed.submission_id.is_empty() {
            parsed.submission_id = submission_id.to_owned();
        }
        return Ok(parsed);
    }

    let status = val
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_owned();
    let final_gate = val
        .get("final_gate")
        .or_else(|| val.get("current_gate"))
        .and_then(|v| v.as_u64())
        .map(|g| g as u8);
    let reason = val
        .get("reason")
        .or_else(|| val.get("error_message"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);

    Ok(SubmissionStatus {
        submission_id: submission_id.to_owned(),
        status,
        package_name: val
            .get("package_name")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        version: val
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        arch: val.get("arch").and_then(|v| v.as_str()).map(str::to_owned),
        publisher_id: val
            .get("publisher_id")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        final_gate,
        reason,
        package_blake3: val
            .get("package_blake3")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        gates: Vec::new(),
        diagnostics: Vec::new(),
    })
}
