use std::sync::{Mutex, mpsc};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Severity of a structured verification diagnostic emitted during a gate run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

/// Structured file/line diagnostic produced by any verification gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDiagnostic {
    pub gate: u8,
    pub file: String,
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub message: String,
}

impl GateDiagnostic {
    pub fn error(
        gate: u8,
        file: impl Into<String>,
        line: u32,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            gate,
            file: file.into(),
            line,
            column: None,
            severity: DiagnosticSeverity::Error,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn warning(
        gate: u8,
        file: impl Into<String>,
        line: u32,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            gate,
            file: file.into(),
            line,
            column: None,
            severity: DiagnosticSeverity::Warning,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn info(
        gate: u8,
        file: impl Into<String>,
        line: u32,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            gate,
            file: file.into(),
            line,
            column: None,
            severity: DiagnosticSeverity::Info,
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Live streaming verification event emitted per gate for SSE/WS/UI consumers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GateEvent {
    Started {
        submission_id: String,
        gate: u8,
        gate_name: String,
        timestamp_ms: u64,
    },
    Log {
        submission_id: String,
        gate: u8,
        message: String,
        progress_pct: Option<u8>,
        timestamp_ms: u64,
    },
    Diagnostic {
        submission_id: String,
        gate: u8,
        diagnostic: GateDiagnostic,
        timestamp_ms: u64,
    },
    Passed {
        submission_id: String,
        gate: u8,
        gate_name: String,
        duration_ms: u64,
        summary: String,
        timestamp_ms: u64,
    },
    Rejected {
        submission_id: String,
        gate: u8,
        gate_name: String,
        reason: String,
        diagnostics: Vec<GateDiagnostic>,
        timestamp_ms: u64,
    },
}

impl GateEvent {
    pub fn submission_id(&self) -> &str {
        match self {
            Self::Started { submission_id, .. }
            | Self::Log { submission_id, .. }
            | Self::Diagnostic { submission_id, .. }
            | Self::Passed { submission_id, .. }
            | Self::Rejected { submission_id, .. } => submission_id,
        }
    }

    pub const fn gate(&self) -> u8 {
        match self {
            Self::Started { gate, .. }
            | Self::Log { gate, .. }
            | Self::Diagnostic { gate, .. }
            | Self::Passed { gate, .. }
            | Self::Rejected { gate, .. } => *gate,
        }
    }

    pub const fn timestamp_ms(&self) -> u64 {
        match self {
            Self::Started { timestamp_ms, .. }
            | Self::Log { timestamp_ms, .. }
            | Self::Diagnostic { timestamp_ms, .. }
            | Self::Passed { timestamp_ms, .. }
            | Self::Rejected { timestamp_ms, .. } => *timestamp_ms,
        }
    }
}

/// Sink trait receiving live [`GateEvent`]s from the 6-gate verification pipeline.
pub trait GateEventSink: Send + Sync {
    fn emit(&self, event: GateEvent);
}

/// Thread-safe in-memory sink collecting all emitted [`GateEvent`]s for inspection/tests.
#[derive(Debug, Default)]
pub struct VecSink {
    events: Mutex<Vec<GateEvent>>,
}

impl VecSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Vec<GateEvent> {
        self.events
            .lock()
            .expect("VecSink mutex poisoned")
            .clone()
    }
}

impl GateEventSink for VecSink {
    fn emit(&self, event: GateEvent) {
        self.events
            .lock()
            .expect("VecSink mutex poisoned")
            .push(event);
    }
}

/// MPSC channel sink forwarding live [`GateEvent`]s to a consumer thread or async task.
pub struct ChannelSink {
    tx: mpsc::Sender<GateEvent>,
}

impl ChannelSink {
    pub fn new(tx: mpsc::Sender<GateEvent>) -> Self {
        Self { tx }
    }
}

impl GateEventSink for ChannelSink {
    fn emit(&self, event: GateEvent) {
        let _ = self.tx.send(event);
    }
}

/// Closure-backed [`GateEventSink`] adapter.
pub struct FnSink<F>(pub F);

impl<F: Fn(GateEvent) + Send + Sync> GateEventSink for FnSink<F> {
    fn emit(&self, event: GateEvent) {
        (self.0)(event);
    }
}

/// No-op sink discarding all [`GateEvent`]s.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullSink;

impl GateEventSink for NullSink {
    fn emit(&self, _event: GateEvent) {}
}

/// Current UNIX epoch timestamp in milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn emit_log(
    sink: &dyn GateEventSink,
    submission_id: &str,
    gate: u8,
    message: impl Into<String>,
    progress_pct: Option<u8>,
) {
    sink.emit(GateEvent::Log {
        submission_id: submission_id.to_owned(),
        gate,
        message: message.into(),
        progress_pct,
        timestamp_ms: now_ms(),
    });
}

pub(crate) fn emit_diag(
    sink: &dyn GateEventSink,
    submission_id: &str,
    diag: &GateDiagnostic,
) {
    sink.emit(GateEvent::Diagnostic {
        submission_id: submission_id.to_owned(),
        gate: diag.gate,
        diagnostic: diag.clone(),
        timestamp_ms: now_ms(),
    });
}
