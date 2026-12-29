use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::broadcast;

use crate::db::RegistryDb;
use crate::verifier::{GateEvent, GateEventSink};

pub mod ws;
pub use ws::{compute_websocket_accept, serve_ws, write_ws_frame};

const BROADCAST_CAP: usize = 256;

#[derive(Debug, Clone)]
pub enum StreamItem {
    Event { seq: usize, event: GateEvent },
    Terminal { status: String },
}

/// Manages per-submission `tokio::sync::broadcast` channels for live SSE & WebSocket streaming.
#[derive(Clone, Default)]
pub struct StreamBroker {
    channels: Arc<Mutex<HashMap<String, broadcast::Sender<StreamItem>>>>,
}

impl StreamBroker {
    pub fn ensure_channel(&self, submission_id: &str) -> broadcast::Sender<StreamItem> {
        let mut guard = self.channels.lock().expect("stream broker mutex poisoned");
        guard
            .entry(submission_id.to_owned())
            .or_insert_with(|| broadcast::channel(BROADCAST_CAP).0)
            .clone()
    }

    pub fn subscribe(&self, submission_id: &str) -> broadcast::Receiver<StreamItem> {
        self.ensure_channel(submission_id).subscribe()
    }

    pub fn publish_event(&self, submission_id: &str, seq: usize, event: GateEvent) {
        let tx = self.ensure_channel(submission_id);
        let _ = tx.send(StreamItem::Event { seq, event });
    }

    pub fn publish_terminal(&self, submission_id: &str, status: &str) {
        let tx = self.ensure_channel(submission_id);
        let _ = tx.send(StreamItem::Terminal {
            status: status.to_owned(),
        });
    }

    pub fn remove_channel(&self, submission_id: &str) {
        if let Ok(mut guard) = self.channels.lock() {
            guard.remove(submission_id);
        }
    }
}

/// Synchronous `GateEventSink` bridging `VerificationDispatcher` to SQLite WAL + live SSE/WS.
pub struct HubGateSink {
    submission_id: String,
    db: RegistryDb,
    broker: StreamBroker,
    seq: AtomicUsize,
}

impl HubGateSink {
    pub fn new(submission_id: String, db: RegistryDb, broker: StreamBroker) -> Self {
        broker.ensure_channel(&submission_id);
        Self {
            submission_id,
            db,
            broker,
            seq: AtomicUsize::new(0),
        }
    }
}

impl GateEventSink for HubGateSink {
    fn emit(&self, event: GateEvent) {
        let _ = self.db.append_gate_event(&self.submission_id, &event);
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        self.broker
            .publish_event(&self.submission_id, seq, event);
    }
}

/// Streams a submission's live `GateEvent`s over HTTP Server-Sent Events (`text/event-stream`).
pub async fn serve_sse<S>(
    mut stream: S,
    db: &RegistryDb,
    broker: &StreamBroker,
    submission_id: &str,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut rx = broker.subscribe(submission_id);
    let sub = match db.get_submission(submission_id) {
        Ok(Some(s)) => s,
        Ok(None) => {
            let body = b"{\"error\":\"submission not found\",\"status\":404}";
            let hdr = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(body).await?;
            return stream.flush().await;
        }
        Err(_) => {
            let body = b"{\"error\":\"database error\",\"status\":500}";
            let hdr = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(body).await?;
            return stream.flush().await;
        }
    };

    let history = db
        .get_submission_events(submission_id)
        .ok()
        .flatten()
        .unwrap_or_default();
    let replayed = history.len();

    let headers = "HTTP/1.1 200 OK\r\n\
                   Content-Type: text/event-stream; charset=utf-8\r\n\
                   Cache-Control: no-cache\r\n\
                   X-Accel-Buffering: no\r\n\
                   Connection: close\r\n\r\n";
    stream.write_all(headers.as_bytes()).await?;
    stream.flush().await?;

    for ev in &history {
        write_sse_event(&mut stream, ev).await?;
    }

    if is_terminal_status(&sub.status) {
        let done_payload = format!("event: done\ndata: {{\"status\":\"{}\"}}\n\n", sub.status);
        stream.write_all(done_payload.as_bytes()).await?;
        return stream.flush().await;
    }

    loop {
        match rx.recv().await {
            Ok(StreamItem::Event { seq, event }) => {
                if seq >= replayed {
                    write_sse_event(&mut stream, &event).await?;
                }
            }
            Ok(StreamItem::Terminal { status }) => {
                let done_payload = format!("event: done\ndata: {{\"status\":\"{status}\"}}\n\n");
                stream.write_all(done_payload.as_bytes()).await?;
                stream.flush().await?;
                break;
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
    Ok(())
}

async fn write_sse_event<S: AsyncWrite + Unpin>(
    stream: &mut S,
    event: &GateEvent,
) -> std::io::Result<()> {
    let json = serde_json::to_string(event).unwrap_or_else(|_| "{}".to_owned());
    let frame = format!("data: {json}\n\n");
    stream.write_all(frame.as_bytes()).await?;
    stream.flush().await
}


pub(super) fn is_terminal_status(status: &str) -> bool {
    matches!(status, "accepted" | "rejected" | "failed")
}
