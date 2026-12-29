//! Anti-replay nonce trait and bounded in-memory cache implementation.

use std::collections::HashMap;
use std::sync::Mutex;

/// Replay-protection cache tracking `(publisher_id, nonce)` pairs within the clock-skew window.
pub trait ReplayGuard: Send + Sync {
    fn check_and_record(
        &self,
        publisher_id: &str,
        nonce: &str,
        timestamp_ms: u64,
        now: u64,
        window_ms: u64,
    ) -> Result<(), String>;
}

/// Bounded in-memory anti-replay nonce cache with automatic expired-entry pruning.
#[derive(Debug, Default)]
pub struct InMemoryReplayGuard {
    seen: Mutex<HashMap<(String, String), u64>>,
}

impl InMemoryReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ReplayGuard for InMemoryReplayGuard {
    fn check_and_record(
        &self,
        publisher_id: &str,
        nonce: &str,
        timestamp_ms: u64,
        now: u64,
        window_ms: u64,
    ) -> Result<(), String> {
        let mut guard = self.seen.lock().expect("ReplayGuard mutex poisoned");
        // Bound memory by pruning entries older than 2x the clock-skew window.
        let prune_cutoff = now.saturating_sub(window_ms.saturating_mul(2));
        if guard.len() >= 4096 {
            guard.retain(|_, ts| *ts >= prune_cutoff);
        }
        let key = (publisher_id.to_owned(), nonce.to_owned());
        if guard.contains_key(&key) {
            return Err(format!(
                "replay detected: nonce '{nonce}' already consumed for publisher '{publisher_id}'"
            ));
        }
        guard.insert(key, timestamp_ms);
        Ok(())
    }
}
