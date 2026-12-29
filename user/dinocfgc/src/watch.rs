use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::pipeline::{CompileOptions, CompileResult, SysConfigPaths, compile_and_stage};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchSnapshot {
    pub files: BTreeMap<PathBuf, ([u8; 32], u64, u128)>,
}

#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub poll_interval: Duration,
    pub debounce: Duration,
    pub max_events: Option<usize>,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(50),
            debounce: Duration::from_millis(100),
            max_events: None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum WatchEvent {
    Compiled(CompileResult),
    CompileFailed(String),
}

pub fn capture_snapshot(paths: &SysConfigPaths) -> Result<WatchSnapshot> {
    let mut files = BTreeMap::new();
    record_file(&paths.base_toml, &mut files);
    if paths.conf_d_dir.exists()
        && let Ok(rd) = fs::read_dir(&paths.conf_d_dir)
    {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("toml") {
                record_file(&p, &mut files);
            }
        }
    }
    Ok(WatchSnapshot { files })
}

fn record_file(path: &Path, out: &mut BTreeMap<PathBuf, ([u8; 32], u64, u128)>) {
    if let Ok(meta) = fs::metadata(path)
        && let Ok(bytes) = fs::read(path)
    {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        out.insert(path.to_path_buf(), (hash, meta.len(), mtime));
    }
}

/// Evaluates whether any watched config file changed since `prev_snapshot`; if so, runs
/// `compile_and_stage` and returns `(new_snapshot, Some(WatchEvent))`.
pub fn compile_on_save_once(
    paths: &SysConfigPaths,
    opts: &CompileOptions,
    prev_snapshot: &WatchSnapshot,
) -> Result<(WatchSnapshot, Option<WatchEvent>)> {
    let next = capture_snapshot(paths)?;
    if next == *prev_snapshot {
        return Ok((next, None));
    }
    let event = match compile_and_stage(paths, opts) {
        Ok(res) => WatchEvent::Compiled(res),
        Err(e) => WatchEvent::CompileFailed(format!("{e:#}")),
    };
    Ok((next, Some(event)))
}

/// Debounced compile-on-save watcher loop for `/etc/dinoforge/sysconfig.toml` + `conf.d/*.toml`.
pub fn watch_and_compile<F>(
    paths: &SysConfigPaths,
    opts: &CompileOptions,
    cfg: &WatchConfig,
    stop: &AtomicBool,
    mut on_event: F,
) -> Result<usize>
where
    F: FnMut(WatchEvent),
{
    let mut baseline = capture_snapshot(paths)?;
    let mut pending_since: Option<Instant> = None;
    let mut pending_snapshot: Option<WatchSnapshot> = None;
    let mut handled = 0usize;

    while !stop.load(Ordering::Acquire) {
        let current = capture_snapshot(paths)?;
        if current != baseline {
            if pending_snapshot.as_ref() != Some(&current) {
                pending_snapshot = Some(current);
                pending_since = Some(Instant::now());
            } else if let Some(since) = pending_since
                && since.elapsed() >= cfg.debounce
            {
                baseline = pending_snapshot.take().unwrap_or(current);
                pending_since = None;
                let ev = match compile_and_stage(paths, opts) {
                    Ok(res) => WatchEvent::Compiled(res),
                    Err(e) => WatchEvent::CompileFailed(format!("{e:#}")),
                };
                on_event(ev);
                handled += 1;
                if let Some(limit) = cfg.max_events
                    && handled >= limit
                {
                    break;
                }
            }
        }
        thread::sleep(cfg.poll_interval);
    }

    Ok(handled)
}
