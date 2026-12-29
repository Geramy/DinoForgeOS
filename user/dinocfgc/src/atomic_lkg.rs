use anyhow::{Context, Result};
use runtime_abi::sysconfig::SysConfigBlob;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::elf_dso::{ElfTargetArch, emit_libsysconfig_so, emit_libsysconfig_so_with_pki};
use crate::pki_tier1::{SysConfigPkiBundle, decode_attached_sysconfig_bin};
use crate::signing::{VerifyingKey, verify_signed_blob};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LkgSlot {
    A,
    B,
}

impl LkgSlot {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LkgStatus {
    pub active_slot: LkgSlot,
    pub lkg_path: PathBuf,
    pub slot_a_path: PathBuf,
    pub slot_b_path: PathBuf,
    pub generation: u64,
}

/// Atomically writes `data` to `dest` via `temp_file -> flush -> sync_all -> rename -> sync_dir`.
pub fn atomic_write_file(dest: &Path, data: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create directory {}", parent.display()))?;

    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sysconfig");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
        f.write_all(data)?;
        f.flush()?;
        f.sync_all()?;
    }

    if let Err(e) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| {
            format!(
                "failed atomic rename {} -> {}",
                tmp_path.display(),
                dest.display()
            )
        });
    }

    if let Ok(dir_f) = File::open(parent) {
        let _ = dir_f.sync_all();
    }
    Ok(())
}

/// Reads a `SysConfigBlob` (and optional attached Tier-1 PKI bundle) from disk.
pub fn read_blob_and_pki_file(path: &Path) -> Result<(SysConfigBlob, Option<SysConfigPkiBundle>)> {
    let bytes =
        fs::read(path).with_context(|| format!("failed to read blob {}", path.display()))?;
    decode_attached_sysconfig_bin(&bytes)
        .with_context(|| format!("invalid sysconfig binary {}", path.display()))
}

/// Reads and deserializes a [`SysConfigBlob`] from disk (supporting plain 384B or `DFSPKI1\0` attached format).
pub fn read_blob_file(path: &Path) -> Result<SysConfigBlob> {
    Ok(read_blob_and_pki_file(path)?.0)
}

fn slot_paths(lkg_path: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let base = lkg_path.to_string_lossy();
    (
        PathBuf::from(format!("{base}.a")),
        PathBuf::from(format!("{base}.b")),
        PathBuf::from(format!("{base}.slot")),
    )
}

fn read_active_slot(slot_file: &Path) -> LkgSlot {
    match fs::read_to_string(slot_file) {
        Ok(s) if s.trim() == "a" => LkgSlot::A,
        Ok(s) if s.trim() == "b" => LkgSlot::B,
        _ => LkgSlot::B, // So first promotion writes slot A
    }
}

/// Promotes an already-verified blob (`bin_bytes`, preserving any attached `DFSPKI1\0` trailer)
/// to the next A/B LKG slot and updates `lkg_path`.
pub fn promote_to_lkg(bin_path: &Path, lkg_path: &Path) -> Result<LkgStatus> {
    let raw = fs::read(bin_path)
        .with_context(|| format!("failed to read blob {}", bin_path.display()))?;
    let (blob, _) = decode_attached_sysconfig_bin(&raw)
        .with_context(|| format!("invalid sysconfig binary {}", bin_path.display()))?;
    let (slot_a, slot_b, slot_file) = slot_paths(lkg_path);
    let next_slot = read_active_slot(&slot_file).other();
    let target_slot_path = match next_slot {
        LkgSlot::A => &slot_a,
        LkgSlot::B => &slot_b,
    };

    atomic_write_file(target_slot_path, &raw)?;
    atomic_write_file(lkg_path, &raw)?;
    atomic_write_file(&slot_file, next_slot.as_str().as_bytes())?;

    Ok(LkgStatus {
        active_slot: next_slot,
        lkg_path: lkg_path.to_path_buf(),
        slot_a_path: slot_a,
        slot_b_path: slot_b,
        generation: blob.header.generation,
    })
}

/// Restores the latest valid A/B LKG snapshot (`sysconfig.lkg`, or highest-generation valid
/// `sysconfig.lkg.{a,b}` fallback) back into `bin_path` and `dso_path` atomically.
pub fn rollback_from_lkg(
    lkg_path: &Path,
    bin_path: &Path,
    dso_path: &Path,
    verifying_key: Option<&VerifyingKey>,
    ram_bytes: u64,
    release_mode: bool,
    arch: ElfTargetArch,
) -> Result<SysConfigBlob> {
    let (slot_a, slot_b, slot_file) = slot_paths(lkg_path);
    let active = read_active_slot(&slot_file);
    let ordered_candidates = match active {
        LkgSlot::A => [lkg_path.to_path_buf(), slot_a, slot_b],
        LkgSlot::B => [lkg_path.to_path_buf(), slot_b, slot_a],
    };

    let mut chosen: Option<(Vec<u8>, SysConfigBlob, Option<SysConfigPkiBundle>)> = None;
    let mut last_err: Option<anyhow::Error> = None;
    for cand in &ordered_candidates {
        if !cand.exists() {
            continue;
        }
        match fs::read(cand)
            .with_context(|| format!("failed to read LKG candidate {}", cand.display()))
            .and_then(|raw| {
                let (b, pki) = decode_attached_sysconfig_bin(&raw)?;
                verify_signed_blob(&b, verifying_key, ram_bytes, release_mode)?;
                Ok((raw, b, pki))
            }) {
            Ok(parsed) => {
                chosen = Some(parsed);
                break;
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    let (lkg_raw, lkg_blob, lkg_pki) = chosen.ok_or_else(|| {
        last_err.unwrap_or_else(|| anyhow::anyhow!("no valid LKG snapshot at {}", lkg_path.display()))
    })?;

    let dso_bytes = if let Some(ref bundle) = lkg_pki {
        let json = serde_json::to_vec(bundle)?;
        emit_libsysconfig_so_with_pki(&lkg_blob, Some(&json), arch)?
    } else {
        emit_libsysconfig_so(&lkg_blob, arch)?
    };
    atomic_write_file(bin_path, &lkg_raw)?;
    atomic_write_file(dso_path, &dso_bytes)?;
    // Sync canonical lkg_path if restored from backup A/B slot
    atomic_write_file(lkg_path, &lkg_raw)?;

    Ok(lkg_blob)
}
