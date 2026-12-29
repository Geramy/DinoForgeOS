use anyhow::{Context, Result, bail};
use runtime_abi::sysconfig::{
    FsSysConfig, MmSysConfig, NetSysConfig, SYSCONFIG_ABI_VERSION, SYSCONFIG_FLAG_DEV_UNSIGNED_OK,
    SYSCONFIG_FLAG_RELEASE, SYSCONFIG_MAGIC, SYSCONFIG_SCHEMA_FIELDS, SchedSysConfig,
    SecuritySysConfig, SysConfigBlob, SysConfigFieldKind, SysConfigFieldMeta, SysConfigHeader,
    SysConfigSection,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use toml::Value;

use super::merge::{ConfigDiffEntry, find_field_meta, validate_value_against_meta};

fn req_u32(tbl: &toml::map::Map<String, Value>, sec: &str, key: &str) -> Result<u32> {
    let val = tbl
        .get(sec)
        .and_then(|s| s.get(key))
        .with_context(|| format!("missing required key [{sec}].{key}"))?;
    let i = val
        .as_integer()
        .with_context(|| format!("[{sec}].{key} must be integer"))?;
    u32::try_from(i).with_context(|| format!("[{sec}].{key} out of u32 range"))
}

fn req_u64(tbl: &toml::map::Map<String, Value>, sec: &str, key: &str) -> Result<u64> {
    let val = tbl
        .get(sec)
        .and_then(|s| s.get(key))
        .with_context(|| format!("missing required key [{sec}].{key}"))?;
    let i = val
        .as_integer()
        .with_context(|| format!("[{sec}].{key} must be integer"))?;
    u64::try_from(i).with_context(|| format!("[{sec}].{key} must be non-negative"))
}

fn req_bool_u8(tbl: &toml::map::Map<String, Value>, sec: &str, key: &str) -> Result<u8> {
    let val = tbl
        .get(sec)
        .and_then(|s| s.get(key))
        .with_context(|| format!("missing required key [{sec}].{key}"))?;
    let b = val
        .as_bool()
        .with_context(|| format!("[{sec}].{key} must be boolean"))?;
    Ok(u8::from(b))
}

pub(crate) fn toml_table_to_blob(
    tbl: &toml::map::Map<String, Value>,
    machine_id: &str,
    release_mode: bool,
) -> Result<SysConfigBlob> {
    let meta = tbl.get("meta").and_then(|v| v.as_table());
    let generation = meta
        .and_then(|m| m.get("generation"))
        .and_then(|v| v.as_integer())
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(1);
    let mut flags = meta
        .and_then(|m| m.get("flags"))
        .and_then(|v| v.as_integer())
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(SYSCONFIG_FLAG_RELEASE);
    if release_mode {
        flags |= SYSCONFIG_FLAG_RELEASE;
        flags &= !SYSCONFIG_FLAG_DEV_UNSIGNED_OK;
    }

    let mut blob = SysConfigBlob {
        header: SysConfigHeader {
            magic: SYSCONFIG_MAGIC,
            abi_version: SYSCONFIG_ABI_VERSION,
            struct_size: core::mem::size_of::<SysConfigBlob>() as u32,
            generation,
            flags,
            _pad0: 0,
            min_ram_bytes: meta
                .and_then(|m| m.get("min_ram_bytes"))
                .and_then(|v| v.as_integer())
                .and_then(|n| u64::try_from(n).ok())
                .unwrap_or(512 * 1024 * 1024),
            estimated_ram_bytes: 0,
            payload_sha256: [0; 32],
            ed25519_sig: [0; 64],
            profile_id: [0; 32],
            _reserved: [0; 2],
        },
        net: NetSysConfig {
            max_sockets: req_u32(tbl, "net", "max_sockets")?,
            tcp_rx_buf_bytes: req_u32(tbl, "net", "tcp_rx_buf_bytes")?,
            tcp_tx_buf_bytes: req_u32(tbl, "net", "tcp_tx_buf_bytes")?,
            rx_batch_limit: req_u32(tbl, "net", "rx_batch_limit")?,
            ooo_seg_limit: req_u32(tbl, "net", "ooo_seg_limit")?,
            udp_rx_buf_bytes: req_u32(tbl, "net", "udp_rx_buf_bytes")?,
            arp_cache_entries: req_u32(tbl, "net", "arp_cache_entries")?,
            dns_cache_entries: req_u32(tbl, "net", "dns_cache_entries")?,
            vpp_ring_slots: req_u32(tbl, "net", "vpp_ring_slots")?,
            vpp_enabled: req_bool_u8(tbl, "net", "vpp_enabled")?,
            tcp_ecn_enabled: req_bool_u8(tbl, "net", "tcp_ecn_enabled")?,
            _pad: [0; 2],
        },
        mm: MmSysConfig {
            mmap_min_addr: req_u64(tbl, "mm", "mmap_min_addr")?,
            zram_max_pct: req_u32(tbl, "mm", "zram_max_pct")?,
            swap_batch_kb: req_u32(tbl, "mm", "swap_batch_kb")?,
            user_stack_kb: req_u32(tbl, "mm", "user_stack_kb")?,
            kernel_stack_kb: req_u32(tbl, "mm", "kernel_stack_kb")?,
            max_vmo_count: req_u32(tbl, "mm", "max_vmo_count")?,
            reclaim_watermark_pct: req_u32(tbl, "mm", "reclaim_watermark_pct")?,
            dirty_ratio_pct: req_u32(tbl, "mm", "dirty_ratio_pct")?,
            page_alloc_reserve_kb: req_u32(tbl, "mm", "page_alloc_reserve_kb")?,
            zram_enabled: req_bool_u8(tbl, "mm", "zram_enabled")?,
            hugepages_enabled: req_bool_u8(tbl, "mm", "hugepages_enabled")?,
            oom_kill_enabled: req_bool_u8(tbl, "mm", "oom_kill_enabled")?,
            _pad0: 0,
            _reserved: 0,
        },
        sched: SchedSysConfig {
            grace_window_ns: req_u64(tbl, "sched", "grace_window_ns")?,
            max_threads: req_u32(tbl, "sched", "max_threads")?,
            max_tasks: req_u32(tbl, "sched", "max_tasks")?,
            timeslice_us: req_u32(tbl, "sched", "timeslice_us")?,
            min_granularity_us: req_u32(tbl, "sched", "min_granularity_us")?,
            wakeup_latency_us: req_u32(tbl, "sched", "wakeup_latency_us")?,
            runqueue_depth_limit: req_u32(tbl, "sched", "runqueue_depth_limit")?,
            rt_bandwidth_pct: req_u32(tbl, "sched", "rt_bandwidth_pct")?,
            preempt_enabled: req_bool_u8(tbl, "sched", "preempt_enabled")?,
            idle_halt_enabled: req_bool_u8(tbl, "sched", "idle_halt_enabled")?,
            _pad: [0; 2],
        },
        fs: FsSysConfig {
            max_open_fds: req_u32(tbl, "fs", "max_open_fds")?,
            dcache_entries: req_u32(tbl, "fs", "dcache_entries")?,
            page_cache_mb: req_u32(tbl, "fs", "page_cache_mb")?,
            inode_cache_entries: req_u32(tbl, "fs", "inode_cache_entries")?,
            journal_buffer_kb: req_u32(tbl, "fs", "journal_buffer_kb")?,
            readahead_kb: req_u32(tbl, "fs", "readahead_kb")?,
            max_mounts: req_u32(tbl, "fs", "max_mounts")?,
            fbe_required: req_bool_u8(tbl, "fs", "fbe_required")?,
            aead_verify_reads: req_bool_u8(tbl, "fs", "aead_verify_reads")?,
            _pad: [0; 2],
        },
        security: SecuritySysConfig {
            enforce_wx: req_bool_u8(tbl, "security", "enforce_wx")?,
            enforce_sandbox_consent: req_bool_u8(tbl, "security", "enforce_sandbox_consent")?,
            enforce_iommu: req_bool_u8(tbl, "security", "enforce_iommu")?,
            allow_unsigned_blob: req_bool_u8(tbl, "security", "allow_unsigned_blob")?,
            enforce_kaslr: req_bool_u8(tbl, "security", "enforce_kaslr")?,
            enforce_smep_smap_pan: req_bool_u8(tbl, "security", "enforce_smep_smap_pan")?,
            enforce_fbe_vault_zeroize: req_bool_u8(tbl, "security", "enforce_fbe_vault_zeroize")?,
            enforce_measured_boot: req_bool_u8(tbl, "security", "enforce_measured_boot")?,
            kptr_restrict: req_bool_u8(tbl, "security", "kptr_restrict")?,
            dmesg_restrict: req_bool_u8(tbl, "security", "dmesg_restrict")?,
            _pad0: [0; 2],
            min_aslr_entropy_bits: req_u32(tbl, "security", "min_aslr_entropy_bits")?,
            max_pending_consents: req_u32(tbl, "security", "max_pending_consents")?,
            _reserved: 0,
        },
        _tail_pad: [0; 8],
    };

    blob.set_profile_id(machine_id.as_bytes());
    blob.seal_payload_sha256();
    if blob.header.min_ram_bytes < blob.header.estimated_ram_bytes {
        blob.header.min_ram_bytes = blob.header.estimated_ram_bytes;
    }
    Ok(blob)
}

/// Reads a single field from `blob` as a human-readable string using `SYSCONFIG_SCHEMA_FIELDS`.
pub fn read_blob_field_display(blob: &SysConfigBlob, meta: &SysConfigFieldMeta) -> String {
    let bytes = blob.as_bytes();
    let off = meta.offset_in_blob;
    match meta.kind {
        SysConfigFieldKind::Bool => (bytes[off] != 0).to_string(),
        SysConfigFieldKind::U32 => {
            u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
                .to_string()
        }
        SysConfigFieldKind::U64 => {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&bytes[off..off + 8]);
            u64::from_le_bytes(arr).to_string()
        }
    }
}

/// Splits `"section.key"` and looks up the field value in a [`SysConfigBlob`].
pub fn get_config_value(blob: &SysConfigBlob, dotted_key: &str) -> Result<String> {
    let (sec, key) = dotted_key
        .split_once('.')
        .with_context(|| format!("expected 'section.key', got '{dotted_key}'"))?;
    let meta = find_field_meta(sec, key)
        .with_context(|| format!("unknown config key '{dotted_key}'"))?;
    Ok(read_blob_field_display(blob, meta))
}

/// Lists all `"section.key = value"` entries in deterministic schema order, optionally filtered by section.
pub fn list_config_values(
    blob: &SysConfigBlob,
    section_filter: Option<SysConfigSection>,
) -> Vec<(String, String)> {
    SYSCONFIG_SCHEMA_FIELDS
        .iter()
        .filter(|m| section_filter.is_none() || section_filter == Some(m.section))
        .map(|m| (format!("{}.{}", m.section.as_str(), m.key), read_blob_field_display(blob, m)))
        .collect()
}

/// Computes field-by-field differences between two [`SysConfigBlob`] instances.
pub fn diff_blobs(left: &SysConfigBlob, right: &SysConfigBlob) -> Vec<ConfigDiffEntry> {
    let mut diffs = Vec::new();
    for m in SYSCONFIG_SCHEMA_FIELDS {
        let a = read_blob_field_display(left, m);
        let b = read_blob_field_display(right, m);
        if a != b {
            diffs.push(ConfigDiffEntry {
                path: format!("{}.{}", m.section.as_str(), m.key),
                before: a,
                after: b,
            });
        }
    }
    diffs
}

/// Parses `"section.key"` and `raw_val`, validates against schema bounds & security rules,
/// and atomically updates `conf.d/99-dinoctl.toml` (or specified drop-in file).
pub fn set_conf_d_override(
    dropin_path: &Path,
    dotted_key: &str,
    raw_val: &str,
    release_mode: bool,
) -> Result<()> {
    let (sec, key) = dotted_key
        .split_once('.')
        .with_context(|| format!("expected 'section.key', got '{dotted_key}'"))?;
    let meta = find_field_meta(sec, key)
        .with_context(|| format!("unknown config key '{dotted_key}'"))?;

    let toml_val = match meta.kind {
        SysConfigFieldKind::Bool => {
            let b = match raw_val.trim() {
                "true" | "1" => true,
                "false" | "0" => false,
                other => bail!("invalid boolean '{other}' for '{dotted_key}'"),
            };
            Value::Boolean(b)
        }
        SysConfigFieldKind::U32 | SysConfigFieldKind::U64 => {
            let n: i64 = raw_val
                .trim()
                .parse()
                .with_context(|| format!("invalid integer '{raw_val}' for '{dotted_key}'"))?;
            Value::Integer(n)
        }
    };

    validate_value_against_meta(meta, &toml_val, dropin_path, release_mode)?;

    let mut root_map = if dropin_path.exists() {
        let raw = fs::read_to_string(dropin_path)?;
        let parsed: Value = toml::from_str(&raw)?;
        parsed.as_table().cloned().unwrap_or_default()
    } else {
        toml::map::Map::new()
    };

    let sec_tbl = root_map
        .entry(sec.to_string())
        .or_insert_with(|| Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .context("drop-in section must be a table")?;
    sec_tbl.insert(key.to_string(), toml_val);

    let ordered: BTreeMap<String, Value> = root_map.into_iter().collect();
    let rendered = toml::to_string_pretty(&ordered)?;
    crate::atomic_lkg::atomic_write_file(dropin_path, rendered.as_bytes())
}
