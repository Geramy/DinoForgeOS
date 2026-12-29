//! AMD GPU `common_firmware_header` discovery, validation, and synthetic fallback blob generator.

use anyhow::{Context, Result, bail};
use runtime_loom_compiler::crc32_ieee;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) const DINOFS_MAX_NAME_LEN: usize = 48;
const MAX_SYSTEM_FW_BLOBS: usize = 16;

/// Synthetic AMD MEC firmware payload marker (allows explicit `synthetic=true` detection).
pub const SYNTHETIC_FW_MARKER: &[u8; 16] = b"DF-GC1151-MEC-V1";
/// Synthetic marker flag stored in extended `gfx_firmware_header_v1_0` bytes 44..48 (`"SYNT"`).
pub const SYNTHETIC_FW_MAGIC_TAG: u32 = u32::from_le_bytes(*b"SYNT");

/// Exact 32-byte Linux `struct common_firmware_header` (`drivers/gpu/drm/amd/amdgpu/amdgpu_ucode.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommonFirmwareHeader {
    pub size_bytes: u32,
    pub header_size_bytes: u32,
    pub header_version_major: u16,
    pub header_version_minor: u16,
    pub ip_version_major: u16,
    pub ip_version_minor: u16,
    pub ucode_version: u32,
    pub ucode_size_bytes: u32,
    pub ucode_array_offset_bytes: u32,
    pub crc32: u32,
}

const _: () = assert!(core::mem::size_of::<CommonFirmwareHeader>() == 32);

impl CommonFirmwareHeader {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 32 {
            bail!(
                "amdgpu firmware blob too small ({} bytes < 32-byte common_firmware_header)",
                bytes.len()
            );
        }
        let hdr = Self {
            size_bytes: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            header_size_bytes: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            header_version_major: u16::from_le_bytes(bytes[8..10].try_into().unwrap()),
            header_version_minor: u16::from_le_bytes(bytes[10..12].try_into().unwrap()),
            ip_version_major: u16::from_le_bytes(bytes[12..14].try_into().unwrap()),
            ip_version_minor: u16::from_le_bytes(bytes[14..16].try_into().unwrap()),
            ucode_version: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            ucode_size_bytes: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
            ucode_array_offset_bytes: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
            crc32: u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
        };

        if hdr.size_bytes < 32 || (hdr.size_bytes as usize) > bytes.len() {
            bail!(
                "invalid common_firmware_header.size_bytes={} (blob len={})",
                hdr.size_bytes,
                bytes.len()
            );
        }
        if hdr.header_size_bytes < 32 || hdr.header_size_bytes > hdr.size_bytes {
            bail!(
                "invalid common_firmware_header.header_size_bytes={} (size_bytes={})",
                hdr.header_size_bytes,
                hdr.size_bytes
            );
        }
        if hdr.ucode_array_offset_bytes < 32 || (hdr.ucode_array_offset_bytes as usize) > bytes.len()
        {
            bail!(
                "invalid common_firmware_header.ucode_array_offset_bytes={} (blob len={})",
                hdr.ucode_array_offset_bytes,
                bytes.len()
            );
        }
        let ucode_end = (hdr.ucode_array_offset_bytes as u64) + (hdr.ucode_size_bytes as u64);
        if ucode_end > bytes.len() as u64 {
            bail!(
                "common_firmware_header ucode range ({}..{}) exceeds blob len {}",
                hdr.ucode_array_offset_bytes,
                ucode_end,
                bytes.len()
            );
        }
        if hdr.header_version_major == 0 {
            bail!("invalid common_firmware_header.header_version_major=0");
        }
        Ok(hdr)
    }

    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&self.size_bytes.to_le_bytes());
        out[4..8].copy_from_slice(&self.header_size_bytes.to_le_bytes());
        out[8..10].copy_from_slice(&self.header_version_major.to_le_bytes());
        out[10..12].copy_from_slice(&self.header_version_minor.to_le_bytes());
        out[12..14].copy_from_slice(&self.ip_version_major.to_le_bytes());
        out[14..16].copy_from_slice(&self.ip_version_minor.to_le_bytes());
        out[16..20].copy_from_slice(&self.ucode_version.to_le_bytes());
        out[20..24].copy_from_slice(&self.ucode_size_bytes.to_le_bytes());
        out[24..28].copy_from_slice(&self.ucode_array_offset_bytes.to_le_bytes());
        out[28..32].copy_from_slice(&self.crc32.to_le_bytes());
        out
    }
}

/// Searches `<repo_root>/firmware/amdgpu/`, `$DINOFORGE_AMD_FW_DIR`, and `/lib/firmware/amdgpu/`
/// for valid Linux `amdgpu` firmware `.bin` files.
pub fn discover_or_synthesize_amdgpu_firmware(
    repo_root: &Path,
) -> Result<(Vec<(String, Vec<u8>)>, bool)> {
    let mut search_dirs: Vec<(PathBuf, bool)> = vec![(repo_root.join("firmware/amdgpu"), false)];
    if let Ok(env_dir) = env::var("DINOFORGE_AMD_FW_DIR")
        && !env_dir.trim().is_empty()
    {
        search_dirs.push((PathBuf::from(env_dir), false));
    }
    search_dirs.push((PathBuf::from("/lib/firmware/amdgpu"), true));

    let entries = discover_amdgpu_firmware_in_dirs(&search_dirs)?;
    if !entries.is_empty() {
        return Ok((entries, false));
    }

    let synthetic_blob = synthesize_gc_11_5_1_mec_firmware();
    CommonFirmwareHeader::parse(&synthetic_blob)
        .context("synthetic gc_11_5_1_mec.bin failed common_firmware_header verification")?;
    Ok((
        vec![("firmware/amdgpu/gc_11_5_1_mec.bin".to_string(), synthetic_blob)],
        true,
    ))
}

/// Scans `(dir, filter_system_prefixes)` pairs in priority order, deduplicating by filename.
pub fn discover_amdgpu_firmware_in_dirs(
    search_dirs: &[(PathBuf, bool)],
) -> Result<Vec<(String, Vec<u8>)>> {
    const SYSTEM_AMD_PREFIXES: &[&str] = &[
        "navi10_",
        "sienna_cichlid_",
        "gc_11_0_",
        "gc_11_5_",
        "gc_12_0_",
        "sdma_6_",
        "sdma_7_",
        "dcn_3_5_",
        "dcn_4_0_",
        "arcturus_",
        "aldebaran_",
        "gc_9_4_",
        "gc_9_5_",
        "sdma_4_4_",
        "psp_13_0_",
        "psp_14_0_",
    ];

    let mut staged: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for (dir, is_system_dir) in search_dirs {
        let Ok(read_dir) = fs::read_dir(dir) else {
            continue;
        };

        let mut candidates: Vec<PathBuf> = read_dir
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .filter(|p| p.is_file() && p.extension().is_some_and(|ext| ext == "bin"))
            .collect();
        candidates.sort();

        for path in candidates {
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if *is_system_dir {
                if staged.len() >= MAX_SYSTEM_FW_BLOBS {
                    break;
                }
                if !SYSTEM_AMD_PREFIXES
                    .iter()
                    .any(|prefix| file_name.starts_with(prefix))
                {
                    continue;
                }
            }

            let dino_path = format!("firmware/amdgpu/{file_name}");
            if dino_path.len() > DINOFS_MAX_NAME_LEN || staged.contains_key(&dino_path) {
                continue;
            }

            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            if CommonFirmwareHeader::parse(&bytes).is_ok() {
                staged.insert(dino_path, bytes);
            }
        }
    }

    Ok(staged.into_iter().collect())
}

/// Synthesizes a valid 256-byte Linux `common_firmware_header`-compliant AMD GC 11.5.1 MEC
/// microcode test blob.
pub fn synthesize_gc_11_5_1_mec_firmware() -> Vec<u8> {
    const TOTAL_SIZE: usize = 256;
    const HEADER_SIZE: usize = 64;
    const UCODE_OFFSET: usize = 64;
    const UCODE_SIZE: usize = TOTAL_SIZE - UCODE_OFFSET;

    let mut blob = vec![0u8; TOTAL_SIZE];
    blob[32..36].copy_from_slice(&0x0000_0028u32.to_le_bytes());
    blob[36..40].copy_from_slice(&0x0000_0000u32.to_le_bytes());
    blob[40..44].copy_from_slice(&0x0000_0000u32.to_le_bytes());
    blob[44..48].copy_from_slice(&SYNTHETIC_FW_MAGIC_TAG.to_le_bytes());

    let payload = &mut blob[UCODE_OFFSET..TOTAL_SIZE];
    payload[0..16].copy_from_slice(SYNTHETIC_FW_MARKER);
    for (i, chunk) in payload[16..].chunks_exact_mut(4).enumerate() {
        let word: u32 = if i + 1 == (UCODE_SIZE - 16) / 4 {
            0xBFB0_0000
        } else {
            0xBF80_0000 | ((i as u32) & 0xFFFF)
        };
        chunk.copy_from_slice(&word.to_le_bytes());
    }

    let crc = crc32_ieee(&blob[UCODE_OFFSET..UCODE_OFFSET + UCODE_SIZE]);
    let hdr = CommonFirmwareHeader {
        size_bytes: TOTAL_SIZE as u32,
        header_size_bytes: HEADER_SIZE as u32,
        header_version_major: 1,
        header_version_minor: 0,
        ip_version_major: 11,
        ip_version_minor: 5,
        ucode_version: 0x0001_0501,
        ucode_size_bytes: UCODE_SIZE as u32,
        ucode_array_offset_bytes: UCODE_OFFSET as u32,
        crc32: crc,
    };
    blob[0..32].copy_from_slice(&hdr.to_le_bytes());
    blob
}

/// Returns `true` if `blob` is a synthetic test firmware generated by `forge/builder`.
pub fn is_synthetic_amdgpu_firmware(blob: &[u8]) -> bool {
    if blob.len() < 80 {
        return false;
    }
    let tag = u32::from_le_bytes(blob[44..48].try_into().unwrap());
    tag == SYNTHETIC_FW_MAGIC_TAG && &blob[64..80] == SYNTHETIC_FW_MARKER
}
