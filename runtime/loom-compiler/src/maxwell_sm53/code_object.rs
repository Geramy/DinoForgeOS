//! `GM20` Code Object serialization and IEEE 802.3 CRC32 verification.

use super::qmd::MaxwellQmd;
use super::sched::MaxwellBundle;
use super::types::{
    GM20_ARCH_ID, GM20_CODE_OFFSET, GM20_HEADER_BYTES, GM20_MAGIC, GM20_QMD_OFFSET,
    GM20_SM_VERSION, MAXWELL_BUNDLE_BYTES, MAXWELL_MAX_REGS_PER_THREAD,
    MAXWELL_MAX_SHARED_MEM_BYTES, MAXWELL_QMD_BYTES, MAXWELL_WARP_SIZE,
};
use crate::code_object::{LoomCompileError, crc32_ieee};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// Complete Loom-compiled NVIDIA Maxwell GM20B (`sm_53`) Code Object:
/// - Bytes `0x00..0x20`: 32-byte base `GM20` header matching `drivers/accel/tegra-gm20b::validate_gm20_code_object`
/// - Bytes `0x20..0x40`: 32-byte extended `GM20` metadata (`qmd_offset`, `qmd_size`, `total_size`,
///   `crc32_ieee`, `sm_version = 0x0053`, `bundle_count`, `op_id`, `workgroup_x/y/z`)
/// - Bytes `0x40..0x140`: 256-byte `NVB1C0` `MaxwellQmd` (`QMDV00_06`)
/// - Bytes `0x140..`: 32-byte-aligned Maxwell `sm_53` SASS instruction bundles
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gm20bCodeObject {
    pub kernel_name: String,
    pub op_id: u32,
    pub workgroup: (u16, u16, u16),
    pub reg_count: u16,
    pub shared_mem_bytes: u32,
    pub qmd: MaxwellQmd,
    pub bundles: Vec<MaxwellBundle>,
}

impl Gm20bCodeObject {
    /// Serializes the `GM20` code object to bytes with an IEEE 802.3 CRC32 over the full image
    /// (computed with the CRC field `0x2C..0x30` zeroed).
    pub fn to_bytes(&self) -> Vec<u8> {
        let code_size = (self.bundles.len() * MAXWELL_BUNDLE_BYTES) as u32;
        let total_size = GM20_HEADER_BYTES + MAXWELL_QMD_BYTES + code_size as usize;
        let mut buf = vec![0u8; total_size];

        // --- 0x00..0x20: Base 32-byte GM20 header (100% compatible with drivers/accel/tegra-gm20b) ---
        buf[0x00..0x04].copy_from_slice(&GM20_MAGIC);
        buf[0x04..0x06].copy_from_slice(&1u16.to_le_bytes()); // version_major = 1
        buf[0x06..0x08].copy_from_slice(&0u16.to_le_bytes()); // version_minor = 0
        buf[0x08..0x0C].copy_from_slice(&GM20_ARCH_ID.to_le_bytes());
        buf[0x0C..0x10].copy_from_slice(&GM20_CODE_OFFSET.to_le_bytes()); // 320 (32B aligned)
        buf[0x10..0x14].copy_from_slice(&code_size.to_le_bytes());
        buf[0x14..0x16].copy_from_slice(&self.reg_count.to_le_bytes());
        buf[0x16..0x18].copy_from_slice(&MAXWELL_WARP_SIZE.to_le_bytes());
        buf[0x18..0x1C].copy_from_slice(&self.shared_mem_bytes.to_le_bytes());
        buf[0x1C..0x20].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // flags: bit0 = has QMDv00.06 + CRC32

        // --- 0x20..0x40: Extended 32-byte GM20 metadata ---
        buf[0x20..0x24].copy_from_slice(&GM20_QMD_OFFSET.to_le_bytes());
        buf[0x24..0x28].copy_from_slice(&(MAXWELL_QMD_BYTES as u32).to_le_bytes());
        buf[0x28..0x2C].copy_from_slice(&(total_size as u32).to_le_bytes());
        // 0x2C..0x30 reserved for IEEE 802.3 CRC32 (computed below)
        buf[0x30..0x32].copy_from_slice(&GM20_SM_VERSION.to_le_bytes());
        buf[0x32..0x34].copy_from_slice(&(self.bundles.len() as u16).to_le_bytes());
        buf[0x34..0x38].copy_from_slice(&self.op_id.to_le_bytes());
        buf[0x38..0x3A].copy_from_slice(&self.workgroup.0.to_le_bytes());
        buf[0x3A..0x3C].copy_from_slice(&self.workgroup.1.to_le_bytes());
        buf[0x3C..0x3E].copy_from_slice(&self.workgroup.2.to_le_bytes());
        buf[0x3E..0x40].copy_from_slice(&0u16.to_le_bytes());

        // --- 0x40..0x140: 256-byte NVB1C0 QMD ---
        buf[GM20_HEADER_BYTES..GM20_HEADER_BYTES + MAXWELL_QMD_BYTES]
            .copy_from_slice(&self.qmd.to_le_bytes());

        // --- 0x140..: 32-byte-aligned Maxwell sm_53 SASS bundles ---
        for (i, b) in self.bundles.iter().enumerate() {
            let off = GM20_CODE_OFFSET as usize + i * MAXWELL_BUNDLE_BYTES;
            buf[off..off + MAXWELL_BUNDLE_BYTES].copy_from_slice(&b.to_le_bytes());
        }

        // --- IEEE 802.3 CRC32 over entire serialized object with 0x2C..0x30 zeroed ---
        let crc = crc32_ieee(&buf);
        buf[0x2C..0x30].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    /// Parses and validates a serialized `GM20` code object, verifying magic, alignment,
    /// `NVB1C0` QMD v00.06 header fields, bundle bounds, and IEEE 802.3 CRC32.
    pub fn parse_and_verify(bytes: &[u8]) -> Result<Self, LoomCompileError> {
        if bytes.len() < GM20_HEADER_BYTES + MAXWELL_QMD_BYTES + MAXWELL_BUNDLE_BYTES {
            return Err(LoomCompileError::new(format!(
                "GM20 code object too small ({} bytes)",
                bytes.len()
            )));
        }
        if bytes[0..4] != GM20_MAGIC {
            return Err(LoomCompileError::new(format!(
                "invalid GM20 magic {:?}",
                &bytes[0..4]
            )));
        }
        let arch_id = u32::from_le_bytes(bytes[0x08..0x0C].try_into().unwrap());
        if arch_id != GM20_ARCH_ID {
            return Err(LoomCompileError::new(format!(
                "invalid GM20 arch_id {arch_id:#x} (expected {GM20_ARCH_ID:#x})"
            )));
        }
        let code_offset = u32::from_le_bytes(bytes[0x0C..0x10].try_into().unwrap());
        let code_size = u32::from_le_bytes(bytes[0x10..0x14].try_into().unwrap());
        let reg_count = u16::from_le_bytes(bytes[0x14..0x16].try_into().unwrap());
        let warp_size = u16::from_le_bytes(bytes[0x16..0x18].try_into().unwrap());
        let shared_mem_bytes = u32::from_le_bytes(bytes[0x18..0x1C].try_into().unwrap());
        let qmd_offset = u32::from_le_bytes(bytes[0x20..0x24].try_into().unwrap());
        let qmd_size = u32::from_le_bytes(bytes[0x24..0x28].try_into().unwrap());
        let total_size = u32::from_le_bytes(bytes[0x28..0x2C].try_into().unwrap());
        let stored_crc = u32::from_le_bytes(bytes[0x2C..0x30].try_into().unwrap());
        let sm_version = u16::from_le_bytes(bytes[0x30..0x32].try_into().unwrap());
        let bundle_count = u16::from_le_bytes(bytes[0x32..0x34].try_into().unwrap());
        let op_id = u32::from_le_bytes(bytes[0x34..0x38].try_into().unwrap());
        let wg_x = u16::from_le_bytes(bytes[0x38..0x3A].try_into().unwrap());
        let wg_y = u16::from_le_bytes(bytes[0x3A..0x3C].try_into().unwrap());
        let wg_z = u16::from_le_bytes(bytes[0x3C..0x3E].try_into().unwrap());

        if total_size as usize != bytes.len() {
            return Err(LoomCompileError::new(format!(
                "GM20 total_size mismatch (header={total_size}, actual={})",
                bytes.len()
            )));
        }
        if sm_version != GM20_SM_VERSION {
            return Err(LoomCompileError::new(format!(
                "unexpected GM20 SM version {sm_version:#x} (expected sm_53 / 0x0053)"
            )));
        }
        if warp_size != MAXWELL_WARP_SIZE {
            return Err(LoomCompileError::new(format!(
                "invalid Maxwell warp_size {warp_size}"
            )));
        }
        if reg_count == 0 || reg_count > MAXWELL_MAX_REGS_PER_THREAD {
            return Err(LoomCompileError::new(format!(
                "invalid Maxwell reg_count {reg_count}"
            )));
        }
        if shared_mem_bytes > MAXWELL_MAX_SHARED_MEM_BYTES {
            return Err(LoomCompileError::new(format!(
                "shared_mem_bytes {shared_mem_bytes} exceeds 48 KiB GM20B limit"
            )));
        }
        if qmd_offset != GM20_QMD_OFFSET || qmd_size as usize != MAXWELL_QMD_BYTES {
            return Err(LoomCompileError::new(format!(
                "invalid GM20 QMD region ({qmd_offset}..+{qmd_size})"
            )));
        }
        if code_offset != GM20_CODE_OFFSET
            || code_size == 0
            || !(code_size as usize).is_multiple_of(MAXWELL_BUNDLE_BYTES)
            || (code_size as usize) / MAXWELL_BUNDLE_BYTES != bundle_count as usize
        {
            return Err(LoomCompileError::new(format!(
                "invalid GM20 SASS bundle region (offset={code_offset}, size={code_size}, count={bundle_count})"
            )));
        }

        // Verify IEEE 802.3 CRC32
        let mut check = bytes.to_vec();
        check[0x2C..0x30].fill(0);
        let computed_crc = crc32_ieee(&check);
        if computed_crc != stored_crc {
            return Err(LoomCompileError::new(format!(
                "GM20 CRC32 mismatch (header={stored_crc:#010x}, computed={computed_crc:#010x})"
            )));
        }

        let qmd_slice: &[u8; MAXWELL_QMD_BYTES] = bytes
            [GM20_HEADER_BYTES..GM20_HEADER_BYTES + MAXWELL_QMD_BYTES]
            .try_into()
            .unwrap();
        let qmd = MaxwellQmd::from_le_bytes(qmd_slice);
        if qmd.qmd_version() != 6 || qmd.qmd_major_version() != 0 {
            return Err(LoomCompileError::new(format!(
                "invalid NVB1C0 QMD version {}.{} (expected 0.6)",
                qmd.qmd_major_version(),
                qmd.qmd_version()
            )));
        }

        let mut bundles = Vec::with_capacity(bundle_count as usize);
        for i in 0..bundle_count as usize {
            let off = code_offset as usize + i * MAXWELL_BUNDLE_BYTES;
            let raw: &[u8; MAXWELL_BUNDLE_BYTES] = bytes[off..off + MAXWELL_BUNDLE_BYTES]
                .try_into()
                .unwrap();
            bundles.push(MaxwellBundle::from_le_bytes(raw));
        }

        Ok(Self {
            kernel_name: String::new(),
            op_id,
            workgroup: (wg_x, wg_y, wg_z),
            reg_count,
            shared_mem_bytes,
            qmd,
            bundles,
        })
    }
}
