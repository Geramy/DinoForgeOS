/// Magic bytes identifying a `forge/builder` LOOM v1 compiled GPU code object.
pub const LOOM_MAGIC: [u8; 4] = *b"LOOM";
/// Supported LOOM code object header format version.
pub const LOOM_VERSION_1: u32 = 1;

/// Standard Loom GPU compute kernel operation IDs aligned across `drv-accel-rocjitsu`,
/// `runtime-loom-gfx`, and `forge/builder`.
pub const LOOM_OP_VEC_ADD: u32 = 1;
pub const LOOM_OP_FILL: u32 = 2;
pub const LOOM_OP_SAXPY: u32 = 3;

/// Maximum shader payload size accepted by `LoomRuntime::load_artifact` (16 MiB).
pub const MAX_LOOM_CODE_SIZE: usize = 16 * 1024 * 1024;

/// Exact 64-byte Loom v1 Code Object header (matches `forge/builder`'s `LOOM` v1 format).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoomCodeHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub target_isa: [u8; 16],
    pub op_id: u32,
    pub workgroup_x: u16,
    pub workgroup_y: u16,
    pub workgroup_z: u16,
    pub vgpr_count: u16,
    pub sgpr_count: u16,
    pub _pad: u16,
    pub code_size: u32,
    pub crc32c: u32,
    pub _reserved: [u8; 16],
}

impl LoomCodeHeader {
    /// Parses and validates a 64-byte `LoomCodeHeader` from raw little-endian bytes.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if magic != LOOM_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != LOOM_VERSION_1 {
            return None;
        }
        let mut target_isa = [0u8; 16];
        target_isa.copy_from_slice(&bytes[8..24]);
        let op_id = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let workgroup_x = u16::from_le_bytes([bytes[28], bytes[29]]);
        let workgroup_y = u16::from_le_bytes([bytes[30], bytes[31]]);
        let workgroup_z = u16::from_le_bytes([bytes[32], bytes[33]]);
        let vgpr_count = u16::from_le_bytes([bytes[34], bytes[35]]);
        let sgpr_count = u16::from_le_bytes([bytes[36], bytes[37]]);
        let _pad = u16::from_le_bytes([bytes[38], bytes[39]]);
        let code_size = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
        let crc32c = u32::from_le_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]);
        let mut _reserved = [0u8; 16];
        _reserved.copy_from_slice(&bytes[48..64]);

        Some(Self {
            magic,
            version,
            target_isa,
            op_id,
            workgroup_x,
            workgroup_y,
            workgroup_z,
            vgpr_count,
            sgpr_count,
            _pad,
            code_size,
            crc32c,
            _reserved,
        })
    }

    /// Serializes this header into its canonical 64-byte little-endian binary representation.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..4].copy_from_slice(&self.magic);
        out[4..8].copy_from_slice(&self.version.to_le_bytes());
        out[8..24].copy_from_slice(&self.target_isa);
        out[24..28].copy_from_slice(&self.op_id.to_le_bytes());
        out[28..30].copy_from_slice(&self.workgroup_x.to_le_bytes());
        out[30..32].copy_from_slice(&self.workgroup_y.to_le_bytes());
        out[32..34].copy_from_slice(&self.workgroup_z.to_le_bytes());
        out[34..36].copy_from_slice(&self.vgpr_count.to_le_bytes());
        out[36..38].copy_from_slice(&self.sgpr_count.to_le_bytes());
        out[38..40].copy_from_slice(&self._pad.to_le_bytes());
        out[40..44].copy_from_slice(&self.code_size.to_le_bytes());
        out[44..48].copy_from_slice(&self.crc32c.to_le_bytes());
        out[48..64].copy_from_slice(&self._reserved);
        out
    }

    /// Returns the NUL-trimmed target ISA string (e.g. `"gfx1151"`, `"gfx1201"`).
    pub fn target_isa_str(&self) -> &str {
        let len = self
            .target_isa
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.target_isa.len());
        core::str::from_utf8(&self.target_isa[..len]).unwrap_or("unknown")
    }
}

/// Portable Castagnoli CRC32C checksum (identical to `kernel_hal::crc32c_sw`).
pub fn crc32c_sw(data: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc: u32 = !0;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

/// Parsed zero-copy view of a compiled Loom code object (`LoomCodeHeader` + device ISA bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoomCodeObject<'a> {
    pub header: LoomCodeHeader,
    pub code: &'a [u8],
}

impl<'a> LoomCodeObject<'a> {
    /// Parses and validates a complete LOOM v1 code object from `bytes`.
    ///
    /// Verifies the `b"LOOM"` magic, version 1, bounds against `header.code_size`,
    /// and payload CRC32C when `header.crc32c != 0`.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let hdr_len = core::mem::size_of::<LoomCodeHeader>();
        let header = LoomCodeHeader::parse(bytes)?;
        let end = hdr_len.checked_add(header.code_size as usize)?;
        if bytes.len() < end {
            return None;
        }
        let code = &bytes[hdr_len..end];
        if header.crc32c != 0 && crc32c_sw(code) != header.crc32c {
            return None;
        }
        Some(Self { header, code })
    }

    pub fn target_isa(&self) -> &str {
        self.header.target_isa_str()
    }
}

const _: () = assert!(core::mem::size_of::<LoomCodeHeader>() == 64);
