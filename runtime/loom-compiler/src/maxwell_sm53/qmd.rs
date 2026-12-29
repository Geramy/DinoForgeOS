//! Real 256-byte NVIDIA Maxwell (`NVB1C0` / `NVA0C0_QMDV00_06`) Compute Queue Meta Data (QMD).

use super::types::{MAXWELL_MAX_SHARED_MEM_BYTES, MAXWELL_QMD_BYTES, MAXWELL_WARP_SIZE};

/// Real 256-byte NVIDIA Maxwell (`NVB1C0` / `NVA0C0_QMDV00_06`) Compute Queue Meta Data.
///
/// Every bitfield setter/getter uses exact hardware `MW(msb:lsb)` bit positions
/// from NVIDIA's `QMDV00_06` specification (64 × 32-bit little-endian words = 2048 bits).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxwellQmd {
    pub words: [u32; 64],
}

const _: () = assert!(core::mem::size_of::<MaxwellQmd>() == MAXWELL_QMD_BYTES);

impl Default for MaxwellQmd {
    fn default() -> Self {
        Self::new_v00_06()
    }
}

impl MaxwellQmd {
    /// Creates a baseline `NVB1C0` Maxwell QMD initialized to `QMDV00_06`
    /// (`QMD_VERSION = 6`, `QMD_MAJOR_VERSION = 0`, `SM_GLOBAL_CACHING_ENABLE = 1`,
    /// `API_VISIBLE_CALL_LIMIT = 1` (`NO_CHECK`), 1×1×1 grid, 32×1×1 CTA).
    pub fn new_v00_06() -> Self {
        let mut qmd = Self { words: [0u32; 64] };
        qmd.set_qmd_version(6);
        qmd.set_qmd_major_version(0);
        qmd.set_sm_global_caching_enable(true);
        qmd.set_api_visible_call_limit(true);
        qmd.set_cta_raster_dims(1, 1, 1);
        qmd.set_cta_thread_dims(MAXWELL_WARP_SIZE, 1, 1);
        qmd.set_register_count(16);
        qmd
    }

    /// Sets an arbitrary bitfield `MW(msb:lsb)` within the 2048-bit QMD.
    /// All `QMDV00_06` fields reside within a single 32-bit word (`lsb / 32 == msb / 32`).
    #[inline]
    pub fn set_bits(&mut self, lsb: usize, msb: usize, value: u32) {
        debug_assert!(lsb <= msb && msb < 2048);
        let word = lsb / 32;
        debug_assert_eq!(word, msb / 32, "QMDV00_06 field must lie in a single u32");
        let shift = lsb % 32;
        let width = (msb - lsb) + 1;
        let mask = if width == 32 {
            u32::MAX
        } else {
            (1u32 << width) - 1
        };
        self.words[word] = (self.words[word] & !(mask << shift)) | ((value & mask) << shift);
    }

    /// Reads an arbitrary bitfield `MW(msb:lsb)` from the 2048-bit QMD.
    #[inline]
    pub fn get_bits(&self, lsb: usize, msb: usize) -> u32 {
        debug_assert!(lsb <= msb && msb < 2048);
        let word = lsb / 32;
        debug_assert_eq!(word, msb / 32);
        let shift = lsb % 32;
        let width = (msb - lsb) + 1;
        let mask = if width == 32 {
            u32::MAX
        } else {
            (1u32 << width) - 1
        };
        (self.words[word] >> shift) & mask
    }

    /// `API_VISIBLE_CALL_LIMIT` — `MW(169:169)` (Word 5, bit 9; `1` = `NO_CHECK`).
    pub fn set_api_visible_call_limit(&mut self, no_check: bool) {
        self.set_bits(169, 169, no_check as u32);
    }

    pub fn api_visible_call_limit(&self) -> bool {
        self.get_bits(169, 169) != 0
    }

    /// `SM_GLOBAL_CACHING_ENABLE` — `MW(198:198)` (Word 6, bit 6).
    pub fn set_sm_global_caching_enable(&mut self, enable: bool) {
        self.set_bits(198, 198, enable as u32);
    }

    pub fn sm_global_caching_enable(&self) -> bool {
        self.get_bits(198, 198) != 0
    }

    /// `PROGRAM_OFFSET` — `MW(287:256)` (Word 8, 32-bit entry offset relative to program region).
    pub fn set_program_offset(&mut self, offset: u32) {
        self.set_bits(256, 287, offset);
    }

    pub fn program_offset(&self) -> u32 {
        self.get_bits(256, 287)
    }

    /// `CTA_RASTER_WIDTH` (`MW(415:384)`), `HEIGHT` (`MW(431:416)`), `DEPTH` (`MW(447:432)`).
    pub fn set_cta_raster_dims(&mut self, width: u32, height: u16, depth: u16) {
        self.set_bits(384, 415, width);
        self.set_bits(416, 431, height as u32);
        self.set_bits(432, 447, depth as u32);
    }

    pub fn cta_raster_width(&self) -> u32 {
        self.get_bits(384, 415)
    }

    pub fn cta_raster_height(&self) -> u16 {
        self.get_bits(416, 431) as u16
    }

    pub fn cta_raster_depth(&self) -> u16 {
        self.get_bits(432, 447) as u16
    }

    /// `SHARED_MEMORY_SIZE` — `MW(561:544)` (Word 17, bits `[17:0]`, bytes per CTA).
    pub fn set_shared_memory_size(&mut self, bytes: u32) {
        self.set_bits(544, 561, bytes.min(MAXWELL_MAX_SHARED_MEM_BYTES));
    }

    pub fn shared_memory_size(&self) -> u32 {
        self.get_bits(544, 561)
    }

    /// `QMD_VERSION` — `MW(579:576)` (Word 18, bits `[3:0]`; `6` for v00.06).
    pub fn set_qmd_version(&mut self, ver: u8) {
        self.set_bits(576, 579, ver as u32);
    }

    pub fn qmd_version(&self) -> u8 {
        self.get_bits(576, 579) as u8
    }

    /// `QMD_MAJOR_VERSION` — `MW(583:580)` (Word 18, bits `[7:4]`; `0` for v00.06).
    pub fn set_qmd_major_version(&mut self, major: u8) {
        self.set_bits(580, 583, major as u32);
    }

    pub fn qmd_major_version(&self) -> u8 {
        self.get_bits(580, 583) as u8
    }

    /// `CTA_THREAD_DIMENSION0` (`MW(607:592)`), `1` (`MW(623:608)`), `2` (`MW(639:624)`).
    pub fn set_cta_thread_dims(&mut self, x: u16, y: u16, z: u16) {
        self.set_bits(592, 607, x as u32);
        self.set_bits(608, 623, y as u32);
        self.set_bits(624, 639, z as u32);
    }

    pub fn cta_thread_dim0(&self) -> u16 {
        self.get_bits(592, 607) as u16
    }

    pub fn cta_thread_dim1(&self) -> u16 {
        self.get_bits(608, 623) as u16
    }

    pub fn cta_thread_dim2(&self) -> u16 {
        self.get_bits(624, 639) as u16
    }

    /// Configures constant buffer slot `slot` (`0..8`):
    /// - `CONSTANT_BUFFER_ADDR_LOWER(slot)`: `MW(959 + 64*slot : 928 + 64*slot)`
    /// - `CONSTANT_BUFFER_ADDR_UPPER(slot)`: `MW(967 + 64*slot : 960 + 64*slot)` (40-bit VA `[39:32]`)
    /// - `CONSTANT_BUFFER_INVALIDATE(slot)`: `MW(974 + 64*slot : 974 + 64*slot)`
    /// - `CONSTANT_BUFFER_SIZE(slot)`:       `MW(991 + 64*slot : 975 + 64*slot)` (17-bit size)
    /// - `CONSTANT_BUFFER_VALID(slot)`:      `MW(640 + slot : 640 + slot)`
    pub fn set_constant_buffer(&mut self, slot: usize, gpu_va: u64, size_bytes: u32, valid: bool) {
        assert!(slot < 8, "NVB1C0 QMD supports constant buffer slots 0..8");
        let base = slot * 64;
        self.set_bits(928 + base, 959 + base, gpu_va as u32);
        self.set_bits(960 + base, 967 + base, ((gpu_va >> 32) & 0xFF) as u32);
        self.set_bits(974 + base, 974 + base, 1); // invalidate stale cbuf cache lines
        self.set_bits(975 + base, 991 + base, size_bytes & 0x1_FFFF);
        self.set_bits(640 + slot, 640 + slot, valid as u32);
    }

    pub fn constant_buffer_addr(&self, slot: usize) -> u64 {
        assert!(slot < 8);
        let base = slot * 64;
        let lo = self.get_bits(928 + base, 959 + base) as u64;
        let hi = self.get_bits(960 + base, 967 + base) as u64;
        (hi << 32) | lo
    }

    pub fn constant_buffer_size(&self, slot: usize) -> u32 {
        assert!(slot < 8);
        let base = slot * 64;
        self.get_bits(975 + base, 991 + base)
    }

    pub fn constant_buffer_valid(&self, slot: usize) -> bool {
        assert!(slot < 8);
        self.get_bits(640 + slot, 640 + slot) != 0
    }

    /// `BARRIER_COUNT` — `MW(1471:1467)` (Word 45, bits `[31:27]`, 5-bit count).
    pub fn set_barrier_count(&mut self, count: u8) {
        self.set_bits(1467, 1471, (count & 0x1F) as u32);
    }

    pub fn barrier_count(&self) -> u8 {
        self.get_bits(1467, 1471) as u8
    }

    /// `REGISTER_COUNT` — `MW(1503:1496)` (Word 46, bits `[31:24]`, 8-bit count).
    pub fn set_register_count(&mut self, regs: u8) {
        self.set_bits(1496, 1503, regs as u32);
    }

    pub fn register_count(&self) -> u8 {
        self.get_bits(1496, 1503) as u8
    }

    /// Serializes this 256-byte QMD into little-endian bytes.
    pub fn to_le_bytes(&self) -> [u8; MAXWELL_QMD_BYTES] {
        let mut out = [0u8; MAXWELL_QMD_BYTES];
        for (i, &w) in self.words.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// Deserializes a 256-byte little-endian QMD.
    pub fn from_le_bytes(bytes: &[u8; MAXWELL_QMD_BYTES]) -> Self {
        let mut words = [0u32; 64];
        for (i, w) in words.iter_mut().enumerate() {
            *w = u32::from_le_bytes(bytes[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        Self { words }
    }
}
