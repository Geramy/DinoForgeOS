//! 21-bit Maxwell SASS scheduling control codes and 32-byte instruction bundles.

use super::types::{BARRIER_NONE, MAXWELL_BUNDLE_BYTES};

/// Per-instruction 21-bit Maxwell SASS scheduling control code.
///
/// Exact bit layout within each 21-bit slot:
/// - `[3:0]`   (4 bits): `stall` cycle count (`0..=15`)
/// - `[4]`     (1 bit):  `yield_flag` (`0` = dual/keep warp, `1` = yield hint)
/// - `[7:5]`   (3 bits): `wr_bar` write dependency barrier (`0..=5`, or `7` = none)
/// - `[10:8]`  (3 bits): `rd_bar` read dependency barrier (`0..=5`, or `7` = none)
/// - `[16:11]` (6 bits): `wait_mask` scoreboard wait bitmask (`bit i` waits on barrier `i`)
/// - `[20:17]` (4 bits): `reuse` operand collector register-cache reuse flags
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxwellSchedCtrl {
    pub stall: u8,
    pub yield_flag: bool,
    pub wr_bar: u8,
    pub rd_bar: u8,
    pub wait_mask: u8,
    pub reuse: u8,
}

impl Default for MaxwellSchedCtrl {
    #[inline]
    fn default() -> Self {
        Self::alu(6)
    }
}

impl MaxwellSchedCtrl {
    /// Standard fixed-latency ALU instruction control code (no barriers, no wait).
    #[inline]
    pub const fn alu(stall: u8) -> Self {
        Self {
            stall: stall & 0x0F,
            yield_flag: false,
            wr_bar: BARRIER_NONE,
            rd_bar: BARRIER_NONE,
            wait_mask: 0,
            reuse: 0,
        }
    }

    /// Builder: set stall cycle count (`0..=15`).
    #[inline]
    pub const fn with_stall(mut self, stall: u8) -> Self {
        self.stall = stall & 0x0F;
        self
    }

    /// Builder: set warp scheduler yield hint.
    #[inline]
    pub const fn with_yield(mut self, yield_flag: bool) -> Self {
        self.yield_flag = yield_flag;
        self
    }

    /// Builder: assign write dependency barrier (`0..=5`, or `7` = none).
    #[inline]
    pub const fn with_wr_bar(mut self, bar: u8) -> Self {
        self.wr_bar = bar & 0x07;
        self
    }

    /// Builder: assign read dependency barrier (`0..=5`, or `7` = none).
    #[inline]
    pub const fn with_rd_bar(mut self, bar: u8) -> Self {
        self.rd_bar = bar & 0x07;
        self
    }

    /// Builder: set 6-bit barrier wait bitmask (`0..=0x3F`).
    #[inline]
    pub const fn with_wait(mut self, mask: u8) -> Self {
        self.wait_mask = mask & 0x3F;
        self
    }

    /// Builder: set 4-bit operand reuse mask (`0..=0x0F`).
    #[inline]
    pub const fn with_reuse(mut self, reuse: u8) -> Self {
        self.reuse = reuse & 0x0F;
        self
    }

    /// Encodes this control code into its exact 21-bit Maxwell hardware representation.
    #[inline]
    pub const fn encode_21bit(self) -> u32 {
        ((self.stall & 0x0F) as u32)
            | ((self.yield_flag as u32) << 4)
            | (((self.wr_bar & 0x07) as u32) << 5)
            | (((self.rd_bar & 0x07) as u32) << 8)
            | (((self.wait_mask & 0x3F) as u32) << 11)
            | (((self.reuse & 0x0F) as u32) << 17)
    }

    /// Decodes a 21-bit Maxwell scheduling control code.
    #[inline]
    pub const fn decode_21bit(bits: u32) -> Self {
        Self {
            stall: (bits & 0x0F) as u8,
            yield_flag: ((bits >> 4) & 0x01) != 0,
            wr_bar: ((bits >> 5) & 0x07) as u8,
            rd_bar: ((bits >> 8) & 0x07) as u8,
            wait_mask: ((bits >> 11) & 0x3F) as u8,
            reuse: ((bits >> 17) & 0x0F) as u8,
        }
    }

    /// Packs 3 × 21-bit control codes into a 64-bit Maxwell bundle scheduling word:
    /// - inst 0 -> bits `[20:0]`
    /// - inst 1 -> bits `[41:21]`
    /// - inst 2 -> bits `[62:42]`
    /// - bit `[63]` = 0 (reserved)
    #[inline]
    pub const fn pack_three(c0: Self, c1: Self, c2: Self) -> u64 {
        (c0.encode_21bit() as u64)
            | ((c1.encode_21bit() as u64) << 21)
            | ((c2.encode_21bit() as u64) << 42)
    }

    /// Unpacks 3 × 21-bit control codes from a 64-bit Maxwell bundle scheduling word.
    #[inline]
    pub const fn unpack_three(word: u64) -> [Self; 3] {
        const MASK21: u64 = (1 << 21) - 1;
        [
            Self::decode_21bit((word & MASK21) as u32),
            Self::decode_21bit(((word >> 21) & MASK21) as u32),
            Self::decode_21bit(((word >> 42) & MASK21) as u32),
        ]
    }
}

/// Real 32-byte NVIDIA Maxwell (`GM107`/`GM20B`) SASS instruction bundle:
/// - `words[0]`: 64-bit scheduling control word (3 × 21-bit slots)
/// - `words[1]`: 64-bit SASS instruction 0
/// - `words[2]`: 64-bit SASS instruction 1
/// - `words[3]`: 64-bit SASS instruction 2
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxwellBundle {
    pub words: [u64; 4],
}

const _: () = assert!(core::mem::size_of::<MaxwellBundle>() == MAXWELL_BUNDLE_BYTES);

impl MaxwellBundle {
    /// Constructs a 32-byte bundle from three `(instruction, sched_ctrl)` pairs.
    #[inline]
    pub const fn new(
        i0: (u64, MaxwellSchedCtrl),
        i1: (u64, MaxwellSchedCtrl),
        i2: (u64, MaxwellSchedCtrl),
    ) -> Self {
        Self {
            words: [
                MaxwellSchedCtrl::pack_three(i0.1, i1.1, i2.1),
                i0.0,
                i1.0,
                i2.0,
            ],
        }
    }

    /// Returns the decoded 3 scheduling control codes from `words[0]`.
    #[inline]
    pub const fn sched_ctrl(&self) -> [MaxwellSchedCtrl; 3] {
        MaxwellSchedCtrl::unpack_three(self.words[0])
    }

    /// Returns the 3 raw 64-bit SASS instruction words.
    #[inline]
    pub const fn insts(&self) -> [u64; 3] {
        [self.words[1], self.words[2], self.words[3]]
    }

    /// Serializes this bundle into its 32-byte little-endian hardware representation.
    pub fn to_le_bytes(&self) -> [u8; MAXWELL_BUNDLE_BYTES] {
        let mut out = [0u8; MAXWELL_BUNDLE_BYTES];
        for (i, &w) in self.words.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// Deserializes a 32-byte little-endian Maxwell bundle.
    pub fn from_le_bytes(bytes: &[u8; MAXWELL_BUNDLE_BYTES]) -> Self {
        let mut words = [0u64; 4];
        for (i, w) in words.iter_mut().enumerate() {
            *w = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        Self { words }
    }
}
