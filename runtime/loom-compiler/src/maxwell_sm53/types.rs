//! NVIDIA Maxwell `sm_53` architectural constants, predicate, register, and modifier types.

/// Magic bytes for Loom-compiled NVIDIA Maxwell GM20B (`sm_53`) code objects
/// (matches `drivers/accel/tegra-gm20b/src/regs.rs::GM20_MAGIC`).
pub const GM20_MAGIC: [u8; 4] = *b"GM20";
/// Architectural ID (`0x0120` = NVIDIA Maxwell GM20B).
pub const GM20_ARCH_ID: u32 = 0x0120;
/// Compute capability tag (`0x0053` = `sm_53`, Tegra X1 / Mariko GM20B).
pub const GM20_SM_VERSION: u16 = 0x0053;
/// Maxwell warp width (32 lanes).
pub const MAXWELL_WARP_SIZE: u16 = 32;
/// Maximum registers per thread on Maxwell `sm_53`.
pub const MAXWELL_MAX_REGS_PER_THREAD: u16 = 255;
/// Maximum shared memory per CTA on Maxwell GM20B (48 KiB).
pub const MAXWELL_MAX_SHARED_MEM_BYTES: u32 = 49_152;
/// Fixed size of a Maxwell 3-instruction SASS bundle (1 sched word + 3 × 64-bit insts).
pub const MAXWELL_BUNDLE_BYTES: usize = 32;
/// Fixed size of an `NVB1C0` / `NVA0C0_QMDV00_06` Queue Meta Data block.
pub const MAXWELL_QMD_BYTES: usize = 256;
/// Full `GM20` code object header size (32B driver-validated base + 32B extended metadata).
pub const GM20_HEADER_BYTES: usize = 64;
/// Byte offset of the embedded 256-byte `NVB1C0` QMD inside a `GM20` code object.
pub const GM20_QMD_OFFSET: u32 = GM20_HEADER_BYTES as u32;
/// Byte offset of the 32-byte-aligned Maxwell SASS instruction stream (`64 + 256 = 320`).
pub const GM20_CODE_OFFSET: u32 = (GM20_HEADER_BYTES + MAXWELL_QMD_BYTES) as u32;

/// Zero register (`RZ` = `R255`) in Maxwell SASS 8-bit register encodings.
pub const RZ: u8 = 255;
/// Always-true predicate register index (`PT` = `7`).
pub const PT: u8 = 7;
/// Sentinel indicating no write/read dependency barrier is set (`7` in 3-bit field).
pub const BARRIER_NONE: u8 = 7;

/// 4-bit Maxwell guard predicate (`@P0`..`@P6`, `@!P0`..`@!P6`, or `@PT` unconditional).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pred {
    /// Predicate register index (`0..=6`, or `7` = `PT`).
    pub reg: u8,
    /// If `true`, inverts the predicate (`@!Px`).
    pub neg: bool,
}

impl Pred {
    /// Unconditional execution predicate (`@PT`, encoding `0x7`).
    pub const PT: Self = Self {
        reg: PT,
        neg: false,
    };

    /// Positive guard predicate `@P<reg>`.
    #[inline]
    pub const fn pos(reg: u8) -> Self {
        Self {
            reg: reg & 0x7,
            neg: false,
        }
    }

    /// Negated guard predicate `@!P<reg>`.
    #[inline]
    pub const fn neg(reg: u8) -> Self {
        Self {
            reg: reg & 0x7,
            neg: true,
        }
    }

    /// Packs into the 4-bit predicate field placed at bits `[19:16]` of Maxwell SASS words.
    #[inline]
    pub const fn encode(self) -> u64 {
        ((self.reg & 0x7) as u64) | (if self.neg { 0x8 } else { 0 })
    }

    /// Decodes a 4-bit predicate field from bits `[19:16]`.
    #[inline]
    pub const fn decode(bits: u64) -> Self {
        Self {
            reg: (bits & 0x7) as u8,
            neg: (bits & 0x8) != 0,
        }
    }
}

/// Maxwell `S2R` Special Register indices (`GM107` / `GM20B`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialReg {
    LaneId = 0x00,
    TidX = 0x21,
    TidY = 0x22,
    TidZ = 0x23,
    CtaIdX = 0x25,
    CtaIdY = 0x26,
    CtaIdZ = 0x27,
}

impl SpecialReg {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::LaneId),
            0x21 => Some(Self::TidX),
            0x22 => Some(Self::TidY),
            0x23 => Some(Self::TidZ),
            0x25 => Some(Self::CtaIdX),
            0x26 => Some(Self::CtaIdY),
            0x27 => Some(Self::CtaIdZ),
            _ => None,
        }
    }

    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::LaneId => "SR_LANEID",
            Self::TidX => "SR_TID.X",
            Self::TidY => "SR_TID.Y",
            Self::TidZ => "SR_TID.Z",
            Self::CtaIdX => "SR_CTAID.X",
            Self::CtaIdY => "SR_CTAID.Y",
            Self::CtaIdZ => "SR_CTAID.Z",
        }
    }
}

/// Global memory access width encoded in bits `[50:48]` of `LDG.E` / `STG.E`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemWidth {
    U8 = 0,
    S8 = 1,
    U16 = 2,
    S16 = 3,
    B32 = 4,
    B64 = 5,
    B128 = 6,
}

impl MemWidth {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::U8),
            1 => Some(Self::S8),
            2 => Some(Self::U16),
            3 => Some(Self::S16),
            4 => Some(Self::B32),
            5 => Some(Self::B64),
            6 => Some(Self::B128),
            _ => None,
        }
    }

    pub const fn suffix(self) -> &'static str {
        match self {
            Self::U8 => ".U8",
            Self::S8 => ".S8",
            Self::U16 => ".U16",
            Self::S16 => ".S16",
            Self::B32 => ".32",
            Self::B64 => ".64",
            Self::B128 => ".128",
        }
    }
}

/// Global memory cache policy encoded in bits `[47:46]` of `LDG.E` / `STG.E`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheOp {
    /// Cache at all levels (L1 + L2).
    Ca = 0,
    /// Cache at global level (L2 only).
    Cg = 1,
    /// Cache streaming / invalidate.
    Ci = 2,
    /// Cache volatile (bypass).
    Cv = 3,
}

/// Integer comparison operator encoded in bits `[51:49]` of `ISETP`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpOp {
    Lt = 1,
    Eq = 2,
    Le = 3,
    Gt = 4,
    Ne = 5,
    Ge = 6,
}

impl IcmpOp {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Lt),
            2 => Some(Self::Eq),
            3 => Some(Self::Le),
            4 => Some(Self::Gt),
            5 => Some(Self::Ne),
            6 => Some(Self::Ge),
            _ => None,
        }
    }

    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Lt => "LT",
            Self::Eq => "EQ",
            Self::Le => "LE",
            Self::Gt => "GT",
            Self::Ne => "NE",
            Self::Ge => "GE",
        }
    }
}

/// Predicate boolean combiner encoded in bits `[46:45]` of `ISETP`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoolOp {
    And = 0,
    Or = 1,
    Xor = 2,
}

impl BoolOp {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::And),
            1 => Some(Self::Or),
            2 => Some(Self::Xor),
            _ => None,
        }
    }

    pub const fn suffix(self) -> &'static str {
        match self {
            Self::And => "AND",
            Self::Or => "OR",
            Self::Xor => "XOR",
        }
    }
}

/// `XMAD` accumulation/merge mode encoded in bits `[52:50]`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmadMode {
    /// Standard low 16×16 + 32-bit accumulate (`CLO`).
    Clo = 0,
    /// High-word accumulate (`CHI`).
    Chi = 1,
    /// Signed/SFU shift (`CSFU`).
    Csfu = 2,
    /// Carry-bit / carry-control (`CBCC`).
    Cbcc = 3,
    /// Merge half-words (`MRG`).
    Mrg = 4,
}
