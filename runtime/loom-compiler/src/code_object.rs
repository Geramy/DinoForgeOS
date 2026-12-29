//! LOOM v1 binary code object format, ISA target classification, CRC32/CRC32C,
//! and shared constants for DinoForgeOS GPU & NPU compilation.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Magic bytes for DinoForgeOS Loom v1 GPU/NPU Code Object binaries.
pub const LOOM_MAGIC: [u8; 4] = *b"LOOM";
pub const LOOM_VERSION: u32 = 1;

/// Well-known Loom GPU compute operation IDs (aligned with `runtime/loom-rt`).
pub const LOOM_OP_VEC_ADD_U32: u32 = 1;
pub const LOOM_OP_FILL_RGBA: u32 = 2;
pub const LOOM_OP_SAXPY_F32: u32 = 3;

/// Canonical WebRender-on-Loom shader operation IDs (`0x100..=0x10D`).
pub const LOOM_OP_WR_BRUSH_SOLID: u32 = 0x0100;
pub const LOOM_OP_WR_BRUSH_IMAGE: u32 = 0x0101;
pub const LOOM_OP_WR_BRUSH_LINEAR_GRADIENT: u32 = 0x0102;
pub const LOOM_OP_WR_BRUSH_BLEND: u32 = 0x0103;
pub const LOOM_OP_WR_BRUSH_MIX_BLEND: u32 = 0x0104;
pub const LOOM_OP_WR_BRUSH_OPACITY: u32 = 0x0105;
pub const LOOM_OP_WR_CS_BLUR: u32 = 0x0106;
pub const LOOM_OP_WR_CS_CLIP_RECTANGLE: u32 = 0x0107;
pub const LOOM_OP_WR_CS_CLIP_BOX_SHADOW: u32 = 0x0108;
pub const LOOM_OP_WR_CS_SCALE: u32 = 0x0109;
pub const LOOM_OP_WR_PS_TEXT_RUN: u32 = 0x010A;
pub const LOOM_OP_WR_PS_QUAD: u32 = 0x010B;
pub const LOOM_OP_WR_COMPOSITE: u32 = 0x010C;
pub const LOOM_OP_WR_COMPOSITE_TILE: u32 = 0x010D;

/// Payload encoding flags stored in `LoomCodeObjectHeader::flags`.
pub const LOOM_FLAG_PAYLOAD_ISA: u16 = 0x0001;
pub const LOOM_FLAG_PAYLOAD_HSACO: u16 = 0x0002;
pub const LOOM_FLAG_PAYLOAD_CDNA_ISA: u16 = 0x0004;
pub const LOOM_FLAG_PAYLOAD_AGX_CDM: u16 = 0x0008;
pub const LOOM_FLAG_PAYLOAD_ADRENO_A8XX: u16 = 0x0010;
pub const LOOM_FLAG_PAYLOAD_XDNA_AIE2P: u16 = 0x0020;
pub const LOOM_FLAG_PAYLOAD_APPLE_ANE: u16 = 0x0040;
pub const LOOM_FLAG_PAYLOAD_QCOM_HEXAGON: u16 = 0x0080;
pub const LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL: u16 = 0x0100;

/// Adreno 810/830 code object magic tags matching `drivers/accel/adreno810/src/code_object.rs`.
pub const ADRENO_A810_MAGIC: [u8; 4] = *b"A810";
pub const ADRENO_A830_MAGIC: [u8; 4] = *b"A830";
/// NPU binary envelope magic tags matching `drivers/accel/npu-universal/src/engine.rs`.
pub const NPU_MAGIC_AMD_XDNA: [u8; 4] = *b"XDNA";
pub const NPU_MAGIC_APPLE_ANE5: [u8; 4] = *b"ANE5";
pub const NPU_MAGIC_QCOM_MBN0: [u8; 4] = *b"MBN0";

/// Apple AGX CDM / USC shader magic matching `drivers/accel/apple-m5-gpu/src/isa.rs`.
pub const M5_SHADER_MAGIC: [u8; 4] = *b"AM5G";
pub const CDM_OP_COMPUTE_LAUNCH: u32 = 0x0000_0001;
pub const CDM_OP_STREAM_TERMINATE: u32 = 0x0000_0005;
pub const CDM_OP_BARRIER: u32 = 0x0000_0006;
pub const CDM_MODE_SIMD32_COHERENT: u32 = (1 << 0) | (1 << 4);
pub const M5_SIMDGROUP_WIDTH: u16 = 32;

/// Canonical supported GPU and NPU target ISAs and descriptions.
pub const SUPPORTED_TARGETS: &[(&str, &str)] = &[
    (
        "gfx1151",
        "AMD Radeon 8060S RDNA 3.5 (Ryzen AI Max+ PRO 395 / Strix Halo)",
    ),
    ("gfx1201", "AMD RDNA 4 discrete GPU"),
    ("gfx1100", "AMD RDNA 3 GPU"),
    ("gfx942", "AMD CDNA 3 Instinct MI300"),
    ("gfx950", "AMD CDNA 4 Instinct"),
    (
        "apple-m5-max-gpu",
        "Apple M5 Max AGX GPU (32/40-core + per-core Neural Accelerators)",
    ),
    (
        "adreno_810",
        "Qualcomm Adreno 810 (Snapdragon 7s Gen 3 / Motorola Edge 70 Fusion)",
    ),
    (
        "adreno_830",
        "Qualcomm Adreno 830 (Snapdragon 8 Elite / Samsung Galaxy S25 Ultra)",
    ),
    (
        "gm20b",
        "NVIDIA Tegra X1 Maxwell sm_53 (Nintendo Switch 1, 256 CUDA cores)",
    ),
    ("amd-xdna2", "AMD XDNA 2 AIE2P NPU (50 TOPS, Strix Halo)"),
    ("apple-ane", "Apple Silicon 16-core Neural Engine (M5 Max)"),
    (
        "qcom-hexagon-v79",
        "Qualcomm Hexagon v79 NPU (Snapdragon 8 Elite)",
    ),
    (
        "qcom-hexagon-v73",
        "Qualcomm Hexagon v73 NPU (Snapdragon 7s Gen 3)",
    ),
];

/// Built-in `.loom` DSL source for core DinoForgeOS GPU/NPU compute kernels (`vec_add`, `compositor_fill`).
pub const BUILTIN_CORE_LOOM_SRC: &str = r#"
module dinoforge.core_kernels;

@kernel(targets = ["gfx908", "gfx90a", "gfx942", "gfx950", "gfx1010", "gfx1030", "gfx1100", "gfx1151", "gfx1201", "apple-m5-max-gpu", "adreno_810", "adreno_830", "gm20b", "amd-xdna2", "apple-ane", "qcom-hexagon-v79"])
fn vec_add(a: global *const u32, b: global *const u32, out: global *mut u32, len: u32) {
    let tid = @loom.global_id_x();
    if tid < len {
        out[tid] = a[tid] + b[tid];
    }
}

@kernel(targets = ["gfx908", "gfx90a", "gfx942", "gfx950", "gfx1010", "gfx1030", "gfx1100", "gfx1151", "gfx1201", "apple-m5-max-gpu", "adreno_810", "adreno_830", "gm20b", "amd-xdna2", "apple-ane", "qcom-hexagon-v79"])
fn compositor_fill(fb: global *mut u32, stride_px: u32, width: u32, height: u32, rgba: u32) {
    let x = @loom.global_id_x();
    let y = @loom.global_id_y();
    if x < width && y < height {
        fb[y * stride_px + x] = rgba;
    }
}
"#;

/// Error returned by the `#![no_std]` Loom DSL parser, code generator, and binary verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomCompileError {
    pub message: String,
}

impl LoomCompileError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
        }
    }
}

impl fmt::Display for LoomCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl core::error::Error for LoomCompileError {}

/// Target GPU/NPU ISA architecture family used to select architecture-matched codegen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoomIsaFamily {
    AmdRdna,
    AmdCdna,
    AppleAgx,
    QualcommAdreno,
    NvidiaMaxwell,
    AmdXdna,
    AppleAne,
    QcomHexagon,
    Generic,
}

impl LoomIsaFamily {
    pub fn from_isa(target_isa: &str) -> Self {
        let low = target_isa.to_ascii_lowercase();
        if low.contains("ane") {
            Self::AppleAne
        } else if low.contains("xdna") || low.contains("aie2") {
            Self::AmdXdna
        } else if low.contains("hexagon") {
            Self::QcomHexagon
        } else if low == "gm20b"
            || low == "sm_53"
            || low == "sm53"
            || low == "tegra-gm20b"
            || low.contains("maxwell")
        {
            Self::NvidiaMaxwell
        } else if low.starts_with("adreno") {
            Self::QualcommAdreno
        } else if low.starts_with("apple-") || low.contains("agx") {
            Self::AppleAgx
        } else if low.starts_with("gfx9") {
            Self::AmdCdna
        } else if low.starts_with("gfx10") || low.starts_with("gfx11") || low.starts_with("gfx12") {
            Self::AmdRdna
        } else {
            Self::Generic
        }
    }
}

/// Output of `compile_loom_source()` for a single parsed `@kernel` function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledLoomKernel {
    pub name: String,
    pub op_id: u32,
    pub target_isa: String,
    pub isa_family: LoomIsaFamily,
    pub opencl_source: String,
    pub flags: u16,
    pub used_clang: bool,
    pub code_object: Vec<u8>,
}

/// Exact 64-byte `#[repr(C)]` header for DinoForgeOS Loom v1 GPU/NPU Code Object (`.loom`) binaries.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoomCodeObjectHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub target_isa: [u8; 16],
    pub op_id: u32,
    pub workgroup_x: u16,
    pub workgroup_y: u16,
    pub workgroup_z: u16,
    pub vgpr_count: u16,
    pub sgpr_count: u16,
    pub flags: u16,
    pub code_size: u32,
    pub crc32c: u32,
    pub reserved: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<LoomCodeObjectHeader>() == 64);

impl LoomCodeObjectHeader {
    pub fn to_le_bytes(&self) -> [u8; 64] {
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
        out[38..40].copy_from_slice(&self.flags.to_le_bytes());
        out[40..44].copy_from_slice(&self.code_size.to_le_bytes());
        out[44..48].copy_from_slice(&self.crc32c.to_le_bytes());
        out[48..64].copy_from_slice(&self.reserved);
        out
    }

    pub fn target_isa_str(&self) -> &str {
        let end = self
            .target_isa
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.target_isa.len());
        core::str::from_utf8(&self.target_isa[..end]).unwrap_or("")
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, LoomCompileError> {
        if bytes.len() < 64 {
            return Err(LoomCompileError::new(format!(
                "LOOM code object too small ({} < 64 bytes)",
                bytes.len()
            )));
        }
        let magic: [u8; 4] = bytes[0..4].try_into().unwrap();
        if magic != LOOM_MAGIC {
            return Err(LoomCompileError::new(format!(
                "invalid LOOM magic {:?}",
                magic
            )));
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if version != LOOM_VERSION {
            return Err(LoomCompileError::new(format!(
                "unsupported LOOM version {version}"
            )));
        }
        let target_isa: [u8; 16] = bytes[8..24].try_into().unwrap();
        let op_id = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
        let workgroup_x = u16::from_le_bytes(bytes[28..30].try_into().unwrap());
        let workgroup_y = u16::from_le_bytes(bytes[30..32].try_into().unwrap());
        let workgroup_z = u16::from_le_bytes(bytes[32..34].try_into().unwrap());
        let vgpr_count = u16::from_le_bytes(bytes[34..36].try_into().unwrap());
        let sgpr_count = u16::from_le_bytes(bytes[36..38].try_into().unwrap());
        let flags = u16::from_le_bytes(bytes[38..40].try_into().unwrap());
        let code_size = u32::from_le_bytes(bytes[40..44].try_into().unwrap());
        let crc32c = u32::from_le_bytes(bytes[44..48].try_into().unwrap());
        let reserved: [u8; 16] = bytes[48..64].try_into().unwrap();

        let end = 64usize
            .checked_add(code_size as usize)
            .ok_or_else(|| LoomCompileError::new("LOOM code_size overflow"))?;
        let payload = bytes.get(64..end).ok_or_else(|| {
            LoomCompileError::new(format!("LOOM code_size={code_size} exceeds buffer"))
        })?;
        let computed = crc32c_sw(payload);
        if computed != crc32c {
            return Err(LoomCompileError::new(format!(
                "LOOM payload CRC32C mismatch (header={crc32c:#010x}, computed={computed:#010x})"
            )));
        }

        Ok(Self {
            magic,
            version,
            target_isa,
            op_id,
            workgroup_x,
            workgroup_y,
            workgroup_z,
            vgpr_count,
            sgpr_count,
            flags,
            code_size,
            crc32c,
            reserved,
        })
    }
}

/// Packs a `LoomCodeObjectHeader` + shader payload into a complete `.loom` binary.
pub fn build_loom_code_object(
    target_isa: &str,
    op_id: u32,
    workgroup: (u16, u16, u16),
    vgpr_count: u16,
    sgpr_count: u16,
    flags: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut isa_buf = [0u8; 16];
    let isa_bytes = target_isa.as_bytes();
    let copy_len = isa_bytes.len().min(isa_buf.len() - 1);
    isa_buf[..copy_len].copy_from_slice(&isa_bytes[..copy_len]);

    let hdr = LoomCodeObjectHeader {
        magic: LOOM_MAGIC,
        version: LOOM_VERSION,
        target_isa: isa_buf,
        op_id,
        workgroup_x: workgroup.0,
        workgroup_y: workgroup.1,
        workgroup_z: workgroup.2,
        vgpr_count,
        sgpr_count,
        flags,
        code_size: payload.len() as u32,
        crc32c: crc32c_sw(payload),
        reserved: [0u8; 16],
    };

    let mut out = Vec::with_capacity(64 + payload.len());
    out.extend_from_slice(&hdr.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Standard IEEE 802.3 CRC32 (polynomial `0xEDB88320`) matching Linux `amdgpu`,
/// Adreno `A810`/`A830`, Maxwell `GM20`, and NPU binary headers.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    const POLY: u32 = 0xEDB8_8320;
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

/// Castagnoli CRC32C (polynomial `0x82F63B78`) matching `kernel_hal::crc32c_sw`.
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
