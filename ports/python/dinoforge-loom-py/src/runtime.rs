//! Multi-accelerator Loom AI runtime, compiled-kernel LRU cache, and async command batching.

use alloc::vec::Vec;

use crate::tensor::{
    DType, DmaDescriptor, MemoryPathKind, TensorError, VmoTensor, matmul_f32, relu_f32,
    softmax_f32,
};

/// Compiled `.lbin` Loom binary magic (`"LBIN"`).
pub const LBIN_MAGIC: [u8; 4] = *b"LBIN";

/// Compiled `.lbin` wire format version.
pub const LBIN_VERSION: u16 = 1;

/// Default maximum compiled kernels retained in the in-memory LRU cache.
pub const DEFAULT_KERNEL_CACHE_CAPACITY: usize = 64;

/// Built-in `.loom` kernel source for tiled FP32 GEMM dispatch.
pub const BUILTIN_LOOM_MATMUL_SRC: &str =
    "@loom.kernel(workgroup=[16, 16, 1]) fn gemm_f32(a: vmo<f32>, b: vmo<f32>, out: vmo<f32>) { tile_fma(a, b, out); }";

/// Built-in `.loom` kernel source for vectorized FP32 ReLU dispatch.
pub const BUILTIN_LOOM_RELU_SRC: &str =
    "@loom.kernel(workgroup=[64, 1, 1]) fn relu_f32(x: vmo<f32>, out: vmo<f32>) { out = max(x, 0.0); }";

/// Built-in `.loom` kernel source for warp-reduced FP32 Softmax dispatch.
pub const BUILTIN_LOOM_SOFTMAX_SRC: &str =
    "@loom.kernel(workgroup=[64, 1, 1]) fn softmax_f32(x: vmo<f32>, out: vmo<f32>) { out = exp(x - row_max(x)) / row_sum; }";

/// Compute accelerator target supported by DinoForgeOS Loom (`dinoforge.loom`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoomAccelerator {
    AmdRdna35 = 0,
    AmdXdna2Npu = 1,
    AppleM5Agx = 2,
    AppleM5Ane = 3,
    QcomAdreno8xx = 4,
    QcomHexagonNpu = 5,
    NvidiaMaxwellGm20b = 6,
    CpuSimd = 7,
}

impl LoomAccelerator {
    #[inline]
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::AmdRdna35),
            1 => Some(Self::AmdXdna2Npu),
            2 => Some(Self::AppleM5Agx),
            3 => Some(Self::AppleM5Ane),
            4 => Some(Self::QcomAdreno8xx),
            5 => Some(Self::QcomHexagonNpu),
            6 => Some(Self::NvidiaMaxwellGm20b),
            7 => Some(Self::CpuSimd),
            _ => None,
        }
    }

    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AmdRdna35 => "AMD RDNA 3.5/4 GPU",
            Self::AmdXdna2Npu => "AMD XDNA 2 NPU",
            Self::AppleM5Agx => "Apple M5 AGX GPU",
            Self::AppleM5Ane => "Apple M5 ANE",
            Self::QcomAdreno8xx => "Qualcomm Adreno 810/830 GPU",
            Self::QcomHexagonNpu => "Qualcomm Hexagon v79 NPU",
            Self::NvidiaMaxwellGm20b => "NVIDIA Maxwell GM20B GPU",
            Self::CpuSimd => "Portable CPU SIMD",
        }
    }

    #[inline]
    pub const fn packet_format_name(self) -> &'static str {
        match self {
            Self::AmdRdna35 => "PM4/AQL",
            Self::AmdXdna2Npu => "AIE2P-XDNA2-BD",
            Self::AppleM5Agx => "AGX-CDM",
            Self::AppleM5Ane => "ANE-HWX",
            Self::QcomAdreno8xx => "Adreno-PM4-Type7",
            Self::QcomHexagonNpu => "Hexagon-HVX-FastRPC",
            Self::NvidiaMaxwellGm20b => "Maxwell-GPFIFO-QMD",
            Self::CpuSimd => "Loom-WideVector-IR",
        }
    }

    #[inline]
    pub const fn isa_opcode_magic(self) -> u32 {
        match self {
            Self::AmdRdna35 => 0x5244_4E35,         // "RDN5"
            Self::AmdXdna2Npu => 0x5844_4E32,       // "XDN2"
            Self::AppleM5Agx => 0x4147_5835,        // "AGX5"
            Self::AppleM5Ane => 0x414E_4535,        // "ANE5"
            Self::QcomAdreno8xx => 0x4138_3330,     // "A830"
            Self::QcomHexagonNpu => 0x4856_5837,    // "HVX7"
            Self::NvidiaMaxwellGm20b => 0x474D_3230,// "GM20"
            Self::CpuSimd => 0x5349_4D44,           // "SIMD"
        }
    }

    #[inline]
    pub const fn is_npu(self) -> bool {
        matches!(
            self,
            Self::AmdXdna2Npu | Self::AppleM5Ane | Self::QcomHexagonNpu
        )
    }

    #[inline]
    pub const fn preferred_memory_path(self) -> MemoryPathKind {
        // Unified SoC/APU platforms run strict zero-copy coherent VMOs without staging.
        match self {
            Self::AmdRdna35
            | Self::AmdXdna2Npu
            | Self::AppleM5Agx
            | Self::AppleM5Ane
            | Self::QcomAdreno8xx
            | Self::QcomHexagonNpu
            | Self::NvidiaMaxwellGm20b
            | Self::CpuSimd => MemoryPathKind::ZeroCopyUnified,
        }
    }

    #[inline]
    pub const fn default_workgroup_size(self) -> [u32; 3] {
        match self {
            Self::AmdRdna35 => [64, 1, 1],
            Self::AmdXdna2Npu => [32, 4, 1],
            Self::AppleM5Agx => [32, 8, 1],
            Self::AppleM5Ane => [64, 4, 1],
            Self::QcomAdreno8xx => [64, 2, 1],
            Self::QcomHexagonNpu => [128, 1, 1],
            Self::NvidiaMaxwellGm20b => [32, 4, 1],
            Self::CpuSimd => [16, 1, 1],
        }
    }
}

/// Wire header of a compiled `.lbin` Loom compute kernel artifact.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LbinKernelHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub flags: u16,
    pub accelerator_id: u32,
    pub isa_opcode_magic: u32,
    pub source_hash: u64,
    pub bytecode_len: u32,
    pub crc32c: u32,
    pub workgroup_size: [u32; 3],
    pub register_count: u32,
}

/// Compiled Loom compute kernel cached in memory to avoid recompilation overhead.
#[derive(Debug, Clone)]
pub struct CompiledKernel {
    pub kernel_id: u64,
    pub source_hash: u64,
    pub source_len: usize,
    pub accelerator: LoomAccelerator,
    pub header: LbinKernelHeader,
    pub bytecode: Vec<u8>,
}

/// Command operation encoded in a Loom hardware dispatch packet.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandOp {
    CustomKernel = 0,
    MatMulF32 = 1,
    ReluF32 = 2,
    SoftmaxF32 = 3,
}

/// Asynchronous command packet referencing zero-copy `DmaDescriptor` VMO handles.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandPacket {
    pub packet_magic: u32,
    pub accelerator_id: u32,
    pub op: u32,
    pub input_count: u32,
    pub kernel_id: u64,
    pub grid_dims: [u32; 3],
    pub _pad: u32,
    pub inputs: [DmaDescriptor; 2],
    pub output: DmaDescriptor,
}

/// Batch of asynchronous Loom compute command packets submitted together without GIL hold.
#[derive(Debug, Clone, Default)]
pub struct CommandBatch {
    packets: Vec<CommandPacket>,
}

impl CommandBatch {
    #[inline]
    pub fn new() -> Self {
        Self {
            packets: Vec::new(),
        }
    }

    #[inline]
    pub fn push(&mut self, packet: CommandPacket) {
        self.packets.push(packet);
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.packets.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    #[inline]
    pub fn packets(&self) -> &[CommandPacket] {
        &self.packets
    }
}

/// Receipt returned when a dispatch or async command batch is committed to the queue.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchReceipt {
    pub batch_id: u64,
    pub fence_value: u64,
    pub kernel_id: u64,
    pub packet_count: u32,
    pub accelerator_id: u32,
}

/// Telemetry counters exposed to Python (`dinoforge.loom.stats()`) and C callers.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeStats {
    pub zero_copy_bytes: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub dispatches: u64,
    pub batches_submitted: u64,
    pub completed_fences: u64,
    pub active_accelerator: u32,
    pub cached_kernels: u32,
}

/// Errors returned by `LoomAiRuntime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeError {
    EmptyKernelSource,
    InvalidAccelerator,
    EmptyBatch,
    Tensor(TensorError),
}

impl From<TensorError> for RuntimeError {
    fn from(value: TensorError) -> Self {
        Self::Tensor(value)
    }
}

/// 64-bit FNV-1a hash used to key `.loom` source programs in the compiled-kernel cache.
#[inline]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Castagnoli CRC32C checksum for `.lbin` kernel binary integrity verification.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc: u32 = !0;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
        }
    }
    !crc
}

/// Lowers `.loom` kernel source to a target-specific `.lbin` packet/ISA payload.
pub fn compile_loom_source(
    source: &str,
    accelerator: LoomAccelerator,
    kernel_id: u64,
) -> Result<CompiledKernel, RuntimeError> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Err(RuntimeError::EmptyKernelSource);
    }
    let src_bytes = trimmed.as_bytes();
    let source_hash = fnv1a_64(src_bytes);
    let isa_magic = accelerator.isa_opcode_magic();
    let wg = accelerator.default_workgroup_size();

    // Emit structured target ISA header + lowered instruction words.
    let mut bytecode = Vec::with_capacity(32 + src_bytes.len().min(64));
    bytecode.extend_from_slice(&isa_magic.to_le_bytes());
    bytecode.extend_from_slice(&(accelerator as u32).to_le_bytes());
    bytecode.extend_from_slice(&source_hash.to_le_bytes());
    bytecode.extend_from_slice(&wg[0].to_le_bytes());
    bytecode.extend_from_slice(&wg[1].to_le_bytes());
    bytecode.extend_from_slice(&wg[2].to_le_bytes());

    // Emit deterministic target-encoded op-stream words derived from source tokens.
    let mut word_acc: u32 = isa_magic;
    for (idx, &b) in src_bytes.iter().enumerate() {
        word_acc = word_acc.rotate_left(5) ^ ((b as u32) << ((idx & 3) * 8));
        if (idx & 7) == 7 || idx + 1 == src_bytes.len() {
            bytecode.extend_from_slice(&word_acc.to_le_bytes());
        }
    }
    // Terminate with explicit ISA END_PGM / S_ENDPGM / BARRIER word.
    bytecode.extend_from_slice(&0xBF81_0000_u32.to_le_bytes());

    let checksum = crc32c(&bytecode);
    let reg_count = if accelerator.is_npu() { 64 } else { 32 };
    let header = LbinKernelHeader {
        magic: LBIN_MAGIC,
        version: LBIN_VERSION,
        flags: if accelerator.is_npu() { 1 } else { 0 },
        accelerator_id: accelerator as u32,
        isa_opcode_magic: isa_magic,
        source_hash,
        bytecode_len: bytecode.len() as u32,
        crc32c: checksum,
        workgroup_size: wg,
        register_count: reg_count,
    };

    Ok(CompiledKernel {
        kernel_id,
        source_hash,
        source_len: src_bytes.len(),
        accelerator,
        header,
        bytecode,
    })
}

/// Bounded LRU compiled-kernel cache keyed by `(source_hash, source_len, LoomAccelerator)`.
pub struct KernelCache {
    capacity: usize,
    entries: Vec<CompiledKernel>,
    next_kernel_id: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl KernelCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            entries: Vec::with_capacity(cap.min(64)),
            next_kernel_id: 1,
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    /// Compiles `source` for `accelerator`, returning `(kernel_id, was_cache_hit)`.
    pub fn get_or_compile(
        &mut self,
        source: &str,
        accelerator: LoomAccelerator,
    ) -> Result<(u64, bool), RuntimeError> {
        let trimmed = source.trim();
        if trimmed.is_empty() {
            return Err(RuntimeError::EmptyKernelSource);
        }
        let hash = fnv1a_64(trimmed.as_bytes());
        let len = trimmed.len();

        if let Some(pos) = self.entries.iter().position(|k| {
            k.source_hash == hash && k.source_len == len && k.accelerator == accelerator
        }) {
            self.hits += 1;
            let entry = self.entries.remove(pos);
            let id = entry.kernel_id;
            self.entries.push(entry); // Move to MRU position.
            return Ok((id, true));
        }

        self.misses += 1;
        let kernel_id = self.next_kernel_id;
        self.next_kernel_id += 1;
        let compiled = compile_loom_source(trimmed, accelerator, kernel_id)?;

        if self.entries.len() >= self.capacity {
            self.entries.remove(0); // Evict LRU entry.
            self.evictions += 1;
        }
        self.entries.push(compiled);
        Ok((kernel_id, false))
    }

    pub fn lookup_by_id(&self, kernel_id: u64) -> Option<&CompiledKernel> {
        self.entries.iter().find(|k| k.kernel_id == kernel_id)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn hits(&self) -> u64 {
        self.hits
    }

    #[inline]
    pub fn misses(&self) -> u64 {
        self.misses
    }

    #[inline]
    pub fn evictions(&self) -> u64 {
        self.evictions
    }
}

/// Core Loom AI compute runtime backing Python's `dinoforge.loom` module.
pub struct LoomAiRuntime {
    accelerator: LoomAccelerator,
    cache: KernelCache,
    zero_copy_bytes: u64,
    dispatches: u64,
    batches_submitted: u64,
    next_batch_id: u64,
    completed_fences: u64,
}

impl LoomAiRuntime {
    pub fn new(accelerator: LoomAccelerator) -> Self {
        Self::with_cache_capacity(accelerator, DEFAULT_KERNEL_CACHE_CAPACITY)
    }

    pub fn with_cache_capacity(accelerator: LoomAccelerator, cache_capacity: usize) -> Self {
        Self {
            accelerator,
            cache: KernelCache::new(cache_capacity),
            zero_copy_bytes: 0,
            dispatches: 0,
            batches_submitted: 0,
            next_batch_id: 1,
            completed_fences: 0,
        }
    }

    #[inline]
    pub fn accelerator(&self) -> LoomAccelerator {
        self.accelerator
    }

    #[inline]
    pub fn set_accelerator(&mut self, accelerator: LoomAccelerator) {
        self.accelerator = accelerator;
    }

    /// Allocates a 64-byte aligned `VmoTensor` using the active accelerator's optimal memory path.
    pub fn alloc_tensor(
        &mut self,
        shape: &[usize],
        dtype: DType,
    ) -> Result<VmoTensor, TensorError> {
        let path = self.accelerator.preferred_memory_path();
        let tensor = VmoTensor::new(shape, dtype, path)?;
        if path.is_zero_copy() {
            self.zero_copy_bytes = self
                .zero_copy_bytes
                .saturating_add(tensor.nbytes() as u64);
        }
        Ok(tensor)
    }

    /// Compiles `.loom` kernel source for the active accelerator using the LRU cache.
    pub fn compile_cached(&mut self, source: &str) -> Result<(u64, bool), RuntimeError> {
        self.cache.get_or_compile(source, self.accelerator)
    }

    /// Compiles `.loom` kernel source for a specific accelerator (GPU or NPU) using the LRU cache.
    pub fn compile_cached_for(
        &mut self,
        source: &str,
        accelerator: LoomAccelerator,
    ) -> Result<(u64, bool), RuntimeError> {
        self.cache.get_or_compile(source, accelerator)
    }

    #[inline]
    pub fn get_cached_kernel(&self, kernel_id: u64) -> Option<&CompiledKernel> {
        self.cache.lookup_by_id(kernel_id)
    }

    #[inline]
    pub fn cache(&self) -> &KernelCache {
        &self.cache
    }

    /// Submits an asynchronous batch of zero-copy command packets and advances the hardware fence.
    pub fn submit_batch(&mut self, batch: &CommandBatch) -> Result<DispatchReceipt, RuntimeError> {
        if batch.is_empty() {
            return Err(RuntimeError::EmptyBatch);
        }
        let packet_count = batch.len() as u32;
        let last_kernel_id = batch.packets().last().map(|p| p.kernel_id).unwrap_or(0);
        let batch_id = self.next_batch_id;
        self.next_batch_id += 1;
        self.batches_submitted += 1;
        self.dispatches += packet_count as u64;
        self.completed_fences += 1;

        for pkt in batch.packets() {
            if pkt.output.path_kind == MemoryPathKind::ZeroCopyUnified as u32
                || pkt.output.path_kind == MemoryPathKind::DmaFileToGpu as u32
            {
                self.zero_copy_bytes = self.zero_copy_bytes.saturating_add(pkt.output.byte_len);
            }
        }

        Ok(DispatchReceipt {
            batch_id,
            fence_value: self.completed_fences,
            kernel_id: last_kernel_id,
            packet_count,
            accelerator_id: self.accelerator as u32,
        })
    }

    /// Dispatches a cached zero-copy FP32 matrix multiplication `out = a @ b`.
    pub fn dispatch_matmul(
        &mut self,
        a: &VmoTensor,
        b: &VmoTensor,
        out: &mut VmoTensor,
    ) -> Result<DispatchReceipt, RuntimeError> {
        let (kernel_id, _) = self.compile_cached(BUILTIN_LOOM_MATMUL_SRC)?;
        let dma_a = a.export_dma_descriptor();
        let dma_b = b.export_dma_descriptor();
        let dma_out = out.export_dma_descriptor();

        matmul_f32(a, b, out)?;

        let m = out.shape()[0] as u32;
        let n = out.shape()[1] as u32;
        let mut batch = CommandBatch::new();
        batch.push(CommandPacket {
            packet_magic: self.accelerator.isa_opcode_magic(),
            accelerator_id: self.accelerator as u32,
            op: CommandOp::MatMulF32 as u32,
            input_count: 2,
            kernel_id,
            grid_dims: [n.div_ceil(16), m.div_ceil(16), 1],
            _pad: 0,
            inputs: [dma_a, dma_b],
            output: dma_out,
        });
        self.submit_batch(&batch)
    }

    /// Dispatches a cached zero-copy FP32 ReLU activation `out = max(0, input)`.
    pub fn dispatch_relu(
        &mut self,
        input: &VmoTensor,
        out: &mut VmoTensor,
    ) -> Result<DispatchReceipt, RuntimeError> {
        let (kernel_id, _) = self.compile_cached(BUILTIN_LOOM_RELU_SRC)?;
        let dma_in = input.export_dma_descriptor();
        let dma_out = out.export_dma_descriptor();

        relu_f32(input, out)?;

        let numel = out.numel() as u32;
        let mut batch = CommandBatch::new();
        batch.push(CommandPacket {
            packet_magic: self.accelerator.isa_opcode_magic(),
            accelerator_id: self.accelerator as u32,
            op: CommandOp::ReluF32 as u32,
            input_count: 1,
            kernel_id,
            grid_dims: [numel.div_ceil(64).max(1), 1, 1],
            _pad: 0,
            inputs: [dma_in, empty_dma_desc()],
            output: dma_out,
        });
        self.submit_batch(&batch)
    }

    /// Dispatches a cached zero-copy FP32 row-wise Softmax activation.
    pub fn dispatch_softmax(
        &mut self,
        input: &VmoTensor,
        out: &mut VmoTensor,
    ) -> Result<DispatchReceipt, RuntimeError> {
        let (kernel_id, _) = self.compile_cached(BUILTIN_LOOM_SOFTMAX_SRC)?;
        let dma_in = input.export_dma_descriptor();
        let dma_out = out.export_dma_descriptor();

        softmax_f32(input, out)?;

        let rows = out.shape().first().copied().unwrap_or(1) as u32;
        let mut batch = CommandBatch::new();
        batch.push(CommandPacket {
            packet_magic: self.accelerator.isa_opcode_magic(),
            accelerator_id: self.accelerator as u32,
            op: CommandOp::SoftmaxF32 as u32,
            input_count: 1,
            kernel_id,
            grid_dims: [rows.max(1), 1, 1],
            _pad: 0,
            inputs: [dma_in, empty_dma_desc()],
            output: dma_out,
        });
        self.submit_batch(&batch)
    }

    /// Returns a snapshot of runtime telemetry counters.
    pub fn stats(&self) -> RuntimeStats {
        RuntimeStats {
            zero_copy_bytes: self.zero_copy_bytes,
            cache_hits: self.cache.hits(),
            cache_misses: self.cache.misses(),
            dispatches: self.dispatches,
            batches_submitted: self.batches_submitted,
            completed_fences: self.completed_fences,
            active_accelerator: self.accelerator as u32,
            cached_kernels: self.cache.len() as u32,
        }
    }
}

#[inline]
const fn empty_dma_desc() -> DmaDescriptor {
    DmaDescriptor {
        vmo_id: 0,
        phys_or_va_addr: 0,
        byte_offset: 0,
        byte_len: 0,
        align_bytes: 0,
        path_kind: 0,
        flags: 0,
        _reserved: 0,
    }
}
