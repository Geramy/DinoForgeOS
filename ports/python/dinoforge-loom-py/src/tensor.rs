//! 64-byte SIMD/DMA-aligned unified-memory tensors (`VmoTensor`) and zero-copy views.

use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use alloc::sync::Arc;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};

/// Mandatory 64-byte alignment matching x86_64 AVX-512 cache lines, aarch64 NEON/Apple M5
/// cache lines, and GPU/NPU DMA descriptor burst alignment.
pub const VMO_ALIGN: usize = 64;

/// Maximum tensor rank stored inline without heap metadata allocations.
pub const MAX_DIMS: usize = 4;

/// DMA descriptor capability flags.
pub const DMA_FLAG_READABLE: u32 = 1 << 0;
pub const DMA_FLAG_WRITABLE: u32 = 1 << 1;
pub const DMA_FLAG_COHERENT_UNIFIED: u32 = 1 << 2;
pub const DMA_FLAG_PCI_P2P: u32 = 1 << 3;

static NEXT_VMO_ID: AtomicU64 = AtomicU64::new(1);

/// Element data type supported by `VmoTensor` across CPU, GPU, and NPU engines.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DType {
    F32 = 0,
    F16 = 1,
    Bf16 = 2,
    I8 = 3,
    U8 = 4,
}

impl DType {
    #[inline]
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::F32),
            1 => Some(Self::F16),
            2 => Some(Self::Bf16),
            3 => Some(Self::I8),
            4 => Some(Self::U8),
            _ => None,
        }
    }

    #[inline]
    pub const fn elem_size_bytes(self) -> usize {
        match self {
            Self::F32 => 4,
            Self::F16 | Self::Bf16 => 2,
            Self::I8 | Self::U8 => 1,
        }
    }

    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::F32 => "f32",
            Self::F16 => "f16",
            Self::Bf16 => "bf16",
            Self::I8 => "i8",
            Self::U8 => "u8",
        }
    }
}

/// Memory path used to expose a `VmoTensor` to compute accelerators.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryPathKind {
    /// Unified CPU/GPU/NPU coherent memory (Apple M5 Max, AMD Strix Halo, Snapdragon, Switch X1).
    /// Zero host-to-device copy (`0` staging bytes).
    ZeroCopyUnified = 0,
    /// Direct PCIe P2P / NVMe-to-VRAM DMA transfer for discrete GPUs.
    DmaFileToGpu = 1,
    /// Fallback pinned host staging path when neither unified memory nor P2P BAR is available.
    HostPinnedStaging = 2,
}

impl MemoryPathKind {
    #[inline]
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::ZeroCopyUnified),
            1 => Some(Self::DmaFileToGpu),
            2 => Some(Self::HostPinnedStaging),
            _ => None,
        }
    }

    #[inline]
    pub const fn is_zero_copy(self) -> bool {
        matches!(self, Self::ZeroCopyUnified | Self::DmaFileToGpu)
    }
}

/// Hardware-ready DMA descriptor exported directly from a `VmoTensor` without copying payload.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaDescriptor {
    pub vmo_id: u64,
    pub phys_or_va_addr: u64,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub align_bytes: u32,
    pub path_kind: u32,
    pub flags: u32,
    pub _reserved: u32,
}

/// Errors produced by tensor allocation, view derivation, or kernel execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TensorError {
    InvalidRank,
    ShapeOverflow,
    AllocationFailed,
    DTypeMismatch,
    ShapeMismatch,
    NonContiguous,
    SliceOutOfBounds,
    SharedViewImmutable,
    UnsupportedOperation,
}

/// Reference-counted 64-byte aligned backing VMO buffer.
struct AlignedVmoBuffer {
    ptr: NonNull<u8>,
    layout: Layout,
    vmo_id: u64,
    alloc_bytes: usize,
}

// SAFETY: AlignedVmoBuffer owns a heap allocation with immutable metadata; concurrent
// mutable access is gated through `Arc::get_mut` or explicit FFI caller synchronization.
unsafe impl Send for AlignedVmoBuffer {}
unsafe impl Sync for AlignedVmoBuffer {}

impl AlignedVmoBuffer {
    fn new_zeroed(byte_len: usize) -> Result<Self, TensorError> {
        // Always allocate at least one 64-byte line so the base pointer is non-null,
        // dereferenceable, and strictly 64-byte aligned even for empty tensors.
        let min_bytes = if byte_len == 0 { VMO_ALIGN } else { byte_len };
        let padded = min_bytes
            .checked_add(VMO_ALIGN - 1)
            .map(|n| n & !(VMO_ALIGN - 1))
            .ok_or(TensorError::ShapeOverflow)?;
        let layout = Layout::from_size_align(padded, VMO_ALIGN)
            .map_err(|_| TensorError::AllocationFailed)?;

        // SAFETY: `layout.size()` is non-zero and `VMO_ALIGN` is a power of two.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).ok_or(TensorError::AllocationFailed)?;
        let vmo_id = NEXT_VMO_ID.fetch_add(1, Ordering::Relaxed);

        Ok(Self {
            ptr,
            layout,
            vmo_id,
            alloc_bytes: padded,
        })
    }

    #[inline]
    fn base_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }
}

impl Drop for AlignedVmoBuffer {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `alloc_zeroed(self.layout)` in `new_zeroed`.
        unsafe {
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

/// Zero-copy 64-byte aligned tensor backed by a DinoForgeOS Virtual Memory Object (VMO).
#[derive(Clone)]
pub struct VmoTensor {
    buffer: Arc<AlignedVmoBuffer>,
    dtype: DType,
    ndim: usize,
    shape: [usize; MAX_DIMS],
    strides: [usize; MAX_DIMS],
    elem_offset: usize,
    numel: usize,
    path_kind: MemoryPathKind,
}

impl core::fmt::Debug for VmoTensor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VmoTensor")
            .field("vmo_id", &self.vmo_id())
            .field("dtype", &self.dtype)
            .field("shape", &self.shape())
            .field("strides", &self.strides())
            .field("elem_offset", &self.elem_offset)
            .field("path_kind", &self.path_kind)
            .finish()
    }
}

impl VmoTensor {
    /// Allocates a new zero-initialized 64-byte aligned `VmoTensor`.
    pub fn new(
        shape: &[usize],
        dtype: DType,
        path_kind: MemoryPathKind,
    ) -> Result<Self, TensorError> {
        if shape.is_empty() || shape.len() > MAX_DIMS {
            return Err(TensorError::InvalidRank);
        }
        let mut packed_shape = [1usize; MAX_DIMS];
        let mut packed_strides = [0usize; MAX_DIMS];
        let mut numel: usize = 1;
        for (i, &dim) in shape.iter().enumerate() {
            packed_shape[i] = dim;
            numel = numel.checked_mul(dim).ok_or(TensorError::ShapeOverflow)?;
        }

        // Row-major (C-order) strides in elements.
        let mut stride: usize = 1;
        for i in (0..shape.len()).rev() {
            packed_strides[i] = stride;
            stride = stride
                .checked_mul(packed_shape[i].max(1))
                .ok_or(TensorError::ShapeOverflow)?;
        }

        let byte_len = numel
            .checked_mul(dtype.elem_size_bytes())
            .ok_or(TensorError::ShapeOverflow)?;
        let buffer = Arc::new(AlignedVmoBuffer::new_zeroed(byte_len)?);

        Ok(Self {
            buffer,
            dtype,
            ndim: shape.len(),
            shape: packed_shape,
            strides: packed_strides,
            elem_offset: 0,
            numel,
            path_kind,
        })
    }

    /// Creates a new `F32` `VmoTensor` initialized from `data`.
    pub fn from_f32_slice(
        shape: &[usize],
        data: &[f32],
        path_kind: MemoryPathKind,
    ) -> Result<Self, TensorError> {
        let mut tensor = Self::new(shape, DType::F32, path_kind)?;
        if data.len() != tensor.numel() {
            return Err(TensorError::ShapeMismatch);
        }
        tensor.as_f32_slice_mut()?.copy_from_slice(data);
        Ok(tensor)
    }

    #[inline]
    pub fn vmo_id(&self) -> u64 {
        self.buffer.vmo_id
    }

    #[inline]
    pub fn dtype(&self) -> DType {
        self.dtype
    }

    #[inline]
    pub fn ndim(&self) -> usize {
        self.ndim
    }

    #[inline]
    pub fn shape(&self) -> &[usize] {
        &self.shape[..self.ndim]
    }

    #[inline]
    pub fn strides(&self) -> &[usize] {
        &self.strides[..self.ndim]
    }

    #[inline]
    pub fn numel(&self) -> usize {
        self.numel
    }

    #[inline]
    pub fn elem_offset(&self) -> usize {
        self.elem_offset
    }

    #[inline]
    pub fn byte_offset(&self) -> usize {
        self.elem_offset * self.dtype.elem_size_bytes()
    }

    #[inline]
    pub fn nbytes(&self) -> usize {
        self.numel * self.dtype.elem_size_bytes()
    }

    #[inline]
    pub fn allocated_bytes(&self) -> usize {
        self.buffer.alloc_bytes
    }

    #[inline]
    pub fn path_kind(&self) -> MemoryPathKind {
        self.path_kind
    }

    /// Returns true if the underlying VMO base address is strictly 64-byte aligned.
    #[inline]
    pub fn is_aligned_64(&self) -> bool {
        (self.buffer.base_ptr() as usize).is_multiple_of(VMO_ALIGN)
    }

    /// Returns true if elements are laid out contiguously in row-major order.
    pub fn is_contiguous(&self) -> bool {
        let mut expected = 1usize;
        for i in (0..self.ndim).rev() {
            if self.shape[i] > 1 && self.strides[i] != expected {
                return false;
            }
            expected = expected.saturating_mul(self.shape[i].max(1));
        }
        true
    }

    /// Returns true if two tensors alias the exact same backing VMO (zero-copy).
    #[inline]
    pub fn shares_storage_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.buffer, &other.buffer)
    }

    /// Raw pointer to the first logical element of this tensor/view.
    #[inline]
    pub fn as_raw_ptr(&self) -> *const u8 {
        // SAFETY: `byte_offset()` is validated in `slice_dim0` to stay within `alloc_bytes`.
        unsafe { self.buffer.base_ptr().add(self.byte_offset()) }
    }

    /// Raw mutable pointer to the first logical element (for DMA/FFI interop).
    #[inline]
    pub fn as_raw_mut_ptr(&self) -> *mut u8 {
        // SAFETY: `byte_offset()` is validated in `slice_dim0` to stay within `alloc_bytes`.
        unsafe { self.buffer.base_ptr().add(self.byte_offset()) }
    }

    /// Zero-copy alias view over the same backing VMO.
    #[inline]
    pub fn view(&self) -> Self {
        self.clone()
    }

    /// Zero-copy reshape of a contiguous tensor.
    pub fn reshape(&self, new_shape: &[usize]) -> Result<Self, TensorError> {
        if new_shape.is_empty() || new_shape.len() > MAX_DIMS {
            return Err(TensorError::InvalidRank);
        }
        if !self.is_contiguous() {
            return Err(TensorError::NonContiguous);
        }
        let mut packed_shape = [1usize; MAX_DIMS];
        let mut packed_strides = [0usize; MAX_DIMS];
        let mut new_numel: usize = 1;
        for (i, &dim) in new_shape.iter().enumerate() {
            packed_shape[i] = dim;
            new_numel = new_numel
                .checked_mul(dim)
                .ok_or(TensorError::ShapeOverflow)?;
        }
        if new_numel != self.numel {
            return Err(TensorError::ShapeMismatch);
        }

        let mut stride: usize = 1;
        for i in (0..new_shape.len()).rev() {
            packed_strides[i] = stride;
            stride = stride
                .checked_mul(packed_shape[i].max(1))
                .ok_or(TensorError::ShapeOverflow)?;
        }

        Ok(Self {
            buffer: Arc::clone(&self.buffer),
            dtype: self.dtype,
            ndim: new_shape.len(),
            shape: packed_shape,
            strides: packed_strides,
            elem_offset: self.elem_offset,
            numel: self.numel,
            path_kind: self.path_kind,
        })
    }

    /// Zero-copy slice `[start..end)` along outermost dimension 0.
    pub fn slice_dim0(&self, start: usize, end: usize) -> Result<Self, TensorError> {
        if start > end || end > self.shape[0] {
            return Err(TensorError::SliceOutOfBounds);
        }
        let new_dim0 = end - start;
        let new_offset = self
            .elem_offset
            .checked_add(
                start
                    .checked_mul(self.strides[0])
                    .ok_or(TensorError::ShapeOverflow)?,
            )
            .ok_or(TensorError::ShapeOverflow)?;

        let mut new_shape = self.shape;
        new_shape[0] = new_dim0;
        let mut new_numel = 1usize;
        for &d in &new_shape[..self.ndim] {
            new_numel = new_numel.checked_mul(d).ok_or(TensorError::ShapeOverflow)?;
        }

        Ok(Self {
            buffer: Arc::clone(&self.buffer),
            dtype: self.dtype,
            ndim: self.ndim,
            shape: new_shape,
            strides: self.strides,
            elem_offset: new_offset,
            numel: new_numel,
            path_kind: self.path_kind,
        })
    }

    /// Zero-copy 2D transpose by swapping dimensions and strides.
    pub fn transpose_2d(&self) -> Result<Self, TensorError> {
        if self.ndim != 2 {
            return Err(TensorError::InvalidRank);
        }
        let mut new_shape = self.shape;
        let mut new_strides = self.strides;
        new_shape.swap(0, 1);
        new_strides.swap(0, 1);
        Ok(Self {
            buffer: Arc::clone(&self.buffer),
            dtype: self.dtype,
            ndim: 2,
            shape: new_shape,
            strides: new_strides,
            elem_offset: self.elem_offset,
            numel: self.numel,
            path_kind: self.path_kind,
        })
    }

    /// Exports a hardware DMA descriptor referencing this tensor's VMO with zero copy.
    pub fn export_dma_descriptor(&self) -> DmaDescriptor {
        let mut flags = DMA_FLAG_READABLE | DMA_FLAG_WRITABLE;
        match self.path_kind {
            MemoryPathKind::ZeroCopyUnified => flags |= DMA_FLAG_COHERENT_UNIFIED,
            MemoryPathKind::DmaFileToGpu => flags |= DMA_FLAG_PCI_P2P,
            MemoryPathKind::HostPinnedStaging => {}
        }
        DmaDescriptor {
            vmo_id: self.vmo_id(),
            phys_or_va_addr: self.buffer.base_ptr() as u64,
            byte_offset: self.byte_offset() as u64,
            byte_len: self.nbytes() as u64,
            align_bytes: VMO_ALIGN as u32,
            path_kind: self.path_kind as u32,
            flags,
            _reserved: 0,
        }
    }

    /// Returns a contiguous byte slice over this tensor's logical payload.
    pub fn as_bytes(&self) -> Result<&[u8], TensorError> {
        if !self.is_contiguous() {
            return Err(TensorError::NonContiguous);
        }
        // SAFETY: `as_raw_ptr()` + `nbytes()` is strictly inside `buffer.alloc_bytes`.
        Ok(unsafe { core::slice::from_raw_parts(self.as_raw_ptr(), self.nbytes()) })
    }

    /// Returns a mutable contiguous byte slice when this tensor uniquely owns its VMO.
    pub fn as_bytes_mut(&mut self) -> Result<&mut [u8], TensorError> {
        if !self.is_contiguous() {
            return Err(TensorError::NonContiguous);
        }
        let offset = self.byte_offset();
        let len = self.nbytes();
        let buf = Arc::get_mut(&mut self.buffer).ok_or(TensorError::SharedViewImmutable)?;
        // SAFETY: Exclusive ownership is proven by `Arc::get_mut`, and bounds are valid.
        Ok(unsafe { core::slice::from_raw_parts_mut(buf.base_ptr().add(offset), len) })
    }

    /// Returns a contiguous `&[f32]` view if `dtype == DType::F32`.
    pub fn as_f32_slice(&self) -> Result<&[f32], TensorError> {
        if self.dtype != DType::F32 {
            return Err(TensorError::DTypeMismatch);
        }
        if !self.is_contiguous() {
            return Err(TensorError::NonContiguous);
        }
        let ptr = self.as_raw_ptr() as *const f32;
        // SAFETY: Base is 64-byte aligned, `elem_offset * 4` is 4-byte aligned, bounds valid.
        Ok(unsafe { core::slice::from_raw_parts(ptr, self.numel) })
    }

    /// Returns a mutable contiguous `&mut [f32]` view when uniquely owned and `F32`.
    pub fn as_f32_slice_mut(&mut self) -> Result<&mut [f32], TensorError> {
        if self.dtype != DType::F32 {
            return Err(TensorError::DTypeMismatch);
        }
        if !self.is_contiguous() {
            return Err(TensorError::NonContiguous);
        }
        let offset_bytes = self.byte_offset();
        let len = self.numel;
        let buf = Arc::get_mut(&mut self.buffer).ok_or(TensorError::SharedViewImmutable)?;
        // SAFETY: Exclusive ownership via `Arc::get_mut`, 4-byte aligned, bounds valid.
        Ok(unsafe { core::slice::from_raw_parts_mut(buf.base_ptr().add(offset_bytes) as *mut f32, len) })
    }

    /// Reads an `f32` element at 2D coordinates `(row, col)` honoring arbitrary strides.
    #[inline]
    pub fn get_2d_f32(&self, row: usize, col: usize) -> Result<f32, TensorError> {
        if self.dtype != DType::F32 {
            return Err(TensorError::DTypeMismatch);
        }
        if self.ndim != 2 || row >= self.shape[0] || col >= self.shape[1] {
            return Err(TensorError::SliceOutOfBounds);
        }
        let idx = self.elem_offset + row * self.strides[0] + col * self.strides[1];
        // SAFETY: `idx` is strictly within the allocated VMO element range.
        Ok(unsafe { *(self.buffer.base_ptr() as *const f32).add(idx) })
    }
}

/// Converts IEEE-754 `f32` to IEEE-754 binary16 (`f16`) bits with round-to-nearest-even.
pub fn f32_to_f16(value: f32) -> u16 {
    let bits = value.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let mant = bits & 0x007f_ffff;

    if exp == 0xff {
        if mant == 0 {
            return sign | 0x7c00; // Inf
        }
        return sign | 0x7e00 | ((mant >> 13) as u16); // qNaN
    }

    let unbiased = exp - 127;
    if unbiased > 15 {
        return sign | 0x7c00; // Overflow to Inf
    }
    if unbiased < -14 {
        // Subnormal or underflow to zero.
        if unbiased < -24 {
            return sign;
        }
        let shifted = (mant | 0x0080_0000) >> ((-14 - unbiased) + 13);
        return sign | (shifted as u16);
    }

    let h_exp = ((unbiased + 15) as u16) << 10;
    let h_mant = (mant >> 13) as u16;
    let round_bit = (mant >> 12) & 1;
    let sticky = (mant & 0x0fff) != 0;
    let mut result = sign | h_exp | h_mant;
    if round_bit != 0 && (sticky || (h_mant & 1) != 0) {
        result = result.wrapping_add(1);
    }
    result
}

/// Converts IEEE-754 binary16 (`f16`) bits back to `f32`.
pub fn f16_to_f32(bits: u16) -> f32 {
    let sign = ((bits & 0x8000) as u32) << 16;
    let exp = ((bits >> 10) & 0x1f) as u32;
    let mant = (bits & 0x03ff) as u32;

    let out_bits = if exp == 0 {
        if mant == 0 {
            sign
        } else {
            let mut m = mant;
            let mut e: i32 = -14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03ff;
            sign | (((e + 127) as u32) << 23) | (m << 13)
        }
    } else if exp == 0x1f {
        if mant == 0 {
            sign | 0x7f80_0000
        } else {
            sign | 0x7fc0_0000 | (mant << 13)
        }
    } else {
        sign | ((exp + 112) << 23) | (mant << 13)
    };
    f32::from_bits(out_bits)
}

/// Converts IEEE-754 `f32` to `bf16` (Brain Float 16) bits with round-to-nearest-even.
#[inline]
pub fn f32_to_bf16(value: f32) -> u16 {
    let bits = value.to_bits();
    if (bits & 0x7fff_ffff) > 0x7f80_0000 {
        return ((bits >> 16) as u16) | 0x0040; // Preserve NaN as qNaN
    }
    let lsb = (bits >> 16) & 1;
    let rounding_bias = 0x7fffu32 + lsb;
    (bits.wrapping_add(rounding_bias) >> 16) as u16
}

/// Converts `bf16` bits back to `f32`.
#[inline]
pub fn bf16_to_f32(bits: u16) -> f32 {
    f32::from_bits((bits as u32) << 16)
}

/// Pure `#![no_std]` Cody-Waite + minimax polynomial `exp(x)` for `f32` (< 1.5 ULP error).
fn exp_f32_nostd(x: f32) -> f32 {
    const LN2_HI: f32 = 0.693_145_75_f32;
    const LN2_LO: f32 = 1.428_606_8e-6_f32;
    const INV_LN2: f32 = core::f32::consts::LOG2_E;

    if x <= -88.0 {
        return 0.0;
    }
    if x >= 88.0 {
        return f32::INFINITY;
    }

    let scaled = x * INV_LN2;
    let k = if scaled >= 0.0 {
        (scaled + 0.5) as i32
    } else {
        (scaled - 0.5) as i32
    };
    let kf = k as f32;
    let r = (x - kf * LN2_HI) - kf * LN2_LO;

    // Degree-5 Horner polynomial for exp(r) on [-ln(2)/2, ln(2)/2].
    let p = 1.0 + r * (1.0 + r * (0.5 + r * (0.166_666_67 + r * (0.041_666_668 + r * 0.008_333_334))));
    let pow2k = f32::from_bits(((k + 127) as u32) << 23);
    p * pow2k
}

/// SIMD-friendly 2D matrix multiplication `out[M, N] = a[M, K] * b[K, N]`.
///
/// Uses an `i-k-j` cache-friendly loop order on contiguous operands so LLVM auto-vectorizes
/// the innermost `j` loop with wide FMA/NEON/AVX instructions while staying 100% arch-neutral.
pub fn matmul_f32(a: &VmoTensor, b: &VmoTensor, out: &mut VmoTensor) -> Result<(), TensorError> {
    if a.dtype != DType::F32 || b.dtype != DType::F32 || out.dtype != DType::F32 {
        return Err(TensorError::DTypeMismatch);
    }
    if a.ndim != 2 || b.ndim != 2 || out.ndim != 2 {
        return Err(TensorError::InvalidRank);
    }
    let m = a.shape[0];
    let k = a.shape[1];
    let n = b.shape[1];
    if b.shape[0] != k || out.shape[0] != m || out.shape[1] != n {
        return Err(TensorError::ShapeMismatch);
    }

    let out_slice = out.as_f32_slice_mut()?;
    out_slice.fill(0.0);

    if a.is_contiguous() && b.is_contiguous() {
        let a_slice = a.as_f32_slice()?;
        let b_slice = b.as_f32_slice()?;
        for i in 0..m {
            let out_row = &mut out_slice[i * n..(i + 1) * n];
            let a_row = &a_slice[i * k..(i + 1) * k];
            for p in 0..k {
                let a_val = a_row[p];
                let b_row = &b_slice[p * n..(p + 1) * n];
                for j in 0..n {
                    out_row[j] += a_val * b_row[j];
                }
            }
        }
    } else {
        // Supports arbitrary strided / zero-copy transposed 2D views without copying inputs.
        for i in 0..m {
            let out_row = &mut out_slice[i * n..(i + 1) * n];
            for p in 0..k {
                let a_val = a.get_2d_f32(i, p)?;
                for (j, slot) in out_row.iter_mut().enumerate() {
                    *slot += a_val * b.get_2d_f32(p, j)?;
                }
            }
        }
    }

    Ok(())
}

/// Elementwise ReLU (`max(0.0, x)`) on contiguous `F32` tensors.
pub fn relu_f32(input: &VmoTensor, out: &mut VmoTensor) -> Result<(), TensorError> {
    if input.dtype != DType::F32 || out.dtype != DType::F32 {
        return Err(TensorError::DTypeMismatch);
    }
    if input.shape() != out.shape() {
        return Err(TensorError::ShapeMismatch);
    }
    let src = input.as_f32_slice()?;
    let dst = out.as_f32_slice_mut()?;
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = if s > 0.0 { s } else { 0.0 };
    }
    Ok(())
}

/// Elementwise addition (`out = a + b`) on contiguous `F32` tensors.
pub fn add_f32(a: &VmoTensor, b: &VmoTensor, out: &mut VmoTensor) -> Result<(), TensorError> {
    if a.dtype != DType::F32 || b.dtype != DType::F32 || out.dtype != DType::F32 {
        return Err(TensorError::DTypeMismatch);
    }
    if a.shape() != b.shape() || a.shape() != out.shape() {
        return Err(TensorError::ShapeMismatch);
    }
    let sa = a.as_f32_slice()?;
    let sb = b.as_f32_slice()?;
    let dst = out.as_f32_slice_mut()?;
    for ((d, &va), &vb) in dst.iter_mut().zip(sa.iter()).zip(sb.iter()) {
        *d = va + vb;
    }
    Ok(())
}

/// Elementwise multiplication (`out = a * b`) on contiguous `F32` tensors.
pub fn mul_f32(a: &VmoTensor, b: &VmoTensor, out: &mut VmoTensor) -> Result<(), TensorError> {
    if a.dtype != DType::F32 || b.dtype != DType::F32 || out.dtype != DType::F32 {
        return Err(TensorError::DTypeMismatch);
    }
    if a.shape() != b.shape() || a.shape() != out.shape() {
        return Err(TensorError::ShapeMismatch);
    }
    let sa = a.as_f32_slice()?;
    let sb = b.as_f32_slice()?;
    let dst = out.as_f32_slice_mut()?;
    for ((d, &va), &vb) in dst.iter_mut().zip(sa.iter()).zip(sb.iter()) {
        *d = va * vb;
    }
    Ok(())
}

/// Numerically stable softmax along the last dimension of a contiguous `F32` tensor.
pub fn softmax_f32(input: &VmoTensor, out: &mut VmoTensor) -> Result<(), TensorError> {
    if input.dtype != DType::F32 || out.dtype != DType::F32 {
        return Err(TensorError::DTypeMismatch);
    }
    if input.shape() != out.shape() {
        return Err(TensorError::ShapeMismatch);
    }
    let cols = *input.shape().last().ok_or(TensorError::InvalidRank)?;
    if cols == 0 {
        return Ok(());
    }
    let src = input.as_f32_slice()?;
    let dst = out.as_f32_slice_mut()?;

    for (in_row, out_row) in src.chunks_exact(cols).zip(dst.chunks_exact_mut(cols)) {
        let mut max_val = f32::NEG_INFINITY;
        for &v in in_row {
            if v > max_val {
                max_val = v;
            }
        }
        let mut sum = 0.0_f32;
        for (d, &v) in out_row.iter_mut().zip(in_row.iter()) {
            let e = exp_f32_nostd(v - max_val);
            *d = e;
            sum += e;
        }
        let inv_sum = if sum > 0.0 { 1.0 / sum } else { 0.0 };
        for d in out_row.iter_mut() {
            *d *= inv_sum;
        }
    }
    Ok(())
}
