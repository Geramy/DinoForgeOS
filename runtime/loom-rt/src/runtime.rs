use core::ops::Deref;
use core::sync::atomic::{Ordering, fence};
use runtime_abi::syscall::{AccelDesc, Errno};
use runtime_syslib::{File, Vmo, accel};

use crate::artifact::{LoomCodeHeader, MAX_LOOM_CODE_SIZE, crc32c_sw};

/// HSA AQL packet type constants (`hsa_packet_type_t`).
pub const HSA_PACKET_TYPE_INVALID: u16 = 1;
pub const HSA_PACKET_TYPE_KERNEL_DISPATCH: u16 = 2;
pub const HSA_PACKET_TYPE_BARRIER_AND: u16 = 3;
/// HSA AQL barrier bit in `HsaAqlDispatchPacket::header` (bit 8).
pub const HSA_PACKET_BARRIER_BIT: u16 = 1 << 8;

/// Exact 64-byte HSA/ROCm AQL Kernel Dispatch Packet (`hsa_kernel_dispatch_packet_t`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsaAqlDispatchPacket {
    pub header: u16,
    pub setup: u16,
    pub workgroup_size_x: u16,
    pub workgroup_size_y: u16,
    pub workgroup_size_z: u16,
    pub reserved0: u16,
    pub grid_size_x: u32,
    pub grid_size_y: u32,
    pub grid_size_z: u32,
    pub private_segment_size: u32,
    pub group_segment_size: u32,
    pub kernel_object: u64,
    pub kernarg_address: u64,
    pub reserved2: u64,
    pub completion_signal: u64,
}

/// Backwards-compatible alias for `HsaAqlDispatchPacket`.
pub type AqlDispatchPacket = HsaAqlDispatchPacket;

impl HsaAqlDispatchPacket {
    /// Builds a 1D HSA AQL kernel dispatch packet.
    pub const fn new_1d(
        kernel_object: u64,
        kernarg_address: u64,
        grid_size_x: u32,
        workgroup_size_x: u16,
        completion_signal: u64,
    ) -> Self {
        Self {
            header: HSA_PACKET_TYPE_KERNEL_DISPATCH,
            setup: 1,
            workgroup_size_x,
            workgroup_size_y: 1,
            workgroup_size_z: 1,
            reserved0: 0,
            grid_size_x,
            grid_size_y: 1,
            grid_size_z: 1,
            private_segment_size: 0,
            group_segment_size: 0,
            kernel_object,
            kernarg_address,
            reserved2: 0,
            completion_signal,
        }
    }

    /// Builds a 2D HSA AQL kernel dispatch packet.
    pub const fn new_2d(
        kernel_object: u64,
        kernarg_address: u64,
        grid_size_x: u32,
        grid_size_y: u32,
        workgroup_size_x: u16,
        workgroup_size_y: u16,
        completion_signal: u64,
    ) -> Self {
        Self {
            header: HSA_PACKET_TYPE_KERNEL_DISPATCH,
            setup: 2,
            workgroup_size_x,
            workgroup_size_y,
            workgroup_size_z: 1,
            reserved0: 0,
            grid_size_x,
            grid_size_y,
            grid_size_z: 1,
            private_segment_size: 0,
            group_segment_size: 0,
            kernel_object,
            kernarg_address,
            reserved2: 0,
            completion_signal,
        }
    }

    /// Sets the HSA AQL barrier bit so this packet waits for preceding packets in the queue.
    pub const fn with_barrier(mut self) -> Self {
        self.header |= HSA_PACKET_BARRIER_BIT;
        self
    }

    /// Sets private (scratch) and group (LDS) segment byte sizes.
    pub const fn with_segments(mut self, private_bytes: u32, group_bytes: u32) -> Self {
        self.private_segment_size = private_bytes;
        self.group_segment_size = group_bytes;
        self
    }

    /// Sets the completion signal / fence address.
    pub const fn with_completion_signal(mut self, signal: u64) -> Self {
        self.completion_signal = signal;
        self
    }
}

/// Exact 40-byte Loom GPU kernel argument block (matches `drv-accel-rocjitsu`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoomKernArgs {
    pub op: u32,
    pub count: u32,
    pub buf_a_iova: u64,
    pub buf_b_iova: u64,
    pub buf_out_iova: u64,
    pub scalar0: u32,
    pub scalar1: u32,
}

impl LoomKernArgs {
    /// Packs this 40-byte argument block into five little-endian `u64` words.
    pub const fn to_words(&self) -> [u64; 5] {
        [
            (self.op as u64) | ((self.count as u64) << 32),
            self.buf_a_iova,
            self.buf_b_iova,
            self.buf_out_iova,
            (self.scalar0 as u64) | ((self.scalar1 as u64) << 32),
        ]
    }
}

/// Exact 64-byte Apple M5 Max AGX USC Compute Dispatch Packet (`apple-m5-max-gpu`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleM5DispatchPacket {
    pub usc_shader_iova: u64,
    pub uniform_buf_iova: u64,
    pub grid_dim: [u32; 3],
    pub threadgroup_dim: [u16; 3],
    pub simdgroup_size: u16,
    pub threadgroup_mem_bytes: u32,
    pub register_count: u16,
    pub flags: u16,
    pub reserved0: u32,
    pub stamp_iova: u64,
    pub stamp_value: u64,
}

const _: () = assert!(core::mem::size_of::<HsaAqlDispatchPacket>() == 64);
const _: () = assert!(core::mem::size_of::<LoomKernArgs>() == 40);
const _: () = assert!(core::mem::size_of::<AppleM5DispatchPacket>() == 64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoomBackend {
    AmdHsaAql,
    AppleM5Agx,
}

pub struct LoomBuffer {
    pub vmo: Vmo,
    pub dev_iova: u64,
}

impl LoomBuffer {
    pub fn alloc(size_bytes: u64, writable: bool) -> Result<Self, isize> {
        let vmo = Vmo::create(size_bytes)?;
        let dev_iova = accel::map_vmo(&vmo, writable)?;
        Ok(Self { vmo, dev_iova })
    }

    /// Maps the underlying VMO into the current process's Ring-3/EL0 virtual address space.
    pub fn map(&self) -> Result<*mut u8, isize> {
        self.vmo.map()
    }
}

/// GPU-resident compiled Loom kernel loaded from a verified `.loom` artifact.
///
/// Holds the validated `LoomCodeHeader`, the backing GPUVM-mapped `LoomBuffer` VMO containing
/// the `.hsaco` / ISA device code payload, and the real `code_iova` pointer handed to hardware
/// dispatch packets. Implements `Deref<Target = LoomCodeHeader>` for ergonomic field access.
pub struct LoadedKernel {
    pub header: LoomCodeHeader,
    pub code_buf: LoomBuffer,
    pub code_iova: u64,
}

impl Deref for LoadedKernel {
    type Target = LoomCodeHeader;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.header
    }
}

/// Encodes a 64-byte hardware dispatch packet (`HsaAqlDispatchPacket` or `AppleM5DispatchPacket`)
/// for `backend` into `out_buf`.
pub fn encode_dispatch_packet(
    backend: LoomBackend,
    kernel_object_iova: u64,
    kernarg_iova: u64,
    grid_x: u32,
    workgroup_x: u16,
    completion_signal: u64,
    out_buf: &mut [u8; 64],
) {
    match backend {
        LoomBackend::AmdHsaAql => {
            let pkt = HsaAqlDispatchPacket::new_1d(
                kernel_object_iova,
                kernarg_iova,
                grid_x,
                workgroup_x,
                completion_signal,
            );
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (&pkt as *const HsaAqlDispatchPacket) as *const u8,
                    core::mem::size_of::<HsaAqlDispatchPacket>(),
                )
            };
            out_buf.copy_from_slice(bytes);
        }
        LoomBackend::AppleM5Agx => {
            let pkt = AppleM5DispatchPacket {
                usc_shader_iova: kernel_object_iova,
                uniform_buf_iova: kernarg_iova,
                grid_dim: [grid_x, 1, 1],
                threadgroup_dim: [workgroup_x, 1, 1],
                simdgroup_size: 32,
                threadgroup_mem_bytes: 0,
                register_count: 64,
                flags: 1,
                reserved0: 0,
                stamp_iova: completion_signal,
                stamp_value: 0,
            };
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (&pkt as *const AppleM5DispatchPacket) as *const u8,
                    core::mem::size_of::<AppleM5DispatchPacket>(),
                )
            };
            out_buf.copy_from_slice(bytes);
        }
    }
}

pub struct LoomRuntime {
    pub desc: AccelDesc,
    pub backend: LoomBackend,
}

impl LoomRuntime {
    pub fn init() -> Result<Self, isize> {
        let desc = accel::query()?;
        let len = desc
            .isa_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(desc.isa_name.len());
        let isa = core::str::from_utf8(&desc.isa_name[..len]).unwrap_or("");
        let backend = if isa.starts_with("apple-") {
            LoomBackend::AppleM5Agx
        } else {
            LoomBackend::AmdHsaAql
        };
        Ok(Self { desc, backend })
    }

    pub fn isa_name(&self) -> &str {
        let len = self
            .desc
            .isa_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.desc.isa_name.len());
        core::str::from_utf8(&self.desc.isa_name[..len]).unwrap_or("unknown")
    }

    /// Loads an entire compiled LOOM v1 artifact (header + `.hsaco`/ISA payload) from DinoFS,
    /// verifies the Castagnoli CRC32C checksum over the payload, allocates a GPUVM-mapped
    /// `LoomBuffer` VMO, copies the shader code into GPU memory, and returns a `LoadedKernel`
    /// carrying the real `code_iova`!
    pub fn load_artifact(path: &str) -> Result<LoadedKernel, isize> {
        let file = File::open(path)?;
        let hdr_size = core::mem::size_of::<LoomCodeHeader>();
        let mut hdr_buf = [0u8; 64];
        let n = file.read(&mut hdr_buf, 0)?;
        if n < hdr_size {
            return Err(Errno::Inval as isize);
        }
        let header = LoomCodeHeader::parse(&hdr_buf).ok_or(Errno::Inval as isize)?;
        let code_size = header.code_size as usize;
        if code_size == 0 || code_size > MAX_LOOM_CODE_SIZE {
            return Err(Errno::Inval as isize);
        }

        // Allocate GPUVM-mapped VMO large enough for the shader code payload and map it to CPU.
        let alloc_bytes = ((code_size as u64).saturating_add(4095) & !4095).max(4096);
        let code_buf = LoomBuffer::alloc(alloc_bytes, true)?;
        let code_ptr = code_buf.map()?;

        // Read the ENTIRE `.hsaco` / ISA payload directly into the mapped GPU VMO in 4 KiB chunks.
        let payload_slice = unsafe { core::slice::from_raw_parts_mut(code_ptr, code_size) };
        let mut total_read = 0usize;
        while total_read < code_size {
            let chunk = (code_size - total_read).min(4096);
            let r = file.read(
                &mut payload_slice[total_read..total_read + chunk],
                (hdr_size + total_read) as u64,
            )?;
            if r == 0 {
                return Err(Errno::Inval as isize);
            }
            total_read += r;
        }

        // Verify Castagnoli CRC32C over the complete payload copied into GPU memory.
        if header.crc32c != 0 && crc32c_sw(payload_slice) != header.crc32c {
            return Err(Errno::Inval as isize);
        }
        fence(Ordering::Release);

        let code_iova = code_buf.dev_iova;
        Ok(LoadedKernel {
            header,
            code_buf,
            code_iova,
        })
    }

    /// Submits a 64-byte HSA AQL dispatch packet located at `pkt_vmo_iova` to `queue_id`.
    pub fn dispatch_aql(&self, queue_id: u16, pkt_vmo_iova: u64) -> Result<u64, isize> {
        accel::submit(
            queue_id,
            pkt_vmo_iova,
            core::mem::size_of::<HsaAqlDispatchPacket>() as u32,
        )
    }

    /// Writes a real 64-byte hardware dispatch packet (`HsaAqlDispatchPacket` or
    /// `AppleM5DispatchPacket`) pointing to `kernel_object_iova` and `kernarg_buf.dev_iova`
    /// into a DMA-mapped packet VMO and submits that real packet buffer IOVA to `accel::submit()`.
    pub fn dispatch_1d(
        &self,
        queue_id: u16,
        kernel_object_iova: u64,
        kernarg_buf: &LoomBuffer,
        grid_x: u32,
        workgroup_x: u16,
    ) -> Result<u64, isize> {
        let pkt_buf = LoomBuffer::alloc(4096, true)?;
        let pkt_ptr = pkt_buf.map()?;
        let mut raw_pkt = [0u8; 64];
        encode_dispatch_packet(
            self.backend,
            kernel_object_iova,
            kernarg_buf.dev_iova,
            grid_x,
            workgroup_x,
            0,
            &mut raw_pkt,
        );
        unsafe {
            core::ptr::copy_nonoverlapping(raw_pkt.as_ptr(), pkt_ptr, 64);
        }
        fence(Ordering::Release);
        accel::submit(queue_id, pkt_buf.dev_iova, 64)
    }

    /// Convenience helper dispatching a `LoadedKernel` using its real GPUVM `code_iova`.
    pub fn dispatch_kernel_1d(
        &self,
        queue_id: u16,
        kernel: &LoadedKernel,
        kernarg_buf: &LoomBuffer,
        grid_x: u32,
        workgroup_x: u16,
    ) -> Result<u64, isize> {
        self.dispatch_1d(queue_id, kernel.code_iova, kernarg_buf, grid_x, workgroup_x)
    }
}
