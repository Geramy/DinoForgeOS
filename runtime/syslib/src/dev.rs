use runtime_abi::syscall::{
    AccelDesc, CapId, DeviceId, DeviceRecord, DmaMappingInfo, DmaReportAbi, SyscallNr,
};

use crate::proc::Vmo;
use crate::raw::syscall6;

/// Looks up a 1:1 hardware DeviceId by config name ("gpu0", "net0", "nvme0") or mount/iface ("/mnt/nvme0", "eth0").
pub fn lookup(name_or_mount: &str) -> Result<DeviceId, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::DevLookup,
            name_or_mount.as_ptr() as u64,
            name_or_mount.len() as u64,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(DeviceId(r as u32)) }
}

pub fn list(out: &mut [DeviceRecord]) -> Result<usize, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::DevList,
            out.as_mut_ptr() as u64,
            out.len() as u64,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

pub mod accel {
    use super::{AccelDesc, DmaReportAbi, SyscallNr, Vmo, syscall6};

    pub fn query() -> Result<AccelDesc, isize> {
        let mut desc = AccelDesc {
            compute_units: 0,
            max_queues: 0,
            unified_memory: 0,
            rebar_supported: 0,
            vram_bytes: 0,
            isa_name: [0; 32],
        };
        let r = unsafe {
            syscall6(
                SyscallNr::AccelQuery,
                &mut desc as *mut AccelDesc as u64,
                0,
                0,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(desc) }
    }

    /// Allocates a new hardware accelerator compute/dispatch queue (`SyscallNr::AccelCreateQueue`).
    pub fn create_queue() -> Result<u16, isize> {
        let r = unsafe { syscall6(SyscallNr::AccelCreateQueue, 0, 0, 0, 0, 0, 0) };
        if r < 0 { Err(r) } else { Ok(r as u16) }
    }

    pub fn map_vmo(vmo: &Vmo, writable: bool) -> Result<u64, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::AccelMapVmo,
                vmo.cap().0 as u64,
                writable as u64,
                0,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(r as u64) }
    }

    pub fn submit(queue_id: u16, cmd_iova: u64, cmd_len: u32) -> Result<u64, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::AccelSubmit,
                queue_id as u64,
                cmd_iova,
                cmd_len as u64,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(r as u64) }
    }

    pub fn dma_file_to_gpu(path: &str) -> Result<DmaReportAbi, isize> {
        let mut rep = DmaReportAbi {
            gpu_iova: 0,
            bytes: 0,
            path_kind: 0,
            crc32c: 0,
        };
        let r = unsafe {
            syscall6(
                SyscallNr::DmaFileToGpu,
                path.as_ptr() as u64,
                path.len() as u64,
                &mut rep as *mut DmaReportAbi as u64,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(rep) }
    }
}

pub mod dma {
    use super::{CapId, DeviceId, DmaMappingInfo, SyscallNr, Vmo, syscall6};

    pub struct DmaMapping {
        pub info: DmaMappingInfo,
    }

    impl DmaMapping {
        pub fn map_vmo(vmo: &Vmo, device: DeviceId, access: u32) -> Result<Self, isize> {
            let mut info = DmaMappingInfo {
                dma_cap: CapId(0),
                device_id: DeviceId::INVALID,
                path_kind: 0,
                access: 0,
                dev_iova: 0,
                size_bytes: 0,
            };
            let r = unsafe {
                syscall6(
                    SyscallNr::DmaMap,
                    vmo.cap().0 as u64,
                    device.0 as u64,
                    access as u64,
                    &mut info as *mut DmaMappingInfo as u64,
                    0,
                    0,
                )
            };
            if r < 0 { Err(r) } else { Ok(Self { info }) }
        }

        /// Zero-copy in-place retargeting of the same physical VMO pages to a new 1:1 DeviceId.
        pub fn remap_to(&mut self, new_device: DeviceId, access: u32) -> Result<(), isize> {
            let mut updated = self.info;
            let r = unsafe {
                syscall6(
                    SyscallNr::DmaRemap,
                    self.info.dma_cap.0 as u64,
                    new_device.0 as u64,
                    access as u64,
                    &mut updated as *mut DmaMappingInfo as u64,
                    0,
                    0,
                )
            };
            if r < 0 {
                Err(r)
            } else {
                self.info = updated;
                Ok(())
            }
        }
    }

    impl Drop for DmaMapping {
        fn drop(&mut self) {
            unsafe {
                let _ = syscall6(
                    SyscallNr::DmaUnmap,
                    self.info.dma_cap.0 as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                );
            }
        }
    }
}
