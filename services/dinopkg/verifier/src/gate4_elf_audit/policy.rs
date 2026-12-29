//! Capability-vs-manifest enforcement against `StaticAuditReport` and extended syscalls.

use dinopkg_core::{
    CAP_DISPLAY, CAP_DMA, CAP_FS, CAP_GPU, CAP_INPUT, CAP_IPC, CAP_NET, CAP_SECURITY,
    PackageManifest,
};
use kernel_core::elf_audit::{
    DEV_HINT_BLK0, DEV_HINT_GPU0, DEV_HINT_NET0, DEV_HINT_NPU0, DEV_HINT_NVME0, DEV_HINT_TOUCH0,
    StaticAuditReport,
};
use runtime_abi::syscall::SyscallNr;

use super::GATE_NUM;
use super::wx_scan::ExtendedSyscalls;
use crate::events::GateDiagnostic;

pub(super) fn enforce_capability_policy(
    path: &str,
    manifest: &PackageManifest,
    declared_caps: u64,
    report: &StaticAuditReport,
    ext: &ExtendedSyscalls,
    diagnostics: &mut Vec<GateDiagnostic>,
) {
    // 1. Network capability enforcement.
    let net_syscalls = collect_syscalls(
        report,
        &[
            (SyscallNr::NetInfo, "NetInfo"),
            (SyscallNr::NetDhcp, "NetDhcp"),
            (SyscallNr::NetPing, "NetPing"),
            (SyscallNr::NetTcpExchange, "NetTcpExchange"),
            (SyscallNr::NetSocket, "NetSocket"),
            (SyscallNr::NetConnect, "NetConnect"),
            (SyscallNr::NetSend, "NetSend"),
            (SyscallNr::NetRecv, "NetRecv"),
            (SyscallNr::NetClose, "NetClose"),
            (SyscallNr::NetDnsLookup, "NetDnsLookup"),
            (SyscallNr::SocketPair, "SocketPair"),
            (SyscallNr::SocketSendMsg, "SocketSendMsg"),
            (SyscallNr::SocketRecvMsg, "SocketRecvMsg"),
            (SyscallNr::SocketBind, "SocketBind"),
            (SyscallNr::SocketListen, "SocketListen"),
            (SyscallNr::SocketAccept, "SocketAccept"),
            (SyscallNr::SocketSetOpt, "SocketSetOpt"),
            (SyscallNr::SocketGetSockName, "SocketGetSockName"),
        ],
    );
    let actual_net =
        report.needs_net || !net_syscalls.is_empty() || (report.dev_hints_mask & DEV_HINT_NET0) != 0;
    if actual_net && (declared_caps & CAP_NET) == 0 {
        let sec = if net_syscalls.is_empty() {
            ".rodata"
        } else {
            ".text"
        };
        let detail = if net_syscalls.is_empty() {
            "rodata net0 device reference".to_owned()
        } else {
            format!("syscalls [{}]", net_syscalls.join(", "))
        };
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            format!("{path}:{sec}"),
            1,
            "G4_CAP_MISMATCH_NET",
            format!(
                "capability mismatch: binary '{path}' ({sec}) uses {detail} without declaring [permissions.net] in Package.toml"
            ),
        ));
    }

    // 2. Filesystem capability enforcement.
    let mut fs_syscalls = collect_syscalls(
        report,
        &[
            (SyscallNr::FsOpen, "FsOpen"),
            (SyscallNr::FsRead, "FsRead"),
            (SyscallNr::FsWrite, "FsWrite"),
            (SyscallNr::FsClose, "FsClose"),
            (SyscallNr::FsStat, "FsStat"),
            (SyscallNr::FsList, "FsList"),
            (SyscallNr::FsMkdir, "FsMkdir"),
            (SyscallNr::FsUnlink, "FsUnlink"),
            (SyscallNr::FsRename, "FsRename"),
            (SyscallNr::FsClone, "FsClone"),
            (SyscallNr::FsSnapshot, "FsSnapshot"),
            (SyscallNr::FsSeek, "FsSeek"),
            (SyscallNr::FsTruncate, "FsTruncate"),
            (SyscallNr::FsGetCwd, "FsGetCwd"),
            (SyscallNr::FsChdir, "FsChdir"),
        ],
    );
    if ext.has_fs_flock {
        fs_syscalls.push("FsFlock");
    }
    if ext.has_fs_link {
        fs_syscalls.push("FsLink");
    }
    let actual_fs = report.needs_fs
        || !fs_syscalls.is_empty()
        || report.touches_user_files
        || report.touches_system_config
        || report.touches_service_data
        || report.touches_volumes
        || (report.dev_hints_mask & (DEV_HINT_NVME0 | DEV_HINT_BLK0)) != 0;
    if actual_fs && (declared_caps & CAP_FS) == 0 {
        let sec = if fs_syscalls.is_empty() {
            ".rodata"
        } else {
            ".text"
        };
        let detail = if fs_syscalls.is_empty() {
            "rodata filesystem path/device literal".to_owned()
        } else {
            format!("syscalls [{}]", fs_syscalls.join(", "))
        };
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            format!("{path}:{sec}"),
            1,
            "G4_CAP_MISMATCH_FS",
            format!(
                "capability mismatch: binary '{path}' ({sec}) uses {detail} without declaring [permissions.fs] in Package.toml"
            ),
        ));
    }

    // 3. Device ioctl (`DeviceIoctl` / `SyscallNr::FsIoctl`) enforcement.
    if ext.has_fs_ioctl && manifest.permissions.device.allow_devices.is_empty() {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            format!("{path}:.text"),
            1,
            "G4_CAP_MISMATCH_DEVICE_IOCTL",
            format!(
                "capability mismatch: binary '{path}' (.text) uses syscall [DeviceIoctl / FsIoctl] without declaring [permissions.device] allow_devices in Package.toml"
            ),
        ));
    }

    // 4. GPU / DMA / NPU capability enforcement.
    let gpu_syscalls = collect_syscalls(
        report,
        &[
            (SyscallNr::VmoPinDma, "VmoPinDma"),
            (SyscallNr::DmaMap, "DmaMap"),
            (SyscallNr::DmaRemap, "DmaRemap"),
            (SyscallNr::DmaUnmap, "DmaUnmap"),
            (SyscallNr::DmaFileToGpu, "DmaFileToGpu"),
            (SyscallNr::AccelQuery, "AccelQuery"),
            (SyscallNr::AccelCreateQueue, "AccelCreateQueue"),
            (SyscallNr::AccelMapVmo, "AccelMapVmo"),
            (SyscallNr::AccelSubmit, "AccelSubmit"),
        ],
    );
    let actual_gpu_dma = report.needs_gpu_dma
        || !gpu_syscalls.is_empty()
        || (report.dev_hints_mask & (DEV_HINT_GPU0 | DEV_HINT_NPU0)) != 0;
    if actual_gpu_dma && (declared_caps & (CAP_GPU | CAP_DMA)) == 0 {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            format!("{path}:.text"),
            1,
            "G4_CAP_MISMATCH_GPU_DMA",
            format!(
                "capability mismatch: binary '{path}' (.text) uses GPU/DMA syscalls [{}] without declaring gpu/dma in [permissions.device]",
                gpu_syscalls.join(", ")
            ),
        ));
    }

    // 5. Display / Input capability enforcement.
    let disp_syscalls = collect_syscalls(
        report,
        &[
            (SyscallNr::GfxInfo, "GfxInfo"),
            (SyscallNr::GfxSubmit, "GfxSubmit"),
            (SyscallNr::GfxDrawText, "GfxDrawText"),
            (SyscallNr::GfxCreateLayer, "GfxCreateLayer"),
            (SyscallNr::GfxDestroyLayer, "GfxDestroyLayer"),
            (SyscallNr::GfxBlitLayer, "GfxBlitLayer"),
            (SyscallNr::GfxSetLayerProps, "GfxSetLayerProps"),
            (SyscallNr::InputPoll, "InputPoll"),
        ],
    );
    let actual_disp = report.needs_display_input
        || !disp_syscalls.is_empty()
        || (report.dev_hints_mask & DEV_HINT_TOUCH0) != 0;
    if actual_disp && (declared_caps & (CAP_DISPLAY | CAP_INPUT)) == 0 {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            format!("{path}:.text"),
            1,
            "G4_CAP_MISMATCH_DISPLAY_INPUT",
            format!(
                "capability mismatch: binary '{path}' (.text) uses display/input syscalls [{}] without declaring display/input in [permissions.device]",
                disp_syscalls.join(", ")
            ),
        ));
    }

    // 6. Security / SysConfig enforcement.
    let mut sec_syscalls = collect_syscalls(
        report,
        &[
            (SyscallNr::SecStatus, "SecStatus"),
            (SyscallNr::SecUnlockUser, "SecUnlockUser"),
            (SyscallNr::SecLockVault, "SecLockVault"),
            (SyscallNr::SecAttest, "SecAttest"),
        ],
    );
    if ext.has_sysconfig_apply {
        sec_syscalls.push("SysConfigApply");
    }
    if (report.needs_security || !sec_syscalls.is_empty()) && (declared_caps & CAP_SECURITY) == 0 {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            format!("{path}:.text"),
            1,
            "G4_CAP_MISMATCH_SECURITY",
            format!(
                "capability mismatch: binary '{path}' (.text) uses security syscalls [{}] without declaring security/tpm/se in [permissions.device]",
                sec_syscalls.join(", ")
            ),
        ));
    }

    // 7. IPC channel enforcement.
    let ipc_syscalls = collect_syscalls(
        report,
        &[
            (SyscallNr::ChannelCreate, "ChannelCreate"),
            (SyscallNr::ChannelSend, "ChannelSend"),
            (SyscallNr::ChannelRecv, "ChannelRecv"),
        ],
    );
    if !ipc_syscalls.is_empty() && (declared_caps & CAP_IPC) == 0 {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            format!("{path}:.text"),
            1,
            "G4_CAP_MISMATCH_IPC",
            format!(
                "capability mismatch: binary '{path}' (.text) uses IPC syscalls [{}] without declaring [permissions.ipc] in Package.toml",
                ipc_syscalls.join(", ")
            ),
        ));
    }
}

fn collect_syscalls(
    report: &StaticAuditReport,
    candidates: &[(SyscallNr, &'static str)],
) -> Vec<&'static str> {
    let mut out = Vec::new();
    for &(nr, name) in candidates {
        if report.has_syscall(nr) {
            out.push(name);
        }
    }
    out
}
