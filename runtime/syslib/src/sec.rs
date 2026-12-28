use runtime_abi::syscall::{
    DeviceId, PERM_KIND_DEVICE, PERM_KIND_NET, PERM_KIND_PATH, SecAttestReport, SecStatusInfo,
    SyscallNr,
};

use crate::raw::syscall6;

pub fn status() -> Result<SecStatusInfo, isize> {
    let mut st = SecStatusInfo {
        chip_name: [0; 24],
        unlocked_mask: 0,
        flags: 0,
        pcr_root: [0; 32],
    };
    let r = unsafe {
        syscall6(
            SyscallNr::SecStatus,
            &mut st as *mut SecStatusInfo as u64,
            0,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(st) }
}

/// Authenticates `uid` and unseals Class C (AFU) + Class A (Complete Vault) hardware keys.
pub fn unlock_user(uid: u16, passphrase: &str) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::SecUnlockUser,
            uid as u64,
            passphrase.as_ptr() as u64,
            passphrase.len() as u64,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// Zeroizes Class A (Complete Protection Vault) key from RAM immediately while keeping Class C alive.
pub fn lock_vault(uid: u16) -> Result<(), isize> {
    let r = unsafe { syscall6(SyscallNr::SecLockVault, uid as u64, 0, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(()) }
}

pub fn attest(nonce: &[u8; 16]) -> Result<SecAttestReport, isize> {
    let mut rep = SecAttestReport {
        pcr_root: [0; 32],
        signature: [0; 32],
        flags: 0,
        _pad: 0,
    };
    let r = unsafe {
        syscall6(
            SyscallNr::SecAttest,
            nonce.as_ptr() as u64,
            &mut rep as *mut SecAttestReport as u64,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(rep) }
}

/// First-use user-consent Permission Request / Encrypted Grant Store / Uninstall Revocation API.
pub mod perm {
    use super::{
        DeviceId, PERM_KIND_DEVICE, PERM_KIND_NET, PERM_KIND_PATH, SyscallNr, syscall6,
    };

    pub fn request_device(app_id: &str, dev: DeviceId) -> Result<bool, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::PermRequest,
                app_id.as_ptr() as u64,
                app_id.len() as u64,
                PERM_KIND_DEVICE as u64,
                dev.0 as u64,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(r != 0) }
    }

    pub fn request_net(app_id: &str) -> Result<bool, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::PermRequest,
                app_id.as_ptr() as u64,
                app_id.len() as u64,
                PERM_KIND_NET as u64,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(r != 0) }
    }

    pub fn request_path(app_id: &str, prefix: &str) -> Result<bool, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::PermRequest,
                app_id.as_ptr() as u64,
                app_id.len() as u64,
                PERM_KIND_PATH as u64,
                prefix.as_ptr() as u64,
                prefix.len() as u64,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(r != 0) }
    }

    pub fn check_device(app_id: &str, dev: DeviceId) -> bool {
        let r = unsafe {
            syscall6(
                SyscallNr::PermCheck,
                app_id.as_ptr() as u64,
                app_id.len() as u64,
                PERM_KIND_DEVICE as u64,
                dev.0 as u64,
                0,
                0,
            )
        };
        r > 0
    }

    /// Atomically revokes ALL persisted encrypted grants for `app_id` (called on app uninstall).
    pub fn revoke_app(app_id: &str) -> Result<(), isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::PermRevokeApp,
                app_id.as_ptr() as u64,
                app_id.len() as u64,
                0,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(()) }
    }

    pub fn poll_pending() -> Option<runtime_abi::syscall::PendingConsentAbi> {
        let mut out = runtime_abi::syscall::PendingConsentAbi::empty();
        let r = unsafe {
            syscall6(
                SyscallNr::PermPollPending,
                &mut out as *mut runtime_abi::syscall::PendingConsentAbi as u64,
                0,
                0,
                0,
                0,
                0,
            )
        };
        if r == 1 { Some(out) } else { None }
    }

    pub fn decide(req_id: u32, approve: bool) -> Result<bool, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::PermDecide,
                req_id as u64,
                approve as u64,
                0,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(r != 0) }
    }
}
