//! Honest Verified Boot, 5-Tier PKI, CRL, and Developer Mode state (`#![no_std]`).

use runtime_abi::elf_sig::TrustTier;
use runtime_abi::syscall::{
    SEC_ATTEST_FLAG_BOOT_ENFORCING, SEC_ATTEST_FLAG_DEV_MODE_ACTIVE,
    SEC_ATTEST_FLAG_MEASURED_BOOT, SEC_ATTEST_FLAG_SEV_SNP, SEC_ATTEST_FLAG_VERIFIED_BOOT,
    SEC_STATUS_FLAG_APPLE_SEP_PAC, SEC_STATUS_FLAG_BOOT_ENFORCING,
    SEC_STATUS_FLAG_DEV_MODE_ACTIVE, SEC_STATUS_FLAG_MEASURED_BOOT, SEC_STATUS_FLAG_SEV_SNP,
    SEC_STATUS_FLAG_TPM2, SEC_STATUS_FLAG_VERIFIED_BOOT,
};

pub const PKI_ROOT_CA_CN: &str = "DinoForgeOS Root CA";
pub const PKI_ROOT_CA_FP: &str = "A3:1D:F6:84:4C:75:E4:19";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PkiTierSpec {
    pub tier_num: u8,
    pub short_name: &'static str,
    pub oid: &'static str,
    pub role: &'static str,
    pub code_exec_allowed: bool,
}

pub const PKI_TIERS: [PkiTierSpec; 5] = [
    PkiTierSpec {
        tier_num: 0,
        short_name: "Tier 0",
        oid: "1.3.6.1.4.1.61337.1.0",
        role: "Kernel & Base OS",
        code_exec_allowed: true,
    },
    PkiTierSpec {
        tier_num: 1,
        short_name: "Tier 1",
        oid: "1.3.6.1.4.1.61337.1.1",
        role: "Drivers & SysConfig",
        code_exec_allowed: true,
    },
    PkiTierSpec {
        tier_num: 2,
        short_name: "Tier 2",
        oid: "1.3.6.1.4.1.61337.1.2",
        role: "System Daemons",
        code_exec_allowed: true,
    },
    PkiTierSpec {
        tier_num: 3,
        short_name: "Tier 3",
        oid: "1.3.6.1.4.1.61337.1.3",
        role: "Verified Publisher Apps",
        code_exec_allowed: true,
    },
    PkiTierSpec {
        tier_num: 4,
        short_name: "Tier 4",
        oid: "1.3.6.1.4.1.61337.1.4",
        role: "Service TLS (No Exec)",
        code_exec_allowed: false,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecuritySubTab {
    VaultAndAccess,
    TrustAndPki,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootVerifyUiState {
    Verified,
    UnlockedDev,
    EnforcingRejected,
}

impl BootVerifyUiState {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Verified => "Verified · Enforcing",
            Self::UnlockedDev => "UnlockedDev · Dev Sandbox Allowed",
            Self::EnforcingRejected => "EnforcingRejected · Unsigned Blocked",
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Verified => "Verified",
            Self::UnlockedDev => "UnlockedDev",
            Self::EnforcingRejected => "EnforcingRejected",
        }
    }

    pub const fn badge_colors(self) -> (u32, u32) {
        match self {
            Self::Verified => (0x34D39930, 0x34D399FF),
            Self::UnlockedDev => (0xFBBF2434, 0xFBBF24FF),
            Self::EnforcingRejected => (0xFB718534, 0xFB7185FF),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwRootAnchor {
    Tpm2Measured,
    AmdSevSnp,
    AppleSepPac,
    SoftwareUnattested,
}

impl HwRootAnchor {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Tpm2Measured => "Hardware RoT: TPM 2.0 + Measured Boot",
            Self::AmdSevSnp => "Hardware RoT: AMD SEV-SNP",
            Self::AppleSepPac => "Hardware RoT: Apple SEP + PAC",
            Self::SoftwareUnattested => "Software / Unattested Boot Root",
        }
    }
}

pub const fn trust_tier_label(tier: TrustTier) -> &'static str {
    match tier {
        TrustTier::Tier0Kernel => "Tier-0 Kernel",
        TrustTier::Tier1Driver => "Tier-1 Driver",
        TrustTier::Tier2System => "Tier-2 System",
        TrustTier::Tier3VerifiedApp => "Tier-3 VerifiedApp",
        TrustTier::UnlockedDevSandbox => "UnlockedDevSandbox",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustUiState {
    pub security_tab: SecuritySubTab,
    pub boot_verify: BootVerifyUiState,
    pub hw_anchor: HwRootAnchor,
    pub dev_mode_enabled: bool,
    pub pending_dev_mode_consent: Option<(u32, bool)>,
    pub next_dev_consent_id: u32,
    pub active_process_tier: TrustTier,
    pub crl_active: bool,
    pub crl_revoked_count: u32,
    pub crl_serial_count: u32,
    pub crl_check_count: u32,
    pub sec_flags_raw: u32,
    pub attest_flags_raw: Option<u32>,
}

impl TrustUiState {
    pub const fn new() -> Self {
        Self {
            security_tab: SecuritySubTab::VaultAndAccess,
            boot_verify: BootVerifyUiState::EnforcingRejected,
            hw_anchor: HwRootAnchor::SoftwareUnattested,
            dev_mode_enabled: false,
            pending_dev_mode_consent: None,
            next_dev_consent_id: 9001,
            active_process_tier: TrustTier::Tier2System,
            crl_active: true,
            crl_revoked_count: 0,
            crl_serial_count: 5,
            crl_check_count: 0,
            sec_flags_raw: 0,
            attest_flags_raw: None,
        }
    }

    /// Updates boot verification & hardware anchor state strictly from kernel
    /// `SecStatusInfo.flags` and optional `SecAttestReport.flags` without spoofing.
    pub fn sync_from_sec_status(
        &mut self,
        sec_flags: u32,
        attest_flags: Option<u32>,
        crl_revoked_count: u32,
        crl_serial_count: u32,
        active_process_tier: TrustTier,
    ) {
        self.sec_flags_raw = sec_flags;
        self.attest_flags_raw = attest_flags;
        self.crl_revoked_count = crl_revoked_count;
        self.crl_serial_count = crl_serial_count.max(crl_revoked_count);
        self.active_process_tier = active_process_tier;

        let af = attest_flags.unwrap_or(0);
        let dev_active = (sec_flags & SEC_STATUS_FLAG_DEV_MODE_ACTIVE) != 0
            || (af & SEC_ATTEST_FLAG_DEV_MODE_ACTIVE) != 0;
        let verified_boot = (sec_flags & SEC_STATUS_FLAG_VERIFIED_BOOT) != 0
            || (af & SEC_ATTEST_FLAG_VERIFIED_BOOT) != 0;
        let _enforcing = (sec_flags & SEC_STATUS_FLAG_BOOT_ENFORCING) != 0
            || (af & SEC_ATTEST_FLAG_BOOT_ENFORCING) != 0;

        self.dev_mode_enabled = dev_active;
        self.boot_verify = if dev_active {
            BootVerifyUiState::UnlockedDev
        } else if verified_boot {
            BootVerifyUiState::Verified
        } else {
            BootVerifyUiState::EnforcingRejected
        };

        self.hw_anchor = if (sec_flags & SEC_STATUS_FLAG_APPLE_SEP_PAC) != 0 {
            HwRootAnchor::AppleSepPac
        } else if (sec_flags & SEC_STATUS_FLAG_SEV_SNP) != 0
            || (af & SEC_ATTEST_FLAG_SEV_SNP) != 0
        {
            HwRootAnchor::AmdSevSnp
        } else if (sec_flags & SEC_STATUS_FLAG_TPM2) != 0
            || (sec_flags & SEC_STATUS_FLAG_MEASURED_BOOT) != 0
            || (af & SEC_ATTEST_FLAG_MEASURED_BOOT) != 0
        {
            HwRootAnchor::Tpm2Measured
        } else {
            HwRootAnchor::SoftwareUnattested
        };
    }

    pub fn apply_dev_mode_consent(&mut self, req_id: u32, approved: bool) -> bool {
        let Some((pending_id, target_enabled)) = self.pending_dev_mode_consent else {
            return false;
        };
        if pending_id != req_id {
            return false;
        }
        self.pending_dev_mode_consent = None;
        if approved {
            self.dev_mode_enabled = target_enabled;
            if target_enabled {
                self.boot_verify = BootVerifyUiState::UnlockedDev;
            } else if (self.sec_flags_raw & SEC_STATUS_FLAG_VERIFIED_BOOT) != 0 {
                self.boot_verify = BootVerifyUiState::Verified;
            } else {
                self.boot_verify = BootVerifyUiState::EnforcingRejected;
            }
        }
        approved
    }
}
