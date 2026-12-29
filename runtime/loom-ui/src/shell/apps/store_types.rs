//! Core data model for the Liquid Glass `DinoForge Store` (`ShellApp::Store`).

use crate::elements::element::copy_str;

pub const MAX_STORE_PACKAGES: usize = 6;
pub const MAX_CAP_CHIPS: usize = 5;
pub const MAX_STORE_GENERATIONS: usize = 4;

/// Cryptographic publisher verification tier for Store packages & `.dpk` bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherTrust {
    /// 6-gate reproducible build + Ed25519 + X.509 Tier-3 OID `1.3.6.1.4.1.61337.1.3`.
    SourceVerified,
    /// Valid Ed25519 publisher binary signature without Tier-3 reproducible source attestation.
    SignedBinary,
    /// Unsigned or offline air-gapped `.dpk` without trusted publisher chain — requires warning.
    UnverifiedOffline,
}

impl PublisherTrust {
    pub const fn label(self) -> &'static str {
        match self {
            Self::SourceVerified => "Source-Verified",
            Self::SignedBinary => "Signed-Binary",
            Self::UnverifiedOffline => "UNVERIFIED",
        }
    }

    pub const fn detail(self) -> &'static str {
        match self {
            Self::SourceVerified => "6-Gate + Ed25519 + OID 1.3.6.1.4.1.61337.1.3",
            Self::SignedBinary => "Ed25519 Signed Binary (Prebuilt Artifact)",
            Self::UnverifiedOffline => "Unsigned / Air-Gapped Bundle - Verify Hash!",
        }
    }

    pub const fn badge_colors(self) -> (u32, u32) {
        match self {
            Self::SourceVerified => (0x10B9813A, 0x34D399FF),
            Self::SignedBinary => (0x38BDF834, 0x7DD3FCFF),
            Self::UnverifiedOffline => (0xF59E0B3C, 0xFBBF24FF),
        }
    }
}

/// Active Store screen tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreTab {
    Catalog,
    Generations,
    OfflineDpk,
}

/// Human-readable capability extracted from signed `elf_audit` ELF notes & manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreCap {
    Network,
    Filesystem,
    Camera,
    Audio,
    GpuLoom,
    Ipc,
    Display,
}

impl StoreCap {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Network => "Network",
            Self::Filesystem => "Filesystem",
            Self::Camera => "Camera",
            Self::Audio => "Audio",
            Self::GpuLoom => "GPU/Loom",
            Self::Ipc => "IPC",
            Self::Display => "Display",
        }
    }

    pub const fn badge_rgba(self) -> (u32, u32) {
        match self {
            Self::Network => (0x0EA5E92E, 0x7DD3FCFF),
            Self::Filesystem => (0xA78BFA2E, 0xDDD6FEFF),
            Self::Camera => (0xFB71852E, 0xFDA4AFFF),
            Self::Audio => (0x2DD4BF2E, 0x99F6E4FF),
            Self::GpuLoom => (0xF59E0B2E, 0xFDE68AFF),
            Self::Ipc => (0x34D3992E, 0x6EE7B7FF),
            Self::Display => (0x60A5FA2E, 0xBFDBFEFF),
        }
    }
}

/// Install / upgrade / `loomc` specialization / rollback pipeline stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreStage {
    Idle,
    AwaitingConsent,
    Fetching,
    VerifyingBlake3,
    CompilingLoom,
    Installed,
    RolledBack,
}

impl StoreStage {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Idle => "Ready",
            Self::AwaitingConsent => "Consent Required",
            Self::Fetching => "Fetching .dpk",
            Self::VerifyingBlake3 => "BLAKE3 Verify",
            Self::CompilingLoom => "loomc Shader ISA",
            Self::Installed => "Active",
            Self::RolledBack => "Rolled Back",
        }
    }
}

/// Recorded immutable generation checkpoint for `<100ms` atomic rollback (`gen-N`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreGeneration {
    pub gen_id: u32,
    pub version: &'static str,
    pub status_tag: &'static str,
    pub switch_ms: u16,
}

/// Catalog or offline `.dpk` package record.
#[derive(Debug, Clone, Copy)]
pub struct StorePackage {
    pub id: [u8; 40],
    pub id_len: usize,
    pub name: [u8; 32],
    pub name_len: usize,
    pub version: [u8; 16],
    pub version_len: usize,
    pub publisher: [u8; 40],
    pub publisher_len: usize,
    pub trust: PublisherTrust,
    pub caps: [StoreCap; MAX_CAP_CHIPS],
    pub cap_count: usize,
    pub installed: bool,
    pub upgrade_available: bool,
    pub active_gen: u32,
    pub previous_gen: u32,
    pub stage: StoreStage,
    pub download_pct: u8,
    pub loomc_pct: u8,
    pub gpu_target: [u8; 24],
    pub gpu_target_len: usize,
    pub is_dpk_offline: bool,
    pub has_checkpoint: bool,
    pub consent_granted: bool,
}

impl StorePackage {
    pub const fn empty() -> Self {
        Self {
            id: [0; 40],
            id_len: 0,
            name: [0; 32],
            name_len: 0,
            version: [0; 16],
            version_len: 0,
            publisher: [0; 40],
            publisher_len: 0,
            trust: PublisherTrust::SignedBinary,
            caps: [StoreCap::Filesystem; MAX_CAP_CHIPS],
            cap_count: 0,
            installed: false,
            upgrade_available: false,
            active_gen: 1,
            previous_gen: 1,
            stage: StoreStage::Idle,
            download_pct: 0,
            loomc_pct: 0,
            gpu_target: [0; 24],
            gpu_target_len: 0,
            is_dpk_offline: false,
            has_checkpoint: false,
            consent_granted: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build(
        id: &str,
        name: &str,
        version: &str,
        publisher: &str,
        trust: PublisherTrust,
        caps: &[StoreCap],
        installed: bool,
        upgrade_available: bool,
        active_gen: u32,
        previous_gen: u32,
        gpu_target: &str,
    ) -> Self {
        let mut p = Self::empty();
        p.id_len = copy_str(id, &mut p.id);
        p.name_len = copy_str(name, &mut p.name);
        p.version_len = copy_str(version, &mut p.version);
        p.publisher_len = copy_str(publisher, &mut p.publisher);
        p.trust = trust;
        p.cap_count = caps.len().min(MAX_CAP_CHIPS);
        for i in 0..p.cap_count {
            p.caps[i] = caps[i];
        }
        p.installed = installed;
        p.upgrade_available = upgrade_available;
        p.active_gen = active_gen;
        p.previous_gen = previous_gen;
        p.stage = if installed {
            StoreStage::Installed
        } else {
            StoreStage::Idle
        };
        p.download_pct = if installed { 100 } else { 0 };
        p.loomc_pct = if installed { 100 } else { 0 };
        p.gpu_target_len = copy_str(gpu_target, &mut p.gpu_target);
        p.consent_granted = installed;
        p
    }

    pub fn id_str(&self) -> &str {
        core::str::from_utf8(&self.id[..self.id_len]).unwrap_or("pkg")
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("Package")
    }

    pub fn version_str(&self) -> &str {
        core::str::from_utf8(&self.version[..self.version_len]).unwrap_or("1.0.0")
    }

    pub fn publisher_str(&self) -> &str {
        core::str::from_utf8(&self.publisher[..self.publisher_len]).unwrap_or("Unknown")
    }

    pub fn gpu_target_str(&self) -> &str {
        core::str::from_utf8(&self.gpu_target[..self.gpu_target_len]).unwrap_or("gfx1151")
    }
}

/// Complete state for `DinoForge Store` (`#![no_std]`, zero heap allocation).
pub struct StoreState {
    pub active_tab: StoreTab,
    pub packages: [StorePackage; MAX_STORE_PACKAGES],
    pub pkg_count: usize,
    pub selected_idx: usize,
    pub dpk_path: [u8; 64],
    pub dpk_path_len: usize,
    pub checkpoint_path: [u8; 64],
    pub checkpoint_path_len: usize,
    pub dpk_focused: bool,
    pub last_cmd: [u8; 96],
    pub last_cmd_len: usize,
    pub gpu_isa: &'static str,
    pub generations: [StoreGeneration; MAX_STORE_GENERATIONS],
    pub gen_count: usize,
    pub next_consent_req_id: u32,
    pub pending_consent_pkg: Option<(u32, usize)>,
}

impl StoreState {
    pub fn new() -> Self {
        let mut s = Self {
            active_tab: StoreTab::Catalog,
            packages: [StorePackage::empty(); MAX_STORE_PACKAGES],
            pkg_count: 4,
            selected_idx: 0,
            dpk_path: [0; 64],
            dpk_path_len: 0,
            checkpoint_path: [0; 64],
            checkpoint_path_len: 0,
            dpk_focused: false,
            last_cmd: [0; 96],
            last_cmd_len: 0,
            gpu_isa: "gfx1151",
            generations: [StoreGeneration {
                gen_id: 1,
                version: "0.0.0",
                status_tag: "Base",
                switch_ms: 0,
            }; MAX_STORE_GENERATIONS],
            gen_count: 3,
            next_consent_req_id: 9001,
            pending_consent_pkg: None,
        };
        s.packages[0] = StorePackage::build(
            "org.mozilla.firefox",
            "Firefox Web",
            "134.0.2",
            "org.dinoforge.verified",
            PublisherTrust::SourceVerified,
            &[StoreCap::Network, StoreCap::Filesystem, StoreCap::Audio, StoreCap::GpuLoom],
            true,
            true,
            4,
            3,
            "gfx1151",
        );
        s.packages[1] = StorePackage::build(
            "org.dinoforge.loomstudio",
            "Loom Studio",
            "2.4.0",
            "org.dinoforge.verified",
            PublisherTrust::SourceVerified,
            &[StoreCap::GpuLoom, StoreCap::Filesystem, StoreCap::Display],
            false,
            false,
            1,
            1,
            "apple-m5-max-gpu",
        );
        s.packages[2] = StorePackage::build(
            "org.dinoforge.codeforge",
            "Code Forge IDE",
            "1.12.1",
            "pub.codeforge.ed25519",
            PublisherTrust::SignedBinary,
            &[StoreCap::Filesystem, StoreCap::Network, StoreCap::Ipc],
            false,
            false,
            1,
            1,
            "adreno_810",
        );
        s.packages[3] = StorePackage::build(
            "org.dinoforge.switchpack",
            "Horizon Handheld Suite",
            "1.0.4",
            "offline.dpk.local",
            PublisherTrust::UnverifiedOffline,
            &[StoreCap::GpuLoom, StoreCap::Audio],
            false,
            false,
            1,
            1,
            "gm20b",
        );
        s.packages[3].is_dpk_offline = true;
        s.packages[3].has_checkpoint = true;

        s.dpk_path_len = copy_str("/media/sdcard/horizon-suite.dpk", &mut s.dpk_path);
        s.checkpoint_path_len = copy_str("/media/sdcard/horizon-suite.checkpoint", &mut s.checkpoint_path);
        s.generations[0] = StoreGeneration { gen_id: 4, version: "134.0.2", status_tag: "Active", switch_ms: 0 };
        s.generations[1] = StoreGeneration { gen_id: 3, version: "134.0.0", status_tag: "Snapshot Ready", switch_ms: 38 };
        s.generations[2] = StoreGeneration { gen_id: 2, version: "133.0.3", status_tag: "Snapshot Ready", switch_ms: 41 };
        s
    }

    pub fn selected_pkg(&self) -> &StorePackage {
        let idx = self.selected_idx.min(self.pkg_count.saturating_sub(1));
        &self.packages[idx]
    }

    pub fn selected_pkg_mut(&mut self) -> &mut StorePackage {
        let idx = self.selected_idx.min(self.pkg_count.saturating_sub(1));
        &mut self.packages[idx]
    }

    pub fn dpk_path_str(&self) -> &str {
        core::str::from_utf8(&self.dpk_path[..self.dpk_path_len]).unwrap_or("")
    }

    pub fn checkpoint_path_str(&self) -> &str {
        core::str::from_utf8(&self.checkpoint_path[..self.checkpoint_path_len]).unwrap_or("")
    }

    pub fn last_cmd_str(&self) -> &str {
        core::str::from_utf8(&self.last_cmd[..self.last_cmd_len]).unwrap_or("")
    }

    pub fn set_dpk_bundle(&mut self, dpk_path: &str, checkpoint_path: &str) {
        self.dpk_path_len = copy_str(dpk_path, &mut self.dpk_path);
        self.checkpoint_path_len = copy_str(checkpoint_path, &mut self.checkpoint_path);
    }

    pub fn record_generation(
        &mut self,
        gen_id: u32,
        version: &'static str,
        status_tag: &'static str,
        switch_ms: u16,
    ) {
        for i in (1..MAX_STORE_GENERATIONS).rev() {
            self.generations[i] = self.generations[i - 1];
        }
        self.generations[0] = StoreGeneration {
            gen_id,
            version,
            status_tag,
            switch_ms,
        };
        if self.gen_count < MAX_STORE_GENERATIONS {
            self.gen_count += 1;
        }
    }
}
