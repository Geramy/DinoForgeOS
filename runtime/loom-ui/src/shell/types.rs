//! Retained-layer constants, draw-list (`ModernFrame`), and shell preset tables.

use crate::layout::Rect;
use crate::shell::apps::settings::UserProfileEntry;
use runtime_abi::syscall::LoomGfxCmd;
use runtime_loom_gfx::measure_text;

pub use crate::shell::app_types::{PowerProfile, ShellAction, ShellApp, ShellMode, ShellWindow};
pub(crate) use crate::shell::app_types::default_window_size;

pub const MAX_MODERN_CMDS: usize = 420;
pub const MAX_MODERN_TEXTS: usize = 200;
pub const MAX_SHELL_WINDOWS: usize = 10;

/// Retained offscreen layer IDs matching kernel `GfxLayerSlot` (`1..=14`).
pub const LAYER_TOPBAR: u32 = 1;
pub const LAYER_WIN_BASE: u32 = 2;
pub const LAYER_DOCK: u32 = 12;
pub const LAYER_OSK: u32 = 13;
pub const LAYER_MENU: u32 = 14;
pub const MAX_TOTAL_LAYERS: u32 = 14;
pub const LAYER_SHADOW_PAD: u32 = 28;

/// Dirty-layer bitflags (`u16`) tracking which retained layers need pixel re-rasterization.
pub const DIRTY_TOPBAR: u16 = 1 << 0;
pub const DIRTY_DOCK: u16 = 1 << 11;
pub const DIRTY_OSK: u16 = 1 << 12;
pub const DIRTY_MENU: u16 = 1 << 13;
pub const DIRTY_ALL: u16 = 0x3FFF;

#[inline]
pub const fn layer_dirty_bit(layer_id: u32) -> u16 {
    if layer_id >= 1 && layer_id <= MAX_TOTAL_LAYERS {
        1u16 << (layer_id - 1)
    } else {
        DIRTY_ALL
    }
}

/// Styled anti-aliased text span emitted by `DinoShell`.
#[derive(Debug, Clone, Copy)]
pub struct StyledTextSpan<'a> {
    pub x: u32,
    pub y: u32,
    pub rgba: u32,
    pub size_px: u32,
    pub bold: bool,
    pub text: &'a str,
}

impl<'a> StyledTextSpan<'a> {
    pub const fn empty() -> Self {
        Self {
            x: 0,
            y: 0,
            rgba: 0,
            size_px: 14,
            bold: false,
            text: "",
        }
    }
}

/// Zero-heap draw list produced by `DinoShell`.
pub struct ModernFrame<'a> {
    pub cmds: [LoomGfxCmd; MAX_MODERN_CMDS],
    pub cmd_len: usize,
    pub texts: [StyledTextSpan<'a>; MAX_MODERN_TEXTS],
    pub text_len: usize,
}

impl<'a> ModernFrame<'a> {
    pub const fn new() -> Self {
        Self {
            cmds: [LoomGfxCmd::empty(); MAX_MODERN_CMDS],
            cmd_len: 0,
            texts: [StyledTextSpan::empty(); MAX_MODERN_TEXTS],
            text_len: 0,
        }
    }

    pub fn clear(&mut self) {
        self.cmd_len = 0;
        self.text_len = 0;
    }

    #[inline]
    pub fn push_cmd(&mut self, cmd: LoomGfxCmd) {
        if self.cmd_len < MAX_MODERN_CMDS {
            self.cmds[self.cmd_len] = cmd;
            self.cmd_len += 1;
        }
    }

    #[inline]
    pub fn push_text(
        &mut self,
        x: u32,
        y: u32,
        rgba: u32,
        size_px: u32,
        bold: bool,
        text: &'a str,
    ) {
        if self.text_len < MAX_MODERN_TEXTS && !text.is_empty() {
            self.texts[self.text_len] = StyledTextSpan {
                x,
                y,
                rgba,
                size_px,
                bold,
                text,
            };
            self.text_len += 1;
        }
    }

    pub fn push_text_centered(
        &mut self,
        r: Rect,
        rgba: u32,
        size_px: u32,
        bold: bool,
        text: &'a str,
    ) {
        let tw = measure_text(text, size_px, bold);
        let tx = r.x + r.w.saturating_sub(tw) / 2;
        let ty = r.y + r.h.saturating_sub(size_px) / 2;
        self.push_text(tx, ty, rgba, size_px, bold, text);
    }

    pub fn cmds(&self) -> &[LoomGfxCmd] {
        &self.cmds[..self.cmd_len]
    }

    pub fn texts(&self) -> &[StyledTextSpan<'a>] {
        &self.texts[..self.text_len]
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NearbyPeerEntry {
    pub name: &'static str,
    pub platform: &'static str,
    pub detail: &'static str,
    pub accent: u32,
}

pub(crate) const NEARBY_PEERS: [NearbyPeerEntry; 4] = [
    NearbyPeerEntry {
        name: "iPhone 16 Pro",
        platform: "iOS",
        detail: "Apple Continuity BLE · 1.2m · UWB 14deg",
        accent: 0x38BDF8FF,
    },
    NearbyPeerEntry {
        name: "Pixel 9 Pro",
        platform: "Android",
        detail: "Google Fast Pair / Quick Share · 2.1m",
        accent: 0x34D399FF,
    },
    NearbyPeerEntry {
        name: "MacBook Pro M5 Max",
        platform: "macOS",
        detail: "Apple AirDrop BLE · 0.6m · Wi-Fi Aware",
        accent: 0xA78BFAFF,
    },
    NearbyPeerEntry {
        name: "Galaxy S25 Ultra",
        platform: "Android",
        detail: "Android Nearby BLE · 3.4m",
        accent: 0x2DD4BFFF,
    },
];

pub(crate) const DEFAULT_USER_PROFILES: [UserProfileEntry; 4] = [
    UserProfileEntry {
        uid: 1000,
        name: "Admin (Primary)",
        role: "uid 1000 · Class C+A FBE · Owner",
        active: true,
    },
    UserProfileEntry {
        uid: 1001,
        name: "Work Profile",
        role: "uid 1001 · Isolated Class A Vault",
        active: true,
    },
    UserProfileEntry {
        uid: 1002,
        name: "Guest Session",
        role: "uid 1002 · Ephemeral RAM Sandbox",
        active: true,
    },
    UserProfileEntry {
        uid: 1003,
        name: "Dev Profile",
        role: "uid 1003 · Loom GPU & Clang SDK",
        active: true,
    },
];

pub(crate) const SETUP_COUNTRIES: [(&str, &str, &str); 3] = [
    ("Mexico", "America/Mazatlan", "MX"),
    ("United States", "America/Los_Angeles", "US"),
    ("Canada", "America/Toronto", "CA"),
];

pub(crate) const SETUP_WIFIS: [(&str, &str); 3] = [
    ("Casa Murga", "5 GHz · WPA3 · -48 dBm"),
    ("DinoForge-WiFi7", "6 GHz 320MHz · WPA3 · -54 dBm"),
    ("Starlink-LaPaz", "5 GHz · WPA3 · -62 dBm"),
];

pub(crate) const QUICK_CMDS: [&str; 6] = ["ls", "netstat", "gpu-test", "dhcp", "vpp", "clear"];
