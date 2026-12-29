//! Zero-allocation live `grants.db` model, filter tabs, and capability mapping (`#![no_std]`).

use core::fmt::Write;
use runtime_abi::syscall::{
    PERM_KIND_AUDIO, PERM_KIND_CAMERA, PERM_KIND_DEVICE, PERM_KIND_LISTEN, PERM_KIND_NET,
    PERM_KIND_PATH, PERM_KIND_SYSCONFIG, PERM_OP_ALLOW, PERM_OP_DENY, PERM_OP_REMOVE_DENY,
    PERM_OP_REVOKE,
};

pub const MAX_LIVE_GRANTS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppsSubTab {
    InstalledApps,
    LiveGrantsDb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantFilterTab {
    All,
    Approved,
    Denied,
}

impl GrantFilterTab {
    pub const ALL: [Self; 3] = [Self::All, Self::Approved, Self::Denied];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantCapKind {
    Network,
    Filesystem,
    GpuDma,
    Camera,
    Audio,
    ListenPort,
    SysConfig,
}

impl GrantCapKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Network => "Network",
            Self::Filesystem => "Filesystem",
            Self::GpuDma => "GPU/DMA",
            Self::Camera => "Camera",
            Self::Audio => "Audio",
            Self::ListenPort => "Listen Port",
            Self::SysConfig => "SysConfig",
        }
    }

    pub const fn perm_kind(self) -> u32 {
        match self {
            Self::Network => PERM_KIND_NET,
            Self::Filesystem => PERM_KIND_PATH,
            Self::GpuDma => PERM_KIND_DEVICE,
            Self::Camera => PERM_KIND_CAMERA,
            Self::Audio => PERM_KIND_AUDIO,
            Self::ListenPort => PERM_KIND_LISTEN,
            Self::SysConfig => PERM_KIND_SYSCONFIG,
        }
    }

    pub const fn accent_rgba(self) -> u32 {
        match self {
            Self::Network => 0x38BDF8FF,
            Self::Filesystem => 0xFBBF24FF,
            Self::GpuDma => 0xA78BFAFF,
            Self::Camera => 0xFB7185FF,
            Self::Audio => 0x34D399FF,
            Self::ListenPort => 0x2DD4BFFF,
            Self::SysConfig => 0x818CF8FF,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantManageCmd {
    pub op: u32,
    pub perm_kind: u32,
    pub arg0: u64,
    pub app_id: [u8; 24],
    pub app_id_len: u8,
    pub spec: [u8; 32],
    pub spec_len: u8,
}

impl GrantManageCmd {
    pub fn app_id_str(&self) -> &str {
        core::str::from_utf8(&self.app_id[..(self.app_id_len as usize).min(24)]).unwrap_or("")
    }

    pub fn spec_str(&self) -> &str {
        core::str::from_utf8(&self.spec[..(self.spec_len as usize).min(32)]).unwrap_or("")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveGrantEntry {
    pub app_id: [u8; 24],
    pub app_id_len: u8,
    pub cap: GrantCapKind,
    pub denied: bool,
    pub arg0: u64,
    pub spec: [u8; 32],
    pub spec_len: u8,
    pub title: [u8; 58],
    pub title_len: u8,
}

impl LiveGrantEntry {
    pub const fn empty() -> Self {
        Self {
            app_id: [0; 24],
            app_id_len: 0,
            cap: GrantCapKind::Network,
            denied: false,
            arg0: 0,
            spec: [0; 32],
            spec_len: 0,
            title: [0; 58],
            title_len: 0,
        }
    }

    pub fn app_str(&self) -> &str {
        core::str::from_utf8(&self.app_id[..(self.app_id_len as usize).min(24)]).unwrap_or("")
    }

    pub fn spec_str(&self) -> &str {
        core::str::from_utf8(&self.spec[..(self.spec_len as usize).min(32)]).unwrap_or("")
    }

    pub fn title_str(&self) -> &str {
        let n = (self.title_len as usize).min(self.title.len());
        if n > 0 { core::str::from_utf8(&self.title[..n]).unwrap_or("") } else { self.app_str() }
    }

    pub(crate) fn refresh_title(&mut self) {
        let app_n = (self.app_id_len as usize).min(self.app_id.len());
        let spec_n = (self.spec_len as usize).min(self.spec.len());
        let app = core::str::from_utf8(&self.app_id[..app_n]).unwrap_or("");
        let spec = core::str::from_utf8(&self.spec[..spec_n]).unwrap_or("");
        if spec.is_empty() {
            copy_fmt(&mut self.title, &mut self.title_len, format_args!("{}", app));
        } else {
            copy_fmt(&mut self.title, &mut self.title_len, format_args!("{} · {}", app, spec));
        }
    }

    pub fn cmd(&self, op: u32) -> GrantManageCmd {
        GrantManageCmd {
            op,
            perm_kind: self.cap.perm_kind(),
            arg0: self.arg0,
            app_id: self.app_id,
            app_id_len: self.app_id_len,
            spec: self.spec,
            spec_len: self.spec_len,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LiveGrantsState {
    pub sub_tab: AppsSubTab,
    pub filter: GrantFilterTab,
    pub entries: [LiveGrantEntry; MAX_LIVE_GRANTS],
    pub count: usize,
    pub scroll_offset: usize,
    pub filter_labels: [[u8; 20]; 3],
    pub filter_label_lens: [u8; 3],
}

impl LiveGrantsState {
    pub const fn new() -> Self {
        Self {
            sub_tab: AppsSubTab::InstalledApps,
            filter: GrantFilterTab::All,
            entries: [LiveGrantEntry::empty(); MAX_LIVE_GRANTS],
            count: 0,
            scroll_offset: 0,
            filter_labels: [[0u8; 20]; 3],
            filter_label_lens: [0; 3],
        }
    }

    pub fn filter_label(&self, idx: usize) -> &str {
        let n = (self.filter_label_lens[idx] as usize).min(20);
        if n == 0 {
            return match idx {
                0 => "All (0)",
                1 => "Approved (0)",
                _ => "Denied (0)",
            };
        }
        core::str::from_utf8(&self.filter_labels[idx][..n]).unwrap_or("")
    }

    fn refresh_filter_labels(&mut self) {
        let (all_n, ok_n, deny_n) = self.counts();
        copy_fmt(&mut self.filter_labels[0], &mut self.filter_label_lens[0], format_args!("All ({})", all_n));
        copy_fmt(&mut self.filter_labels[1], &mut self.filter_label_lens[1], format_args!("Approved ({})", ok_n));
        copy_fmt(&mut self.filter_labels[2], &mut self.filter_label_lens[2], format_args!("Denied ({})", deny_n));
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let mut approved = 0usize;
        let mut denied = 0usize;
        for i in 0..self.count {
            if self.entries[i].denied {
                denied += 1;
            } else {
                approved += 1;
            }
        }
        (self.count, approved, denied)
    }

    pub fn filtered_len(&self) -> usize {
        let (all, approved, denied) = self.counts();
        match self.filter {
            GrantFilterTab::All => all,
            GrantFilterTab::Approved => approved,
            GrantFilterTab::Denied => denied,
        }
    }

    /// Parses live `data/services/userd/grants.db` contents into `self.entries`.
    pub fn sync_from_grants_db(&mut self, text: &str) {
        self.count = 0;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(entry) = parse_grant_entry(line) else {
                continue;
            };
            if self.count < MAX_LIVE_GRANTS {
                self.entries[self.count] = entry;
                self.count += 1;
            }
        }
        if self.scroll_offset >= self.filtered_len() {
            self.scroll_offset = 0;
        }
        self.refresh_filter_labels();
    }

    /// Applies an explicit user decision locally for immediate UI feedback.
    /// Never auto-approves: `PERM_OP_REMOVE_DENY` removes the `!deny:` entry ONLY.
    pub fn apply_local_op(&mut self, cmd: &GrantManageCmd) {
        let app = cmd.app_id_str();
        let spec = cmd.spec_str();
        let mut idx = 0usize;
        while idx < self.count {
            let e = &self.entries[idx];
            let same_identity = e.app_str() == app
                && e.cap.perm_kind() == cmd.perm_kind
                && e.arg0 == cmd.arg0
                && (e.cap != GrantCapKind::Filesystem || e.spec_str() == spec);
            if same_identity {
                match cmd.op {
                    PERM_OP_ALLOW => {
                        self.entries[idx].denied = false;
                        self.refresh_filter_labels();
                        return;
                    }
                    PERM_OP_DENY => {
                        self.entries[idx].denied = true;
                        self.refresh_filter_labels();
                        return;
                    }
                    PERM_OP_REVOKE if !e.denied => {
                        self.remove_at(idx);
                        self.refresh_filter_labels();
                        return;
                    }
                    PERM_OP_REMOVE_DENY if e.denied => {
                        self.remove_at(idx);
                        self.refresh_filter_labels();
                        return;
                    }
                    _ => {}
                }
            }
            idx += 1;
        }
        if matches!(cmd.op, PERM_OP_ALLOW | PERM_OP_DENY) && self.count < MAX_LIVE_GRANTS {
            let cap = match cmd.perm_kind {
                PERM_KIND_NET => GrantCapKind::Network,
                PERM_KIND_PATH => GrantCapKind::Filesystem,
                PERM_KIND_DEVICE => GrantCapKind::GpuDma,
                PERM_KIND_CAMERA => GrantCapKind::Camera,
                PERM_KIND_AUDIO => GrantCapKind::Audio,
                PERM_KIND_LISTEN => GrantCapKind::ListenPort,
                _ => GrantCapKind::SysConfig,
            };
            let mut e = LiveGrantEntry::empty();
            e.app_id = cmd.app_id;
            e.app_id_len = cmd.app_id_len;
            e.cap = cap;
            e.denied = cmd.op == PERM_OP_DENY;
            e.arg0 = cmd.arg0;
            e.spec = cmd.spec;
            e.spec_len = cmd.spec_len;
            e.refresh_title();
            self.entries[self.count] = e;
            self.count += 1;
            self.refresh_filter_labels();
        }
    }

    fn remove_at(&mut self, idx: usize) {
        if idx >= self.count {
            return;
        }
        let mut i = idx;
        while i + 1 < self.count {
            self.entries[i] = self.entries[i + 1];
            i += 1;
        }
        self.count -= 1;
        self.entries[self.count] = LiveGrantEntry::empty();
        if self.scroll_offset >= self.filtered_len() {
            self.scroll_offset = 0;
        }
        self.refresh_filter_labels();
    }
}

fn parse_grant_entry(line: &str) -> Option<LiveGrantEntry> {
    let (denied, body) = if let Some(rest) = line.strip_prefix("!deny:") {
        (true, rest)
    } else {
        (false, line)
    };
    let (app, rest) = body.split_once(':')?;
    if app.is_empty() || app.len() > 24 || app == "ssh_server_remote_access" {
        return None;
    }
    let mut e = LiveGrantEntry::empty();
    e.denied = denied;
    e.app_id[..app.len()].copy_from_slice(app.as_bytes());
    e.app_id_len = app.len() as u8;

    if rest == "net" {
        e.cap = GrantCapKind::Network;
    } else if rest == "camera" {
        e.cap = GrantCapKind::Camera;
    } else if rest == "audio" {
        e.cap = GrantCapKind::Audio;
    } else if rest == "sysconfig" {
        e.cap = GrantCapKind::SysConfig;
    } else if let Some(path) = rest.strip_prefix("path:") {
        e.cap = GrantCapKind::Filesystem;
        let n = path.len().min(e.spec.len());
        e.spec[..n].copy_from_slice(&path.as_bytes()[..n]);
        e.spec_len = n as u8;
    } else if let Some(dev) = rest.strip_prefix("dev:") {
        e.cap = GrantCapKind::GpuDma;
        e.arg0 = dev.trim().parse::<u64>().unwrap_or(0);
        copy_fmt(&mut e.spec, &mut e.spec_len, format_args!("dev:{}", e.arg0));
    } else if rest == "listen" {
        e.cap = GrantCapKind::ListenPort;
    } else if let Some(port) = rest.strip_prefix("listen:") {
        e.cap = GrantCapKind::ListenPort;
        e.arg0 = port.trim().parse::<u64>().unwrap_or(0);
        if e.arg0 > 0 {
            copy_fmt(&mut e.spec, &mut e.spec_len, format_args!(":{}", e.arg0));
        }
    } else {
        return None;
    }
    e.refresh_title();
    Some(e)
}

fn copy_fmt<const N: usize>(dst: &mut [u8; N], dst_len: &mut u8, args: core::fmt::Arguments<'_>) {
    struct Fixed<'a>(&'a mut [u8], &'a mut usize);
    impl<'a> Write for Fixed<'a> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let rem = self.0.len().saturating_sub(*self.1);
            let n = s.len().min(rem);
            self.0[*self.1..*self.1 + n].copy_from_slice(&s.as_bytes()[..n]);
            *self.1 += n;
            Ok(())
        }
    }
    let mut len = 0usize;
    let _ = Fixed(dst, &mut len).write_fmt(args);
    *dst_len = len as u8;
}
