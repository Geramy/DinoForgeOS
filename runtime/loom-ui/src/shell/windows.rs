//! Built-in Z-order window management (`open_or_focus_app`, cascade deck) for `DinoShell`.

use crate::layout::Rect;
use crate::shell::state::DinoShell;
use crate::shell::types::{
    DIRTY_ALL, DIRTY_DOCK, DIRTY_TOPBAR, LAYER_WIN_BASE, MAX_SHELL_WINDOWS, ShellApp, ShellMode,
    ShellWindow, default_window_size, layer_dirty_bit,
};

impl DinoShell {
    pub(crate) fn top_visible_window_idx(&self) -> Option<usize> {
        for i in (0..self.win_count).rev() {
            if self.windows[i].open && !self.windows[i].minimized {
                return Some(i);
            }
        }
        None
    }

    pub(crate) fn top_visible_layer_id(&self) -> Option<u32> {
        self.top_visible_window_idx()
            .map(|i| self.windows[i].layer_id)
    }

    pub fn focused_app(&self) -> Option<ShellApp> {
        let idx = self.top_visible_window_idx()?;
        if self.window_ext_id[idx] != 0 {
            None
        } else {
            Some(self.windows[idx].app)
        }
    }

    /// Opens or restores (if minimized) and brings `app` to the very top of Z-order!
    pub fn open_or_focus_app(&mut self, app: ShellApp) {
        if self.mode == ShellMode::Phone {
            self.phone_app = Some(app);
            self.dirty_layers |= DIRTY_TOPBAR | layer_dirty_bit(LAYER_WIN_BASE);
            return;
        }
        let prev_ext_wid = self.focused_external_window_id().unwrap_or(0);
        for i in 0..self.win_count {
            if self.windows[i].open && self.window_ext_id[i] == 0 && self.windows[i].app == app {
                let prev_top_lid = self.top_visible_layer_id();
                let mut w = self.windows[i];
                w.minimized = false;
                for j in i..self.win_count - 1 {
                    self.windows[j] = self.windows[j + 1];
                    self.window_ext_id[j] = self.window_ext_id[j + 1];
                }
                self.windows[self.win_count - 1] = w;
                self.window_ext_id[self.win_count - 1] = 0;
                self.notify_focus_change(prev_ext_wid, 0);
                self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK | layer_dirty_bit(w.layer_id);
                if let Some(pl) = prev_top_lid {
                    self.dirty_layers |= layer_dirty_bit(pl);
                }
                return;
            }
        }
        let (ww, wh) = default_window_size(app);
        let cascade = (self.win_count as u32) % 6;
        let wx = (48 + cascade * 44).min(self.width.saturating_sub(ww + 26));
        let wy = (52 + cascade * 26).min(self.height.saturating_sub(wh + 96));
        let r = Rect {
            x: wx,
            y: wy,
            w: ww.min(self.width.saturating_sub(48)),
            h: wh.min(self.height.saturating_sub(140)),
        };

        let prev_top_lid = self.top_visible_layer_id();
        let alloc_free_lid = |this: &Self, fallback: u32| -> u32 {
            (LAYER_WIN_BASE..(LAYER_WIN_BASE + MAX_SHELL_WINDOWS as u32))
                .find(|&lid| {
                    let used_open = this.windows[..this.win_count]
                        .iter()
                        .any(|w| w.open && w.layer_id == lid);
                    let used_ext = this.external_windows.find_by_layer(lid).is_some();
                    !used_open && !used_ext
                })
                .unwrap_or(fallback)
        };
        if let Some(closed_idx) = (0..self.win_count).find(|&i| !self.windows[i].open) {
            let lid = alloc_free_lid(self, self.windows[closed_idx].layer_id);
            for j in closed_idx..self.win_count - 1 {
                self.windows[j] = self.windows[j + 1];
                self.window_ext_id[j] = self.window_ext_id[j + 1];
            }
            self.windows[self.win_count - 1] = ShellWindow {
                app,
                rect: r,
                restore_rect: r,
                open: true,
                minimized: false,
                maximized: false,
                layer_id: lid,
            };
            self.window_ext_id[self.win_count - 1] = 0;
            self.notify_focus_change(prev_ext_wid, 0);
            self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK | layer_dirty_bit(lid);
        } else if self.win_count < MAX_SHELL_WINDOWS {
            let lid = alloc_free_lid(self, self.windows[self.win_count].layer_id);
            self.windows[self.win_count] = ShellWindow {
                app,
                rect: r,
                restore_rect: r,
                open: true,
                minimized: false,
                maximized: false,
                layer_id: lid,
            };
            self.window_ext_id[self.win_count] = 0;
            self.win_count += 1;
            self.notify_focus_change(prev_ext_wid, 0);
            self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK | layer_dirty_bit(lid);
        }
        if let Some(pl) = prev_top_lid {
            self.dirty_layers |= layer_dirty_bit(pl);
        }
    }

    /// Opens built-in apps in a clean cascading Z-order deck without altering the boot-resolved
    /// hardware form factor (`self.mode`) or orphaning active external client windows.
    pub fn open_all_windows_cascaded(&mut self) {
        let mut ext_slots: [Option<(ShellWindow, u32)>; MAX_SHELL_WINDOWS] = [None; MAX_SHELL_WINDOWS];
        let mut ext_n = 0usize;
        for i in 0..self.win_count {
            let wid = self.window_ext_id[i];
            if wid != 0
                && self.windows[i].open
                && self.external_windows.find(wid).is_some()
                && ext_n < MAX_SHELL_WINDOWS
            {
                ext_slots[ext_n] = Some((self.windows[i], wid));
                ext_n += 1;
            }
        }

        self.win_count = 0;
        self.window_ext_id = [0; MAX_SHELL_WINDOWS];
        let builtin_cap = MAX_SHELL_WINDOWS.saturating_sub(ext_n);
        for (i, &app) in ShellApp::ALL_APPS.iter().take(builtin_cap).enumerate() {
            let (ww, wh) = default_window_size(app);
            let wx = (36 + (i as u32) * 52).min(self.width.saturating_sub(ww + 26));
            let wy = (48 + (i as u32) * 20).min(self.height.saturating_sub(wh + 96));
            let r = Rect {
                x: wx,
                y: wy,
                w: ww.min(self.width.saturating_sub(48)),
                h: wh.min(self.height.saturating_sub(140)),
            };
            let lid = (LAYER_WIN_BASE..(LAYER_WIN_BASE + MAX_SHELL_WINDOWS as u32))
                .find(|&candidate| {
                    let used_builtin = self.windows[..self.win_count]
                        .iter()
                        .any(|w| w.layer_id == candidate);
                    let used_ext = ext_slots[..ext_n].iter().flatten().any(|(ew, ewid)| {
                        ew.layer_id == candidate
                            || self
                                .external_windows
                                .find(*ewid)
                                .is_some_and(|s| s.handle.layer_id == candidate)
                    });
                    !used_builtin && !used_ext
                })
                .unwrap_or(LAYER_WIN_BASE + i as u32);
            self.windows[self.win_count] = ShellWindow {
                app,
                rect: r,
                restore_rect: r,
                open: true,
                minimized: false,
                maximized: false,
                layer_id: lid,
            };
            self.win_count += 1;
        }
        for (ew, ewid) in ext_slots[..ext_n].iter().flatten() {
            if self.win_count < MAX_SHELL_WINDOWS {
                self.windows[self.win_count] = *ew;
                self.window_ext_id[self.win_count] = *ewid;
                self.win_count += 1;
            }
        }
        self.dirty_layers = DIRTY_ALL;
        self.full_damage = true;
    }
}
