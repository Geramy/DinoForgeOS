//! External zero-copy `DfWindowHandle` host integration for `DinoShell`.

use crate::elements::window_chrome::window_body_rect;
use crate::layout::Rect;
use crate::shell::state::DinoShell;
use crate::shell::types::{
    DIRTY_DOCK, DIRTY_TOPBAR, LAYER_SHADOW_PAD, LAYER_WIN_BASE, MAX_SHELL_WINDOWS, ShellApp,
    ShellMode, ShellWindow, layer_dirty_bit,
};
use crate::shell::window_handle::MAX_EXTERNAL_WINDOWS;
use runtime_abi::syscall::{
    DeviceId, WIN_EV_FOCUS, WindowEventMsg, WindowHandleAbi, WindowPresentMsg,
};

impl DinoShell {
    /// Allocates a native [`WindowHandleAbi`] for an external application (such as Firefox),
    /// binding it to an unused retained compositor layer and the active hardware form factor.
    pub fn allocate_external_window(
        &mut self,
        title: &str,
        width: u32,
        height: u32,
        gpu_device_id: DeviceId,
    ) -> Option<WindowHandleAbi> {
        let mut chosen_layer = None;
        for lid in LAYER_WIN_BASE..(LAYER_WIN_BASE + MAX_SHELL_WINDOWS as u32) {
            let used_by_builtin = self.windows[..self.win_count]
                .iter()
                .any(|w| w.open && w.layer_id == lid);
            let used_by_ext = self.external_windows.find_by_layer(lid).is_some();
            if !used_by_builtin && !used_by_ext {
                chosen_layer = Some(lid);
                break;
            }
        }
        let layer_id = chosen_layer.or_else(|| {
            (LAYER_WIN_BASE..(LAYER_WIN_BASE + MAX_SHELL_WINDOWS as u32))
                .find(|&lid| self.external_windows.find_by_layer(lid).is_none())
        })?;

        let handle = self.external_windows.create_window_handle(
            title,
            width,
            height,
            layer_id,
            self.mode,
            gpu_device_id,
        )?;
        self.dirty_layers |= layer_dirty_bit(handle.layer_id);
        Some(handle)
    }

    /// Clamps requested external client content dimensions so the allocated shared VMO and
    /// kernel compositor layer always match the shell's usable desktop body rect (avoiding
    /// post-allocation resize stride mismatches when apps request e.g. full screen `1280x800`).
    #[must_use]
    pub fn clamp_external_content_size(&self, req_w: u32, req_h: u32) -> (u32, u32) {
        let max_win_w = self.width.saturating_sub(LAYER_SHADOW_PAD * 2).max(200);
        let max_win_h = self.height.saturating_sub(132).max(160);
        let max_body_w = max_win_w.saturating_sub(28).max(64);
        let max_body_h = max_win_h.saturating_sub(56).max(64);
        (req_w.clamp(64, max_body_w), req_h.clamp(64, max_body_h))
    }

    /// Opens an external client window integrated into `DinoShell`'s Liquid Glass Z-order stack,
    /// using a dedicated retained chrome layer (`2..=11`) and zero-copy kernel content layer
    /// `content_layer_id` (from `GfxCreateLayer`).
    pub fn open_external_window_with_content_layer(
        &mut self,
        title: &str,
        content_w: u32,
        content_h: u32,
        gpu_device_id: DeviceId,
        content_layer_id: u32,
    ) -> Option<WindowHandleAbi> {
        if content_w == 0 || content_h == 0 {
            return None;
        }
        let chrome_layer_id = (LAYER_WIN_BASE..(LAYER_WIN_BASE + MAX_SHELL_WINDOWS as u32))
            .find(|&lid| {
                let used_in_stack = self.windows[..self.win_count]
                    .iter()
                    .any(|w| w.open && w.layer_id == lid);
                let used_by_ext = self.external_windows.find_by_layer(lid).is_some();
                !used_in_stack && !used_by_ext && lid != content_layer_id
            })?;

        let max_win_w = self.width.saturating_sub(LAYER_SHADOW_PAD * 2).max(200);
        let max_win_h = self.height.saturating_sub(132).max(160);
        let win_w = content_w.saturating_add(28).min(max_win_w);
        let win_h = content_h.saturating_add(56).min(max_win_h);
        let cascade = (self.external_windows.active_count() as u32) % 5;
        let wx = (56 + cascade * 36)
            .min(self.width.saturating_sub(win_w + LAYER_SHADOW_PAD))
            .max(LAYER_SHADOW_PAD);
        let wy = (48 + cascade * 24)
            .min(self.height.saturating_sub(win_h + 88))
            .max(40);
        let win_rect = Rect {
            x: wx,
            y: wy,
            w: win_w,
            h: win_h,
        };
        let body = window_body_rect(win_rect);
        let effective_content_lid = if content_layer_id != 0 {
            content_layer_id
        } else {
            chrome_layer_id
        };

        let prev_ext_wid = self.focused_external_window_id().unwrap_or(0);
        let prev_top_lid = self.top_visible_layer_id();

        let handle = self.external_windows.create_window_handle(
            title,
            content_w,
            content_h,
            effective_content_lid,
            self.mode,
            gpu_device_id,
        )?;

        if let Some(slot) = self.external_windows.find_mut(handle.window_id) {
            slot.chrome_layer_id = chrome_layer_id;
            slot.rect = win_rect;
            slot.restore_rect = win_rect;
            slot.focused = true;
        }

        let new_win = ShellWindow {
            app: ShellApp::Browser,
            rect: win_rect,
            restore_rect: win_rect,
            open: true,
            minimized: false,
            maximized: false,
            layer_id: chrome_layer_id,
        };

        if let Some(reuse_idx) = (0..self.win_count).find(|&i| !self.windows[i].open) {
            for j in reuse_idx..self.win_count - 1 {
                self.windows[j] = self.windows[j + 1];
                self.window_ext_id[j] = self.window_ext_id[j + 1];
            }
            let top_idx = self.win_count - 1;
            self.windows[top_idx] = new_win;
            self.window_ext_id[top_idx] = handle.window_id;
        } else if self.win_count < MAX_SHELL_WINDOWS {
            let top_idx = self.win_count;
            self.windows[top_idx] = new_win;
            self.window_ext_id[top_idx] = handle.window_id;
            self.win_count += 1;
        } else {
            let _ = self.external_windows.close_window(handle.window_id);
            return None;
        }

        self.notify_focus_change(prev_ext_wid, handle.window_id);
        if body.w != content_w || body.h != content_h {
            let _ = self
                .external_windows
                .resize_window(handle.window_id, body.w, body.h);
        }
        self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK | layer_dirty_bit(chrome_layer_id);
        if let Some(pl) = prev_top_lid {
            self.dirty_layers |= layer_dirty_bit(pl);
        }
        self.external_windows.find(handle.window_id).map(|s| s.handle)
    }

    /// Closes an integrated external window by `window_id`, removing it from Z-order,
    /// enqueuing `WIN_EV_CLOSE`, and updating focus to the next visible top window.
    pub fn close_external_window_by_id(&mut self, window_id: u32) -> bool {
        let prev_ext_wid = self.focused_external_window_id().unwrap_or(0);
        for i in 0..self.win_count {
            if self.window_ext_id[i] == window_id {
                self.windows[i].open = false;
                self.windows[i].minimized = false;
                self.window_ext_id[i] = 0;
                break;
            }
        }
        let closed = self.external_windows.close_window(window_id);
        if closed {
            if self.ext_pointer_wid == window_id {
                self.ext_pointer_wid = 0;
            }
            let new_ext_wid = self.focused_external_window_id().unwrap_or(0);
            self.notify_focus_change(prev_ext_wid, new_ext_wid);
            self.dirty_layers |=
                DIRTY_TOPBAR | DIRTY_DOCK | self.external_windows.take_dirty_layer_mask();
            if let Some(next_lid) = self.top_visible_layer_id() {
                self.dirty_layers |= layer_dirty_bit(next_lid);
            }
            self.full_damage = true;
        }
        closed
    }

    /// Returns the `window_id` of the currently top-most visible external window, if any.
    pub fn focused_external_window_id(&self) -> Option<u32> {
        let idx = self.top_visible_window_idx()?;
        let wid = self.window_ext_id[idx];
        if wid != 0 { Some(wid) } else { None }
    }

    /// Returns the display title of the focused desktop window (external or built-in).
    pub fn focused_window_title(&self) -> &str {
        if let Some(wid) = self.focused_external_window_id()
            && let Some(slot) = self.external_windows.find(wid)
            && !slot.title_str().is_empty()
        {
            return slot.title_str();
        }
        self.focused_app().map_or("Desktop", |a| a.title())
    }

    /// Returns `true` if `layer_id` is a dedicated zero-copy external client content layer
    /// (separate from its Liquid Glass chrome layer).
    pub fn is_external_content_layer(&self, layer_id: u32) -> bool {
        self.external_windows
            .slots
            .iter()
            .any(|s| s.active && s.handle.layer_id == layer_id && s.chrome_layer_id != layer_id)
    }

    /// Returns `(body_x, body_y, body_w, body_h, visible, z_order)` for an external client's
    /// zero-copy content layer `content_layer_id`.
    pub fn external_content_layer_placement(
        &self,
        content_layer_id: u32,
    ) -> Option<(u32, u32, u32, u32, bool, u32)> {
        let slot = self
            .external_windows
            .slots
            .iter()
            .find(|s| s.active && s.handle.layer_id == content_layer_id)?;
        let wid = slot.handle.window_id;
        let idx = (0..self.win_count).find(|&i| self.window_ext_id[i] == wid)?;
        let w = &self.windows[idx];
        let hidden_by_mode = self.locked || self.oobe_fullscreen || self.mode != ShellMode::Desktop;
        let vis = !hidden_by_mode && w.open && !w.minimized;
        if !vis {
            return Some((0, 0, slot.handle.width, slot.handle.height, false, 1 + idx as u32));
        }
        let top_vis = self.top_visible_window_idx();
        let vr = self.window_visual_rect(w, top_vis == Some(idx));
        let body = window_body_rect(vr);
        Some((body.x, body.y, body.w, body.h, true, 1 + idx as u32))
    }

    /// Returns active external window IDs `(ids, count)` for zero-allocation event draining.
    pub fn active_external_window_ids(&self) -> ([u32; MAX_EXTERNAL_WINDOWS], usize) {
        let mut ids = [0u32; MAX_EXTERNAL_WINDOWS];
        let mut n = 0usize;
        for slot in &self.external_windows.slots {
            if (slot.active || slot.ev_count > 0) && slot.handle.window_id != 0 {
                ids[n] = slot.handle.window_id;
                n += 1;
            }
        }
        (ids, n)
    }

    pub(crate) fn notify_focus_change(&mut self, prev_ext_wid: u32, new_ext_wid: u32) {
        if prev_ext_wid == new_ext_wid {
            return;
        }
        if prev_ext_wid != 0 {
            if let Some(s) = self.external_windows.find_mut(prev_ext_wid) {
                s.focused = false;
            }
            let _ = self.external_windows.push_shell_input(
                prev_ext_wid,
                WindowEventMsg {
                    kind: WIN_EV_FOCUS,
                    window_id: prev_ext_wid,
                    a: 0,
                    b: 0,
                    mods: 0,
                    _pad: 0,
                    timestamp_ns: 0,
                },
            );
        }
        if new_ext_wid != 0 {
            if let Some(s) = self.external_windows.find_mut(new_ext_wid) {
                s.focused = true;
            }
            let _ = self.external_windows.push_shell_input(
                new_ext_wid,
                WindowEventMsg {
                    kind: WIN_EV_FOCUS,
                    window_id: new_ext_wid,
                    a: 1,
                    b: 0,
                    mods: 0,
                    _pad: 0,
                    timestamp_ns: 0,
                },
            );
        }
    }

    /// Dispatches an external client's [`WindowPresentMsg`] commit into [`Self::external_windows`]
    /// and flags the corresponding retained compositor layer bit in [`Self::dirty_layers`].
    pub fn dispatch_external_present(&mut self, present: WindowPresentMsg) -> bool {
        if !self.external_windows.commit_present(present) {
            return false;
        }
        self.dirty_layers |=
            layer_dirty_bit(present.layer_id) | self.external_windows.take_dirty_layer_mask();
        true
    }
}
