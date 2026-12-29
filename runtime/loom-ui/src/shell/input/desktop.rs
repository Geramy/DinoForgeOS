//! `DinoShell` desktop window press, traffic lights, drag, and dock interaction.

use crate::elements::element::contains;
use crate::elements::window_chrome::{
    titlebar_rect, traffic_close_rect, traffic_max_rect, traffic_min_rect, window_body_rect,
};
use crate::layout::Rect;
use crate::shell::{
    DIRTY_DOCK, DIRTY_TOPBAR, DinoShell, LAYER_SHADOW_PAD, ShellAction, ShellApp, layer_dirty_bit,
};
use runtime_abi::syscall::{WIN_EV_MOUSE_BUTTON, WIN_EV_MOUSE_MOVE, WIN_EV_TOUCH_DOWN, WindowEventMsg};

impl DinoShell {
    pub(crate) fn handle_dock_press(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        for (i, &app) in ShellApp::DOCK_APPS.iter().enumerate() {
            if contains(self.dock_item_rect(i), x, y) {
                self.open_or_focus_app(app);
                return ShellAction::Redraw;
            }
        }
        let builtin_n = ShellApp::DOCK_APPS.len();
        let (pinned_slots, pinned_n) = self.dock_pinned_slots();
        for p in 0..pinned_n {
            if contains(self.dock_item_rect(builtin_n + p), x, y) {
                let slot_idx = pinned_slots[p];
                return ShellAction::LaunchApp(self.installed_apps[slot_idx].exec_path_str());
            }
        }
        if contains(self.dock_item_rect(self.dock_osk_idx()), x, y) {
            let next = !self.osk_visible;
            self.set_osk_visible(next, next);
            return ShellAction::Redraw;
        }
        ShellAction::None
    }

    pub(crate) fn handle_desktop_window_press(
        &mut self,
        x: u32,
        y: u32,
        is_touch: bool,
    ) -> ShellAction<'_> {
        let top_vis_before = self.top_visible_window_idx();
        for i in (0..self.win_count).rev() {
            if !self.windows[i].open || self.windows[i].minimized {
                continue;
            }
            let r = self.window_visual_rect(&self.windows[i], top_vis_before == Some(i));
            if !contains(r, x, y) {
                continue;
            }
            let prev_top_idx = self.top_visible_window_idx();
            let prev_ext_wid = self.focused_external_window_id().unwrap_or(0);
            let was_top = prev_top_idx == Some(i);
            let prev_top_lid = prev_top_idx.map(|idx| self.windows[idx].layer_id);
            let ext_wid = self.window_ext_id[i];

            let w = self.windows[i];
            for j in i..self.win_count - 1 {
                self.windows[j] = self.windows[j + 1];
                self.window_ext_id[j] = self.window_ext_id[j + 1];
            }
            let top_idx = self.win_count - 1;
            self.windows[top_idx] = w;
            self.window_ext_id[top_idx] = ext_wid;
            if !was_top {
                self.notify_focus_change(prev_ext_wid, ext_wid);
                self.dirty_layers |= DIRTY_TOPBAR | layer_dirty_bit(w.layer_id);
                if let Some(pl) = prev_top_lid {
                    self.dirty_layers |= layer_dirty_bit(pl);
                }
            }

            if contains(traffic_close_rect(r), x, y) {
                if ext_wid != 0 {
                    self.hovered_tl_layer = None;
                    let _ = self.close_external_window_by_id(ext_wid);
                    return ShellAction::CloseExternalWindow(ext_wid);
                }
                self.windows[top_idx].open = false;
                self.windows[top_idx].minimized = false;
                self.hovered_tl_layer = None;
                self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK;
                if let Some(next_lid) = self.top_visible_layer_id() {
                    self.dirty_layers |= layer_dirty_bit(next_lid);
                }
                return ShellAction::Redraw;
            }

            if contains(traffic_min_rect(r), x, y) {
                self.windows[top_idx].minimized = true;
                self.hovered_tl_layer = None;
                if ext_wid != 0 {
                    if let Some(slot) = self.external_windows.find_mut(ext_wid) {
                        slot.minimized = true;
                    }
                    let new_ext_wid = self.focused_external_window_id().unwrap_or(0);
                    self.notify_focus_change(ext_wid, new_ext_wid);
                }
                self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK;
                if let Some(next_lid) = self.top_visible_layer_id() {
                    self.dirty_layers |= layer_dirty_bit(next_lid);
                }
                return ShellAction::Redraw;
            }

            if contains(traffic_max_rect(r), x, y) {
                let win = &mut self.windows[top_idx];
                win.maximized = !win.maximized;
                if win.maximized {
                    win.restore_rect = win.rect;
                    win.rect = Rect {
                        x: LAYER_SHADOW_PAD,
                        y: 44,
                        w: self.width.saturating_sub(LAYER_SHADOW_PAD * 2),
                        h: self.height.saturating_sub(132),
                    };
                } else {
                    win.rect = win.restore_rect;
                }
                let new_rect = win.rect;
                let is_max = win.maximized;
                let lid = win.layer_id;
                if ext_wid != 0 {
                    if let Some(slot) = self.external_windows.find_mut(ext_wid) {
                        slot.rect = new_rect;
                        slot.maximized = is_max;
                    }
                    let body = window_body_rect(new_rect);
                    let _ = self.external_windows.resize_window(ext_wid, body.w, body.h);
                    self.dirty_layers |= layer_dirty_bit(lid);
                    return ShellAction::ResizeExternalWindow {
                        window_id: ext_wid,
                        width: body.w,
                        height: body.h,
                    };
                }
                self.dirty_layers |= layer_dirty_bit(lid);
                return ShellAction::Redraw;
            }

            if contains(titlebar_rect(r), x, y) {
                self.dragging_win = Some(top_idx);
                self.drag_off_x = x as i32 - r.x as i32;
                self.drag_off_y = y as i32 - r.y as i32;
                return if was_top {
                    ShellAction::TranslateOnly
                } else {
                    ShellAction::Redraw
                };
            }

            let body = window_body_rect(r);
            if ext_wid != 0 {
                self.ext_pointer_wid = ext_wid;
                if !self.physical_keyboard_present {
                    self.request_osk_for_text_input();
                }
                let lx = x.saturating_sub(body.x).min(body.w.saturating_sub(1));
                let ly = y.saturating_sub(body.y).min(body.h.saturating_sub(1));
                if is_touch {
                    let _ = self.external_windows.push_shell_input(
                        ext_wid,
                        WindowEventMsg {
                            kind: WIN_EV_TOUCH_DOWN,
                            window_id: ext_wid,
                            a: lx,
                            b: ly,
                            mods: 0,
                            _pad: 0,
                            timestamp_ns: 0,
                        },
                    );
                } else {
                    let _ = self.external_windows.push_shell_input(
                        ext_wid,
                        WindowEventMsg {
                            kind: WIN_EV_MOUSE_MOVE,
                            window_id: ext_wid,
                            a: lx,
                            b: ly,
                            mods: 0,
                            _pad: 0,
                            timestamp_ns: 0,
                        },
                    );
                    let _ = self.external_windows.push_shell_input(
                        ext_wid,
                        WindowEventMsg {
                            kind: WIN_EV_MOUSE_BUTTON,
                            window_id: ext_wid,
                            a: 0,
                            b: 1,
                            mods: 0,
                            _pad: 0,
                            timestamp_ns: 0,
                        },
                    );
                }
                return if was_top {
                    ShellAction::None
                } else {
                    ShellAction::Redraw
                };
            }
            self.dirty_layers |= layer_dirty_bit(w.layer_id) | DIRTY_TOPBAR;
            return self.handle_app_click(w.app, body, x, y);
        }

        ShellAction::CursorMoved
    }
}
