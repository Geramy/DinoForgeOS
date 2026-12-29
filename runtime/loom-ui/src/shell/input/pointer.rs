//! Pointer motion, press/drag hit-testing, chrome traffic lights, and phone touch dispatch.

use crate::elements::element::contains;
use crate::elements::window_chrome::{traffic_group_rect, window_body_rect};
use crate::shell::menus::MenuOpen;
use crate::shell::{
    DIRTY_DOCK, DIRTY_MENU, DIRTY_OSK, DIRTY_TOPBAR, DinoShell, LAYER_SHADOW_PAD, LAYER_WIN_BASE,
    ShellAction, ShellApp, ShellMode, layer_dirty_bit,
};
use runtime_abi::syscall::{WIN_EV_MOUSE_MOVE, WIN_EV_TOUCH_MOVE, WindowEventMsg};

impl DinoShell {
    pub(crate) fn handle_mouse_move(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        self.cursor_x = x.min(self.width.saturating_sub(1));
        self.cursor_y = y.min(self.height.saturating_sub(1));
        if self.locked {
            return ShellAction::CursorMoved;
        }

        // 1. Live zero-redraw window translation while dragging titlebar!
        if let Some(wi) = self.dragging_win
            && wi < self.win_count
        {
            let nx = (self.cursor_x as i32 - self.drag_off_x)
                .clamp(LAYER_SHADOW_PAD as i32, (self.width.saturating_sub(120)) as i32)
                as u32;
            let ny = (self.cursor_y as i32 - self.drag_off_y)
                .clamp(38, (self.height.saturating_sub(100)) as i32)
                as u32;
            self.windows[wi].rect.x = nx;
            self.windows[wi].rect.y = ny;
            self.windows[wi].maximized = false;
            let ext_wid = self.window_ext_id[wi];
            if ext_wid != 0
                && let Some(slot) = self.external_windows.find_mut(ext_wid)
            {
                slot.rect.x = nx;
                slot.rect.y = ny;
                slot.maximized = false;
            }
            return ShellAction::TranslateOnly;
        }

        // 2. Smooth Swype/Glide keyboard ribbon while pointer is held!
        if self.swipe_active && self.osk_visible {
            self.record_swipe_point(self.cursor_x, self.cursor_y);
            self.dirty_layers |= DIRTY_OSK;
            return ShellAction::Redraw;
        }

        // 3. Top menu bar hover highlight (`DinoForge`, `Setup`, `Open All`, `Nearby`, `Control Center`)
        let menu_h = if contains(self.menu_setup_rect(), self.cursor_x, self.cursor_y) {
            1
        } else if contains(self.menu_open_all_rect(), self.cursor_x, self.cursor_y) {
            2
        } else if contains(self.menu_nearby_rect(), self.cursor_x, self.cursor_y) {
            3
        } else if contains(self.menu_dino_rect(), self.cursor_x, self.cursor_y) {
            4
        } else if contains(self.control_center_trigger_rect(), self.cursor_x, self.cursor_y) {
            5
        } else {
            0
        };
        if menu_h != self.last_menu_hover {
            self.last_menu_hover = menu_h;
            self.dirty_layers |= DIRTY_TOPBAR;
            return ShellAction::Redraw;
        }
        if self.open_menu != MenuOpen::None {
            self.dirty_layers |= DIRTY_MENU;
            return ShellAction::Redraw;
        }

        // 4. Traffic-light hover detection on top-most visible window under cursor!
        if self.mode == ShellMode::Desktop {
            let mut tl_hit: Option<u32> = None;
            for i in (0..self.win_count).rev() {
                let w = &self.windows[i];
                if !w.open || w.minimized {
                    continue;
                }
                if contains(w.rect, self.cursor_x, self.cursor_y) {
                    if contains(traffic_group_rect(w.rect), self.cursor_x, self.cursor_y) {
                        tl_hit = Some(w.layer_id);
                    }
                    break;
                }
            }
            if tl_hit != self.hovered_tl_layer {
                if let Some(old_l) = self.hovered_tl_layer {
                    self.dirty_layers |= layer_dirty_bit(old_l);
                }
                if let Some(new_l) = tl_hit {
                    self.dirty_layers |= layer_dirty_bit(new_l);
                }
                self.hovered_tl_layer = tl_hit;
                return ShellAction::Redraw;
            }
        }

        // 5. Desktop Dock hover detection
        let mut cur_hover: Option<usize> = None;
        if self.mode == ShellMode::Desktop
            && contains(self.dock_rect(), self.cursor_x, self.cursor_y)
        {
            let total_items = self.dock_osk_idx() + 1;
            for i in 0..total_items {
                if contains(self.dock_item_rect(i), self.cursor_x, self.cursor_y) {
                    cur_hover = Some(i);
                    break;
                }
            }
        }
        if cur_hover != self.last_dock_hover {
            self.last_dock_hover = cur_hover;
            self.dirty_layers |= DIRTY_DOCK;
            return ShellAction::Redraw;
        }

        // 6. Forward pointer motion to hovered/focused external window body
        if self.mode == ShellMode::Desktop && !self.oobe_fullscreen {
            let top_vis = self.top_visible_window_idx();
            for i in (0..self.win_count).rev() {
                let w = &self.windows[i];
                if !w.open || w.minimized {
                    continue;
                }
                let r = self.window_visual_rect(w, top_vis == Some(i));
                if contains(r, self.cursor_x, self.cursor_y) {
                    let ext_wid = self.window_ext_id[i];
                    if ext_wid != 0 {
                        let body = window_body_rect(r);
                        if contains(body, self.cursor_x, self.cursor_y) {
                            let _ = self.external_windows.push_shell_input(
                                ext_wid,
                                WindowEventMsg {
                                    kind: WIN_EV_MOUSE_MOVE,
                                    window_id: ext_wid,
                                    a: self.cursor_x - body.x,
                                    b: self.cursor_y - body.y,
                                    mods: 0,
                                    _pad: 0,
                                    timestamp_ns: 0,
                                },
                            );
                        }
                    }
                    break;
                }
            }
        }

        ShellAction::CursorMoved
    }

    pub(crate) fn handle_touch_move(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        self.cursor_x = x.min(self.width.saturating_sub(1));
        self.cursor_y = y.min(self.height.saturating_sub(1));
        if self.swipe_active && self.osk_visible {
            self.record_swipe_point(self.cursor_x, self.cursor_y);
            self.dirty_layers |= DIRTY_OSK;
            return ShellAction::Redraw;
        }
        if let Some(wi) = self.dragging_win
            && wi < self.win_count
        {
            let nx = (self.cursor_x as i32 - self.drag_off_x)
                .clamp(LAYER_SHADOW_PAD as i32, (self.width.saturating_sub(120)) as i32)
                as u32;
            let ny = (self.cursor_y as i32 - self.drag_off_y)
                .clamp(38, (self.height.saturating_sub(100)) as i32)
                as u32;
            self.windows[wi].rect.x = nx;
            self.windows[wi].rect.y = ny;
            self.windows[wi].maximized = false;
            let ext_wid = self.window_ext_id[wi];
            if ext_wid != 0
                && let Some(slot) = self.external_windows.find_mut(ext_wid)
            {
                slot.rect.x = nx;
                slot.rect.y = ny;
                slot.maximized = false;
            }
            return ShellAction::TranslateOnly;
        }
        if self.ext_pointer_wid != 0 && self.mode == ShellMode::Desktop {
            let wid = self.ext_pointer_wid;
            let top_vis = self.top_visible_window_idx();
            if let Some(i) = (0..self.win_count).find(|&idx| self.window_ext_id[idx] == wid) {
                let r = self.window_visual_rect(&self.windows[i], top_vis == Some(i));
                let body = window_body_rect(r);
                let lx = self.cursor_x.saturating_sub(body.x).min(body.w.saturating_sub(1));
                let ly = self.cursor_y.saturating_sub(body.y).min(body.h.saturating_sub(1));
                let _ = self.external_windows.push_shell_input(
                    wid,
                    WindowEventMsg {
                        kind: WIN_EV_TOUCH_MOVE,
                        window_id: wid,
                        a: lx,
                        b: ly,
                        mods: 0,
                        _pad: 0,
                        timestamp_ns: 0,
                    },
                );
            }
        }
        ShellAction::CursorMoved
    }

    pub(crate) fn handle_press(&mut self, x: u32, y: u32, is_touch: bool) -> ShellAction<'_> {
        if self.locked {
            return self.handle_lock_press(x, y);
        }

        if self.pending_consent.is_some()
            && let Some(act) = self.handle_consent_click(x, y)
        {
            return act;
        }

        if self.oobe_fullscreen {
            if self.osk_visible && contains(self.osk_rect(), x, y) {
                self.swipe_active = true;
                self.swipe_pt_len = 0;
                self.swipe_key_len = 0;
                self.osk_hover_key = None;
                self.dirty_layers |= DIRTY_OSK | layer_dirty_bit(LAYER_WIN_BASE);
                return self.handle_osk_press(x, y);
            }
            return self.handle_oobe_press(x, y);
        }

        let has_top_bar = !(self.mode == ShellMode::Phone && self.is_native_phone());
        if has_top_bar && y < self.top_bar_rect().h {
            return self.handle_topbar_press(x, y);
        }

        if self.open_menu != MenuOpen::None {
            return self.handle_menu_click(x, y);
        }

        if self.osk_visible && contains(self.osk_rect(), x, y) {
            self.swipe_active = true;
            self.swipe_pt_len = 0;
            self.swipe_key_len = 0;
            self.osk_hover_key = None;
            self.dirty_layers |= DIRTY_OSK;
            self.mark_focused_dirty();
            return self.handle_osk_press(x, y);
        }

        if self.mode == ShellMode::Phone {
            self.dirty_layers |= DIRTY_TOPBAR | layer_dirty_bit(LAYER_WIN_BASE) | DIRTY_OSK;
            return self.handle_phone_press(x, y);
        }
        if self.mode == ShellMode::Tablet {
            return self.handle_tablet_press(x, y);
        }

        if contains(self.dock_rect(), x, y) {
            return self.handle_dock_press(x, y);
        }

        self.handle_desktop_window_press(x, y, is_touch)
    }

    fn handle_topbar_press(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        if contains(self.menu_dino_rect(), x, y) {
            self.open_menu = if self.open_menu == MenuOpen::DinoMenu {
                MenuOpen::None
            } else {
                MenuOpen::DinoMenu
            };
            self.dirty_layers |= DIRTY_TOPBAR | DIRTY_MENU;
            return ShellAction::Redraw;
        }
        if contains(self.control_center_trigger_rect(), x, y) {
            self.open_menu = if self.open_menu == MenuOpen::ControlCenter {
                MenuOpen::None
            } else {
                MenuOpen::ControlCenter
            };
            self.dirty_layers |= DIRTY_TOPBAR | DIRTY_MENU;
            return ShellAction::Redraw;
        }
        self.open_menu = MenuOpen::None;
        self.dirty_layers |= DIRTY_MENU;
        if contains(self.menu_setup_rect(), x, y) {
            self.open_or_focus_app(ShellApp::Setup);
            return ShellAction::Redraw;
        }
        if contains(self.menu_open_all_rect(), x, y) {
            self.open_all_windows_cascaded();
            return ShellAction::Redraw;
        }
        if contains(self.menu_nearby_rect(), x, y) {
            self.open_or_focus_app(ShellApp::Nearby);
            return ShellAction::Redraw;
        }
        if contains(self.power_pill_rect(), x, y) {
            self.power = self.power.next();
            self.dirty_layers |= DIRTY_TOPBAR;
            for i in 0..self.win_count {
                if self.windows[i].app == ShellApp::Monitor {
                    self.dirty_layers |= layer_dirty_bit(self.windows[i].layer_id);
                }
            }
            return ShellAction::PowerModeChanged(self.power);
        }
        if contains(self.nfc_bar_rect(), x, y) {
            self.nfc_tap_armed = !self.nfc_tap_armed;
            self.dirty_layers |= DIRTY_TOPBAR;
            for i in 0..self.win_count {
                if self.windows[i].app == ShellApp::Nearby {
                    self.dirty_layers |= layer_dirty_bit(self.windows[i].layer_id);
                }
            }
            return ShellAction::Redraw;
        }
        ShellAction::None
    }
}
