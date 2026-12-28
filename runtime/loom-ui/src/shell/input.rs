//! Pointer, touch, keyboard, window drag/chrome, and Swype/Glide input handling for `DinoShell`.

use crate::elements::primitives::contains;
use crate::elements::window_chrome::{
    titlebar_rect, traffic_close_rect, traffic_group_rect, traffic_max_rect, traffic_min_rect,
    window_body_rect,
};
use crate::interactive::UiInputEvent;
use crate::layout::Rect;
use crate::shell::menus::MenuOpen;
use crate::shell::phone_view::{PHONE_DOCK_FAVS, PHONE_GRID_APPS};
use crate::shell::{
    DIRTY_ALL, DIRTY_DOCK, DIRTY_MENU, DIRTY_OSK, DIRTY_TOPBAR, DinoShell, LAYER_SHADOW_PAD,
    LAYER_WIN_BASE, ShellAction, ShellApp, ShellMode, layer_dirty_bit,
};

impl DinoShell {
    pub fn handle_event(&mut self, ev: UiInputEvent) -> ShellAction<'_> {
        match ev {
            UiInputEvent::MouseMove { x, y } => {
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

                ShellAction::CursorMoved
            }
            UiInputEvent::TouchMove { x, y } => {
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
                    return ShellAction::TranslateOnly;
                }
                ShellAction::CursorMoved
            }
            UiInputEvent::MouseButton {
                left: true,
                pressed: true,
            } => {
                self.pointer_down = true;
                self.handle_press(self.cursor_x, self.cursor_y)
            }
            UiInputEvent::TouchDown { x, y } => {
                self.cursor_x = x.min(self.width.saturating_sub(1));
                self.cursor_y = y.min(self.height.saturating_sub(1));
                self.pointer_down = true;
                self.handle_press(self.cursor_x, self.cursor_y)
            }
            UiInputEvent::MouseButton {
                left: true,
                pressed: false,
            } => {
                self.pointer_down = false;
                self.handle_release()
            }
            UiInputEvent::TouchUp { x, y } => {
                self.cursor_x = x.min(self.width.saturating_sub(1));
                self.cursor_y = y.min(self.height.saturating_sub(1));
                self.pointer_down = false;
                self.handle_release()
            }
            UiInputEvent::KeyChar(ch) => {
                // Hardware keyboard key received -> remember physical keyboard is attached and
                // auto-dismiss any non-pinned on-screen keyboard cleanly!
                self.physical_keyboard_present = true;
                if self.osk_visible && !self.osk_pinned_manual && !self.osk_always_show {
                    self.set_osk_visible(false, false);
                }
                if self.locked {
                    return self.handle_lock_digit(ch);
                }
                let typing = self.is_typing_target_focused();
                if ch == b'k' && !typing {
                    self.set_osk_visible(!self.osk_visible, !self.osk_visible);
                    return ShellAction::Redraw;
                }
                self.mark_focused_dirty();
                self.insert_char(ch)
            }
            UiInputEvent::KeyBackspace => {
                self.physical_keyboard_present = true;
                if self.locked {
                    return self.handle_lock_backspace();
                }
                self.mark_focused_dirty();
                self.handle_backspace()
            }
            UiInputEvent::KeyEnter => {
                self.physical_keyboard_present = true;
                if self.locked {
                    return self.try_unlock_with_entered_pin();
                }
                self.mark_focused_dirty();
                self.handle_enter()
            }
            _ => ShellAction::None,
        }
    }

    fn is_typing_target_focused(&self) -> bool {
        if self.oobe_fullscreen {
            return true;
        }
        let app = match self.mode {
            ShellMode::Phone => self.phone_app,
            ShellMode::Tablet => Some(if self.tablet_focus_right {
                self.tablet_secondary
            } else {
                self.tablet_primary
            }),
            ShellMode::Desktop => self.focused_app(),
        };
        matches!(
            app,
            Some(
                ShellApp::Browser
                    | ShellApp::Terminal
                    | ShellApp::Messages
                    | ShellApp::Dialer
                    | ShellApp::Setup
            )
        )
    }

    fn mark_focused_dirty(&mut self) {
        if self.oobe_fullscreen || self.mode == ShellMode::Phone || self.mode == ShellMode::Tablet {
            self.dirty_layers |= layer_dirty_bit(LAYER_WIN_BASE);
        } else if let Some(lid) = self.top_visible_layer_id() {
            self.dirty_layers |= layer_dirty_bit(lid);
        } else {
            self.dirty_layers |= DIRTY_ALL;
        }
    }

    fn handle_press(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        // -1. Full-Screen Liquid Glass Lock Screen (blocks all chrome & apps until unlocked!)
        if self.locked {
            return self.handle_lock_press(x, y);
        }

        // 0. Blocking Sandbox Permission Consent Modal takes highest priority above all windows!
        if self.pending_consent.is_some() {
            if let Some(act) = self.handle_consent_click(x, y) {
                return act;
            }
        }

        // 0b. Full-Screen OOBE Setup Walkthrough mode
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

        // 1. Top Menu Bar interactive buttons (hidden on native portrait phone hardware)
        let has_top_bar = !(self.mode == ShellMode::Phone && self.is_native_phone());
        if has_top_bar && y < self.top_bar_rect().h {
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
            return ShellAction::None;
        }

        // 1.5 Active Floating Liquid Glass Menu (`DinoMenu` or `ControlCenter`)
        if self.open_menu != MenuOpen::None {
            return self.handle_menu_click(x, y);
        }

        // 2. Floating Swype Keyboard (top-most overlay when visible)
        if self.osk_visible && contains(self.osk_rect(), x, y) {
            self.swipe_active = true;
            self.swipe_pt_len = 0;
            self.swipe_key_len = 0;
            self.osk_hover_key = None;
            self.dirty_layers |= DIRTY_OSK;
            self.mark_focused_dirty();
            return self.handle_osk_press(x, y);
        }

        // 3. Phone & Tablet Modes
        if self.mode == ShellMode::Phone {
            self.dirty_layers |= DIRTY_TOPBAR | layer_dirty_bit(LAYER_WIN_BASE) | DIRTY_OSK;
            return self.handle_phone_press(x, y);
        }
        if self.mode == ShellMode::Tablet {
            return self.handle_tablet_press(x, y);
        }

        // 4. Floating Bottom Dock (9 built-in apps + pinned installed apps + Swype Keyboard toggle)
        if contains(self.dock_rect(), x, y) {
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
            return ShellAction::None;
        }

        // 5. Desktop Multi-Window Stack (hit-test strictly top-most visible window first,
        //    using exact keyboard-avoided `window_visual_rect` so clicks match shifted windows!)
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
            let was_top = prev_top_idx == Some(i);
            let prev_top_lid = prev_top_idx.map(|idx| self.windows[idx].layer_id);

            // Raise clicked window to TOP of Z-order!
            let w = self.windows[i];
            for j in i..self.win_count - 1 {
                self.windows[j] = self.windows[j + 1];
            }
            let top_idx = self.win_count - 1;
            self.windows[top_idx] = w;
            if !was_top {
                self.dirty_layers |= DIRTY_TOPBAR | layer_dirty_bit(w.layer_id);
                if let Some(pl) = prev_top_lid {
                    self.dirty_layers |= layer_dirty_bit(pl);
                }
            }

            // Red traffic light: CLOSE (`×`)
            if contains(traffic_close_rect(r), x, y) {
                self.windows[top_idx].open = false;
                self.windows[top_idx].minimized = false;
                self.hovered_tl_layer = None;
                self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK;
                if let Some(next_lid) = self.top_visible_layer_id() {
                    self.dirty_layers |= layer_dirty_bit(next_lid);
                }
                return ShellAction::Redraw;
            }

            // Yellow traffic light: MINIMIZE (`−` to Dock!)
            if contains(traffic_min_rect(r), x, y) {
                self.windows[top_idx].minimized = true;
                self.hovered_tl_layer = None;
                self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK;
                if let Some(next_lid) = self.top_visible_layer_id() {
                    self.dirty_layers |= layer_dirty_bit(next_lid);
                }
                return ShellAction::Redraw;
            }

            // Green traffic light: MAXIMIZE / RESTORE (`⤢`)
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
                self.dirty_layers |= layer_dirty_bit(win.layer_id);
                return ShellAction::Redraw;
            }

            // Titlebar drag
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

            // App Body interaction
            let body = window_body_rect(r);
            self.dirty_layers |= layer_dirty_bit(w.layer_id) | DIRTY_TOPBAR;
            return self.handle_app_click(w.app, body, x, y);
        }

        ShellAction::CursorMoved
    }

    fn handle_release(&mut self) -> ShellAction<'_> {
        let was_dragging = self.dragging_win.is_some();
        self.dragging_win = None;
        if self.swipe_active {
            self.swipe_active = false;
            self.osk_hover_key = None;
            if self.swipe_key_len >= 2 {
                let cands = self.resolve_swipe_top3();
                self.last_swype_cands = cands;
                if let Some(word) = cands[0] {
                    self.insert_swyped_word(word);
                }
            }
            self.swipe_pt_len = 0;
            self.swipe_key_len = 0;
            self.dirty_layers |= DIRTY_OSK;
            self.mark_typing_targets_dirty();
            return ShellAction::Redraw;
        }
        if was_dragging {
            ShellAction::TranslateOnly
        } else {
            ShellAction::None
        }
    }

    fn handle_phone_press(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        let scr = self.phone_screen_rect();
        if !contains(scr, x, y) {
            return ShellAction::None;
        }
        let home_bar = Rect {
            x: scr.x,
            y: scr.y + scr.h.saturating_sub(28),
            w: scr.w,
            h: 28,
        };
        if contains(home_bar, x, y) {
            self.phone_app = None;
            self.osk_visible = false;
            return ShellAction::Redraw;
        }
        let native = self.is_native_phone();
        if let Some(app) = self.phone_app {
            let hdr_y = scr.y + if native { 48 } else { 42 };
            let back_r = Rect {
                x: scr.x + 12,
                y: hdr_y,
                w: 76,
                h: 30,
            };
            if contains(back_r, x, y) {
                self.phone_app = None;
                self.osk_visible = false;
                return ShellAction::Redraw;
            }
            let kb_r = Rect {
                x: scr.x + scr.w.saturating_sub(46),
                y: hdr_y,
                w: 34,
                h: 30,
            };
            if contains(kb_r, x, y) {
                let next = !self.osk_visible;
                self.set_osk_visible(next, next);
                return ShellAction::Redraw;
            }
            let osk_reserve = if self.osk_visible { 236 } else { 0 };
            let body_y = hdr_y + 40;
            let body = Rect {
                x: scr.x + 14,
                y: body_y,
                w: scr.w.saturating_sub(28),
                h: (scr.y + scr.h).saturating_sub(body_y + 28 + osk_reserve),
            };
            return self.handle_app_click(app, body, x, y);
        }

        // Phone Home Screen: 4x2 squircle grid
        let clk_y = scr.y + if native { 62 } else { 48 };
        let grid_y = clk_y + 92 + 112 + if native { 36 } else { 22 };
        let row_step = if native { 104 } else { 92 };
        let cell_w = (scr.w.saturating_sub(24)) / 4;
        for (i, &app) in PHONE_GRID_APPS.iter().enumerate() {
            let col = (i % 4) as u32;
            let row = (i / 4) as u32;
            let icon_r = Rect {
                x: scr.x + 12 + col * cell_w + (cell_w.saturating_sub(58)) / 2,
                y: grid_y + row * row_step,
                w: 58,
                h: 58,
            };
            if contains(icon_r, x, y) {
                self.phone_app = Some(app);
                return ShellAction::Redraw;
            }
        }
        // Row 3: Dynamically discovered installed apps on Phone Home Screen
        let dyn_count = self.installed_app_count.min(4);
        let dyn_row_y = grid_y + 2 * row_step;
        let mdock_top = scr.y + scr.h.saturating_sub(106);
        if dyn_count > 0 && dyn_row_y + 82 <= mdock_top {
            for i in 0..dyn_count {
                let col = i as u32;
                let icon_r = Rect {
                    x: scr.x + 12 + col * cell_w + (cell_w.saturating_sub(58)) / 2,
                    y: dyn_row_y,
                    w: 58,
                    h: 58,
                };
                if contains(icon_r, x, y) {
                    return ShellAction::LaunchApp(self.installed_apps[i].exec_path_str());
                }
            }
        }
        // Mobile Bottom Dock (4 favorites)
        let dock_y = scr.y + scr.h.saturating_sub(106);
        let slot_w = (scr.w.saturating_sub(48)) / 4;
        for (i, &app) in PHONE_DOCK_FAVS.iter().enumerate() {
            let icon_r = Rect {
                x: scr.x + 24 + (i as u32) * slot_w + (slot_w.saturating_sub(52)) / 2,
                y: dock_y + 11,
                w: 52,
                h: 52,
            };
            if contains(icon_r, x, y) {
                self.phone_app = Some(app);
                return ShellAction::Redraw;
            }
        }
        ShellAction::Redraw
    }

    pub(crate) fn handle_app_click(
        &mut self,
        app: ShellApp,
        body: Rect,
        x: u32,
        y: u32,
    ) -> ShellAction<'_> {
        match app {
            ShellApp::Browser => self.handle_browser_click(body, x, y),
            ShellApp::Terminal => self.handle_terminal_click(body, x, y),
            ShellApp::Monitor => self.handle_monitor_click(body, x, y),
            ShellApp::Files => self.handle_files_click(body, x, y),
            ShellApp::Camera => self.handle_camera_click(body, x, y),
            ShellApp::Dialer => self.handle_dialer_click(body, x, y),
            ShellApp::Messages => self.handle_messages_click(body, x, y),
            ShellApp::Nearby => self.handle_nearby_click(body, x, y),
            ShellApp::Security => self.handle_security_click(body, x, y),
            ShellApp::Settings => self.handle_settings_click(body, x, y),
            ShellApp::Setup => self.handle_setup_click(body, x, y),
        }
    }

    fn handle_osk_press(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        let kr = self.osk_rect();
        let sug_y = kr.y + 8;
        if y >= sug_y && y <= sug_y + 26 {
            let suggestions = self.current_suggestion_labels();
            for (i, &w) in suggestions.iter().enumerate() {
                let sr = self.osk_suggestion_rect(i);
                if contains(sr, x, y) {
                    // Replace previously swyped word if tapping an alternate candidate!
                    if self.last_swype_inserted_len > 0 {
                        for _ in 0..self.last_swype_inserted_len {
                            let _ = self.handle_backspace();
                        }
                        self.last_swype_inserted_len = 0;
                    }
                    self.insert_word_plain(w, true);
                    self.swipe_active = false;
                    self.mark_typing_targets_dirty();
                    return ShellAction::Redraw;
                }
            }
        }
        if let Some(key_ch) = self.hit_osk_key(x, y) {
            self.osk_hover_key = Some(key_ch);
            self.last_swype_inserted_len = 0;
            match key_ch {
                0x08 => {
                    self.swipe_active = false;
                    return self.handle_backspace();
                }
                0x1B => {
                    self.swipe_active = false;
                    self.set_osk_visible(false, false);
                    return ShellAction::Redraw;
                }
                b'\n' => {
                    self.swipe_active = false;
                    return self.handle_enter();
                }
                0x0F => {
                    self.osk_shift = !self.osk_shift;
                    self.swipe_active = false;
                    return ShellAction::Redraw;
                }
                b' ' => {
                    self.swipe_active = false;
                    return self.insert_char(b' ');
                }
                c => {
                    self.record_swipe_point(x, y);
                    let out = if self.osk_shift {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    };
                    return self.insert_char(out);
                }
            }
        }
        ShellAction::Redraw
    }

    /// Distance-filtered sliding-ribbon trail recorder: NEVER stops following your finger/mouse!
    fn record_swipe_point(&mut self, x: u32, y: u32) {
        let kr = self.osk_rect();
        let cx = x.clamp(kr.x + 6, kr.x + kr.w.saturating_sub(6));
        let cy = y.clamp(kr.y + 38, kr.y + kr.h.saturating_sub(6));
        let should_push = if self.swipe_pt_len == 0 {
            true
        } else {
            let (lx, ly) = self.swipe_pts[self.swipe_pt_len - 1];
            lx.abs_diff(cx) + ly.abs_diff(cy) >= 8
        };
        if should_push {
            if self.swipe_pt_len == self.swipe_pts.len() {
                for i in 0..self.swipe_pts.len() - 1 {
                    self.swipe_pts[i] = self.swipe_pts[i + 1];
                }
                self.swipe_pts[self.swipe_pts.len() - 1] = (cx, cy);
            } else {
                self.swipe_pts[self.swipe_pt_len] = (cx, cy);
                self.swipe_pt_len += 1;
            }
        }
        if let Some(ch) = self.nearest_osk_alpha_key(cx, cy) {
            self.osk_hover_key = Some(ch);
            if self.swipe_key_len == 0 || self.swipe_keys[self.swipe_key_len - 1] != ch {
                if self.swipe_key_len < self.swipe_keys.len() {
                    self.swipe_keys[self.swipe_key_len] = ch;
                    self.swipe_key_len += 1;
                }
            }
        }
    }

    pub(crate) fn resolve_swipe_top3(&self) -> [Option<&'static str>; 3] {
        crate::swype::decode_top3(&self.swipe_keys[..self.swipe_key_len])
    }

    pub(crate) fn current_suggestion_labels(&self) -> [&'static str; 3] {
        let cands = if self.swipe_active && self.swipe_key_len >= 2 {
            self.resolve_swipe_top3()
        } else {
            self.last_swype_cands
        };
        [
            cands[0].unwrap_or("dinoforge"),
            cands[1].unwrap_or("netstat"),
            cands[2].unwrap_or("hello"),
        ]
    }

    fn mark_typing_targets_dirty(&mut self) {
        self.mark_focused_dirty();
        if self.mode == ShellMode::Desktop {
            for i in 0..self.win_count {
                if self.windows[i].open
                    && !self.windows[i].minimized
                    && matches!(
                        self.windows[i].app,
                        ShellApp::Terminal | ShellApp::Messages | ShellApp::Setup
                    )
                {
                    self.dirty_layers |= layer_dirty_bit(self.windows[i].layer_id);
                }
            }
        }
    }

    fn active_typing_app(&self) -> Option<ShellApp> {
        if self.oobe_fullscreen {
            return Some(ShellApp::Setup);
        }
        match self.mode {
            ShellMode::Phone => self.phone_app,
            ShellMode::Tablet => Some(if self.tablet_focus_right {
                self.tablet_secondary
            } else {
                self.tablet_primary
            }),
            ShellMode::Desktop => self.focused_app(),
        }
    }

    fn insert_swyped_word(&mut self, word: &str) {
        // Erase the single initial press char inserted on MouseDown before the glide
        let _ = self.handle_backspace();
        let add_space = !matches!(
            self.active_typing_app(),
            Some(ShellApp::Setup) if self.setup_step == 1
        );
        self.insert_word_plain(word, add_space);
    }

    fn insert_word_plain(&mut self, word: &str, trailing_space: bool) {
        let mut count = 0usize;
        for b in word.bytes() {
            let _ = self.insert_char(b);
            count += 1;
        }
        if trailing_space {
            let _ = self.insert_char(b' ');
            count += 1;
        }
        self.last_swype_inserted_len = count;
    }

    pub(crate) fn handle_setup_pin_digit(&mut self, ch: u8) -> ShellAction<'_> {
        if !ch.is_ascii_digit() {
            return ShellAction::Redraw;
        }
        if self.setup_pin_stage == 2 {
            // Re-entering starts a fresh PIN change cleanly
            self.setup_pin_stage = 0;
            self.setup_pin_buf_len = 0;
        }
        self.setup_pin_mismatch = false;
        if self.setup_pin_buf_len < crate::shell::PIN_DIGITS {
            self.setup_pin_buf[self.setup_pin_buf_len] = ch;
            self.setup_pin_buf_len += 1;
        }
        if self.setup_pin_buf_len == crate::shell::PIN_DIGITS {
            if self.setup_pin_stage == 0 {
                self.setup_pin_first = self.setup_pin_buf;
                self.setup_pin_buf = [0; 16];
                self.setup_pin_buf_len = 0;
                self.setup_pin_stage = 1;
            } else if self.setup_pin_stage == 1 {
                let n = crate::shell::PIN_DIGITS;
                if self.setup_pin_first[..n] == self.setup_pin_buf[..n] {
                    let mut pin_copy = [0u8; 16];
                    pin_copy[..n].copy_from_slice(&self.setup_pin_buf[..n]);
                    if let Ok(pin_str) = core::str::from_utf8(&pin_copy[..n]) {
                        self.enroll_pin(pin_str);
                    }
                    self.setup_pin_first = [0; 16];
                    self.setup_pin_buf = [0; 16];
                    self.setup_pin_buf_len = 0;
                    self.setup_pin_stage = 2;
                    return ShellAction::PinConfigured;
                } else {
                    self.setup_pin_first = [0; 16];
                    self.setup_pin_buf = [0; 16];
                    self.setup_pin_buf_len = 0;
                    self.setup_pin_stage = 0;
                    self.setup_pin_mismatch = true;
                }
            }
        }
        ShellAction::Redraw
    }

    pub(crate) fn handle_setup_pin_backspace(&mut self) -> ShellAction<'_> {
        if self.setup_pin_buf_len > 0 {
            self.setup_pin_buf_len -= 1;
            self.setup_pin_buf[self.setup_pin_buf_len] = 0;
        }
        self.setup_pin_mismatch = false;
        ShellAction::Redraw
    }

    fn insert_char(&mut self, ch: u8) -> ShellAction<'_> {
        let target = self.active_typing_app();
        match target {
            Some(ShellApp::Browser) => {
                if self.browser_url_len < self.browser_url.len() {
                    self.browser_url[self.browser_url_len] = ch;
                    self.browser_url_len += 1;
                }
            }
            Some(ShellApp::Setup) => match self.setup_step {
                0 => {
                    if self.device_name_len < self.device_name.len() {
                        self.device_name[self.device_name_len] = ch;
                        self.device_name_len += 1;
                    }
                }
                1 => {
                    if self.wifi_pass_len < self.wifi_pass.len() {
                        self.wifi_pass[self.wifi_pass_len] = ch;
                        self.wifi_pass_len += 1;
                    }
                }
                3 => return self.handle_setup_pin_digit(ch),
                _ => {}
            },
            Some(ShellApp::Messages) => {
                if self.msg_draft_len < self.msg_draft.len() {
                    self.msg_draft[self.msg_draft_len] = ch;
                    self.msg_draft_len += 1;
                }
            }
            Some(ShellApp::Dialer) => {
                if (ch.is_ascii_digit() || ch == b'*' || ch == b'#' || ch == b'+')
                    && self.dial_len < self.dial_buf.len()
                {
                    self.dial_buf[self.dial_len] = ch;
                    self.dial_len += 1;
                }
            }
            _ => {
                if self.term_input_len < self.term_input.len() {
                    self.term_input[self.term_input_len] = ch;
                    self.term_input_len += 1;
                }
            }
        }
        ShellAction::Redraw
    }

    fn handle_backspace(&mut self) -> ShellAction<'_> {
        let target = self.active_typing_app();
        match target {
            Some(ShellApp::Browser) if self.browser_url_len > 0 => self.browser_url_len -= 1,
            Some(ShellApp::Setup) => match self.setup_step {
                0 if self.device_name_len > 0 => self.device_name_len -= 1,
                1 if self.wifi_pass_len > 0 => self.wifi_pass_len -= 1,
                3 => return self.handle_setup_pin_backspace(),
                _ => {}
            },
            Some(ShellApp::Messages) if self.msg_draft_len > 0 => self.msg_draft_len -= 1,
            Some(ShellApp::Dialer) if self.dial_len > 0 => self.dial_len -= 1,
            _ if self.term_input_len > 0 => self.term_input_len -= 1,
            _ => {}
        }
        ShellAction::Redraw
    }

    fn handle_enter(&mut self) -> ShellAction<'_> {
        let target = self.active_typing_app();
        match target {
            Some(ShellApp::Browser) if self.browser_url_len > 0 => {
                let u = core::str::from_utf8(&self.browser_url[..self.browser_url_len])
                    .unwrap_or("");
                ShellAction::FetchUrl(u)
            }
            Some(ShellApp::Messages) if self.msg_draft_len > 0 => self.send_draft_message(),
            Some(ShellApp::Setup) => {
                if self.setup_step < 4 {
                    self.setup_step += 1;
                    if self.setup_step >= 2 && self.osk_visible {
                        self.set_osk_visible(false, false);
                    }
                }
                ShellAction::Redraw
            }
            _ if self.term_input_len > 0 => {
                self.term_last_exec_len = self.term_input_len;
                self.term_last_exec[..self.term_input_len]
                    .copy_from_slice(&self.term_input[..self.term_input_len]);
                self.term_input_len = 0;
                let cmd = core::str::from_utf8(&self.term_last_exec[..self.term_last_exec_len])
                    .unwrap_or("");
                if cmd.trim() == "clear" {
                    self.term_count = 0;
                    return ShellAction::Redraw;
                }
                ShellAction::SpawnCommand(cmd)
            }
            _ => ShellAction::None,
        }
    }

    pub(crate) fn send_draft_message(&mut self) -> ShellAction<'_> {
        self.msg_last_sent_len = self.msg_draft_len;
        self.msg_last_sent[..self.msg_draft_len]
            .copy_from_slice(&self.msg_draft[..self.msg_draft_len]);
        let mut tmp = [0u8; 44];
        tmp[..self.msg_draft_len].copy_from_slice(&self.msg_draft[..self.msg_draft_len]);
        let len = self.msg_draft_len;
        self.msg_draft_len = 0;
        if let Ok(s) = core::str::from_utf8(&tmp[..len]) {
            self.push_message(s, true);
        }
        let body =
            core::str::from_utf8(&self.msg_last_sent[..self.msg_last_sent_len]).unwrap_or("");
        ShellAction::SendSms { body }
    }
}
