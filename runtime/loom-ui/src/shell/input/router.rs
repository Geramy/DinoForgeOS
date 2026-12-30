//! Top-level input router, release handler, and app click dispatch for `DinoShell`.

use crate::elements::window_chrome::window_body_rect;
use crate::interactive::UiInputEvent;
use crate::layout::Rect;
use crate::shell::{
    DIRTY_ALL, DIRTY_OSK, DinoShell, LAYER_WIN_BASE, ShellAction, ShellApp, ShellMode,
    layer_dirty_bit,
};
use runtime_abi::syscall::{WIN_EV_MOUSE_BUTTON, WIN_EV_TOUCH_UP, WindowEventMsg};

impl DinoShell {
    pub fn handle_event(&mut self, ev: UiInputEvent) -> ShellAction<'_> {
        match ev {
            UiInputEvent::MouseMove { x, y } => self.handle_mouse_move(x, y),
            UiInputEvent::TouchMove { x, y } => self.handle_touch_move(x, y),
            UiInputEvent::MouseButton {
                left: true,
                pressed: true,
            } => {
                self.pointer_down = true;
                self.handle_press(self.cursor_x, self.cursor_y, false)
            }
            UiInputEvent::TouchDown { x, y } => {
                self.cursor_x = x.min(self.width.saturating_sub(1));
                self.cursor_y = y.min(self.height.saturating_sub(1));
                self.pointer_down = true;
                match self.handle_press(self.cursor_x, self.cursor_y, true) {
                    ShellAction::None => ShellAction::CursorMoved,
                    act => act,
                }
            }
            UiInputEvent::MouseButton {
                left: true,
                pressed: false,
            } => {
                self.pointer_down = false;
                self.handle_release(false)
            }
            UiInputEvent::TouchUp { x, y } => {
                self.cursor_x = x.min(self.width.saturating_sub(1));
                self.cursor_y = y.min(self.height.saturating_sub(1));
                self.pointer_down = false;
                self.handle_release(true)
            }
            UiInputEvent::KeyChar(ch) => {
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
            UiInputEvent::HwButton { key, pressed: true } => match key {
                2 => {
                    self.volume_pct = (self.volume_pct.saturating_add(10)).min(100);
                    self.dirty_layers |= if self.oobe_fullscreen || self.locked {
                        DIRTY_ALL
                    } else {
                        crate::shell::DIRTY_TOPBAR | crate::shell::DIRTY_MENU
                    };
                    ShellAction::Redraw
                }
                3 => {
                    self.volume_pct = self.volume_pct.saturating_sub(10);
                    self.dirty_layers |= if self.oobe_fullscreen || self.locked {
                        DIRTY_ALL
                    } else {
                        crate::shell::DIRTY_TOPBAR | crate::shell::DIRTY_MENU
                    };
                    ShellAction::Redraw
                }
                1 => {
                    if self.locked {
                        self.dirty_layers |= DIRTY_ALL;
                    } else if self.pin_configured {
                        self.lock_now();
                    } else {
                        self.open_menu = if self.open_menu == crate::shell::menus::MenuOpen::ControlCenter {
                            crate::shell::menus::MenuOpen::None
                        } else {
                            crate::shell::menus::MenuOpen::ControlCenter
                        };
                        self.dirty_layers |= crate::shell::DIRTY_TOPBAR | crate::shell::DIRTY_MENU;
                    }
                    ShellAction::Redraw
                }
                _ => ShellAction::None,
            },
            _ => ShellAction::None,
        }
    }

    pub(crate) fn is_typing_target_focused(&self) -> bool {
        if self.oobe_fullscreen {
            return true;
        }
        if self.mode == ShellMode::Desktop && self.focused_external_window_id().is_some() {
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
                    | ShellApp::Store
            )
        )
    }

    pub(crate) fn mark_focused_dirty(&mut self) {
        if self.oobe_fullscreen || self.mode == ShellMode::Phone || self.mode == ShellMode::Tablet {
            self.dirty_layers |= layer_dirty_bit(LAYER_WIN_BASE);
        } else if let Some(lid) = self.top_visible_layer_id() {
            self.dirty_layers |= layer_dirty_bit(lid);
        } else {
            self.dirty_layers |= DIRTY_ALL;
        }
    }

    pub(crate) fn handle_release(&mut self, is_touch: bool) -> ShellAction<'_> {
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
        if !was_dragging && self.ext_pointer_wid != 0 {
            let wid = self.ext_pointer_wid;
            self.ext_pointer_wid = 0;
            let top_vis = self.top_visible_window_idx();
            let (lx, ly) =
                if let Some(i) = (0..self.win_count).find(|&idx| self.window_ext_id[idx] == wid) {
                    let r = self.window_visual_rect(&self.windows[i], top_vis == Some(i));
                    let body = window_body_rect(r);
                    (
                        self.cursor_x.saturating_sub(body.x).min(body.w.saturating_sub(1)),
                        self.cursor_y.saturating_sub(body.y).min(body.h.saturating_sub(1)),
                    )
                } else {
                    (0, 0)
                };
            if is_touch {
                let _ = self.external_windows.push_shell_input(
                    wid,
                    WindowEventMsg {
                        kind: WIN_EV_TOUCH_UP,
                        window_id: wid,
                        a: lx,
                        b: ly,
                        mods: 0,
                        _pad: 0,
                        timestamp_ns: 0,
                    },
                );
            } else {
                let _ = self.external_windows.push_shell_input(
                    wid,
                    WindowEventMsg {
                        kind: WIN_EV_MOUSE_BUTTON,
                        window_id: wid,
                        a: 0,
                        b: 0,
                        mods: 0,
                        _pad: 0,
                        timestamp_ns: 0,
                    },
                );
            }
            return ShellAction::None;
        }
        self.ext_pointer_wid = 0;
        if was_dragging {
            ShellAction::TranslateOnly
        } else {
            ShellAction::None
        }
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
            ShellApp::Store => self.handle_store_click(body, x, y),
        }
    }

    pub(crate) fn active_typing_app(&self) -> Option<ShellApp> {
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
}
