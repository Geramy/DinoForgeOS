//! Input event controller (mouse, touch, keyboard, drag) for `DesktopSession`.

use crate::interactive::state::DesktopSession;
use crate::interactive::types::{AppTab, MAX_WINDOWS, SessionMode, UiAction, UiInputEvent};

impl DesktopSession {
    /// Processes an input event, updates desktop & multi-window state, and returns `UiAction`.
    pub fn handle_event(&mut self, ev: UiInputEvent) -> UiAction {
        match ev {
            UiInputEvent::MouseMove { x, y } => {
                let nx = x.min(self.width.saturating_sub(1));
                let ny = y.min(self.height.saturating_sub(1));
                self.cursor_x = nx;
                self.cursor_y = ny;
                self.refresh_cursor_label();

                if self.mode == SessionMode::Workspace && self.dragging {
                    let dx = nx as i32 - self.drag_start_x as i32;
                    let dy = ny as i32 - self.drag_start_y as i32;
                    let lim_x = self.width as i32;
                    let lim_y = self.height as i32;
                    let new_dx = (self.drag_start_dx + dx).clamp(-lim_x, lim_x);
                    let new_dy = (self.drag_start_dy + dy).clamp(-lim_y, lim_y);
                    let win_idx = self.dragging_window.unwrap_or(self.focused_window);
                    if win_idx < MAX_WINDOWS {
                        self.windows[win_idx].dx = new_dx;
                        self.windows[win_idx].dy = new_dy;
                    }
                    self.win_dx = new_dx;
                    self.win_dy = new_dy;
                }
                UiAction::Redraw
            }
            UiInputEvent::MouseButton { left, pressed } => {
                if !left {
                    return UiAction::None;
                }
                self.left_down = pressed;
                if !pressed {
                    if self.dragging {
                        self.dragging = false;
                        self.dragging_window = None;
                        return UiAction::Redraw;
                    }
                    return UiAction::None;
                }

                match self.mode {
                    SessionMode::LoginGreeter => {
                        if Self::hit_test(self.greeter_unlock_rect(), self.cursor_x, self.cursor_y)
                        {
                            UiAction::UnlockAttempt
                        } else {
                            UiAction::None
                        }
                    }
                    SessionMode::Workspace => {
                        if Self::hit_test(self.topbar_lock_rect(), self.cursor_x, self.cursor_y) {
                            return UiAction::LockVault;
                        }
                        let dock_rects = self.dock_button_rects();
                        let tabs = [
                            AppTab::Terminal,
                            AppTab::Files,
                            AppTab::Security,
                            AppTab::GpuDma,
                        ];
                        for (rect, tab) in dock_rects.iter().zip(tabs.iter()) {
                            if Self::hit_test(*rect, self.cursor_x, self.cursor_y) {
                                self.open_window(*tab);
                                return UiAction::Redraw;
                            }
                        }

                        let (sorted, count) = self.open_windows_z_sorted();
                        for pos in (0..count).rev() {
                            let idx = sorted[pos];
                            if let Some(wrect) = self.window_rect(idx)
                                && Self::hit_test(wrect, self.cursor_x, self.cursor_y)
                            {
                                self.focus_window(idx);
                                if let Some(tb) = self.window_titlebar_rect(idx)
                                    && Self::hit_test(tb, self.cursor_x, self.cursor_y)
                                {
                                    self.dragging = true;
                                    self.dragging_window = Some(idx);
                                    self.drag_start_x = self.cursor_x;
                                    self.drag_start_y = self.cursor_y;
                                    self.drag_start_dx = self.windows[idx].dx;
                                    self.drag_start_dy = self.windows[idx].dy;
                                }
                                return UiAction::Redraw;
                            }
                        }
                        UiAction::None
                    }
                }
            }
            UiInputEvent::KeyChar(ch) => {
                if !(0x20..=0x7E).contains(&ch) {
                    return UiAction::None;
                }
                match self.mode {
                    SessionMode::LoginGreeter => {
                        if self.pass_len < self.pass_buf.len() {
                            self.pass_buf[self.pass_len] = ch;
                            self.pass_len += 1;
                            UiAction::Redraw
                        } else {
                            UiAction::None
                        }
                    }
                    SessionMode::Workspace => {
                        if self.active_tab == AppTab::Terminal && self.cmd_len < self.cmd_buf.len()
                        {
                            self.cmd_buf[self.cmd_len] = ch;
                            self.cmd_len += 1;
                            UiAction::Redraw
                        } else {
                            UiAction::None
                        }
                    }
                }
            }
            UiInputEvent::KeyBackspace => match self.mode {
                SessionMode::LoginGreeter => {
                    if self.pass_len > 0 {
                        self.pass_len -= 1;
                        self.pass_buf[self.pass_len] = 0;
                        UiAction::Redraw
                    } else {
                        UiAction::None
                    }
                }
                SessionMode::Workspace => {
                    if self.active_tab == AppTab::Terminal && self.cmd_len > 0 {
                        self.cmd_len -= 1;
                        self.cmd_buf[self.cmd_len] = 0;
                        UiAction::Redraw
                    } else {
                        UiAction::None
                    }
                }
            },
            UiInputEvent::KeyEnter => match self.mode {
                SessionMode::LoginGreeter => UiAction::UnlockAttempt,
                SessionMode::Workspace => {
                    if self.active_tab == AppTab::Terminal && self.submit_command().is_some() {
                        UiAction::RunCommand
                    } else {
                        UiAction::None
                    }
                }
            },
            UiInputEvent::TouchDown { x, y } => {
                let _ = self.handle_event(UiInputEvent::MouseMove { x, y });
                self.handle_event(UiInputEvent::MouseButton {
                    left: true,
                    pressed: true,
                })
            }
            UiInputEvent::TouchMove { x, y } => self.handle_event(UiInputEvent::MouseMove { x, y }),
            UiInputEvent::TouchUp { x, y } => {
                let _ = self.handle_event(UiInputEvent::MouseMove { x, y });
                self.handle_event(UiInputEvent::MouseButton {
                    left: true,
                    pressed: false,
                })
            }
            UiInputEvent::SideButton { .. } => UiAction::None,
        }
    }
}
