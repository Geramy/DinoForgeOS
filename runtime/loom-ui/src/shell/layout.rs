//! Retained-layer placement geometry and OSK keyboard avoidance for `DinoShell`.

use crate::layout::Rect;
use crate::shell::state::DinoShell;
use crate::shell::types::{
    LAYER_DOCK, LAYER_MENU, LAYER_OSK, LAYER_SHADOW_PAD, LAYER_TOPBAR, LAYER_WIN_BASE,
    MAX_SHELL_WINDOWS, ShellMode, ShellWindow,
};

impl DinoShell {
    /// Computes a window's effective on-screen `Rect` with iOS/Android-style keyboard avoidance:
    /// when the Swype OSK is open, the focused window smoothly lifts & fits ABOVE `osk_rect().y`
    /// so text inputs and action buttons are never covered by the keyboard!
    pub fn window_visual_rect(&self, win: &ShellWindow, is_focused: bool) -> Rect {
        let mut r = win.rect;
        if self.osk_visible && is_focused && self.mode == ShellMode::Desktop && !self.oobe_fullscreen {
            let limit_bottom = self.osk_rect().y.saturating_sub(10);
            let min_top = 42u32;
            if r.y.saturating_add(r.h) > limit_bottom {
                let overflow = r.y.saturating_add(r.h).saturating_sub(limit_bottom);
                r.y = r.y.saturating_sub(overflow).max(min_top);
                if r.y.saturating_add(r.h) > limit_bottom {
                    r.h = limit_bottom.saturating_sub(r.y).max(200);
                }
            }
        }
        r
    }

    /// Returns `(origin_x, origin_y, width, height, visible, z_order)` for retained layer `1..=14`.
    pub fn layer_placement(&self, layer_id: u32) -> (u32, u32, u32, u32, bool, u32) {
        let pad = LAYER_SHADOW_PAD;
        let native_phone = self.mode == ShellMode::Phone && self.is_native_phone();
        match layer_id {
            LAYER_TOPBAR => {
                if native_phone || self.oobe_fullscreen || self.locked {
                    return (0, 0, 0, 0, false, 13);
                }
                let r = self.top_bar_rect();
                (r.x, r.y, r.w, r.h, true, 13)
            }
            LAYER_DOCK => {
                if self.mode != ShellMode::Desktop || self.oobe_fullscreen || self.locked {
                    return (0, 0, 0, 0, false, 12);
                }
                let d = self.dock_rect();
                let top_extra = 38u32;
                let ox = d.x.saturating_sub(pad);
                let oy = d.y.saturating_sub(top_extra);
                let lw = (d.w + pad * 2).min(self.width.saturating_sub(ox));
                let lh = (d.h + top_extra + pad).min(self.height.saturating_sub(oy));
                (ox, oy, lw, lh, true, 12)
            }
            LAYER_OSK => {
                if !self.osk_visible || self.locked {
                    return (0, 0, 0, 0, false, 14);
                }
                let k = self.osk_rect();
                let ox = k.x.saturating_sub(pad);
                let oy = k.y.saturating_sub(pad);
                let lw = (k.w + pad * 2).min(self.width.saturating_sub(ox));
                let lh = (k.h + pad * 2).min(self.height.saturating_sub(oy));
                (ox, oy, lw, lh, true, 14)
            }
            LAYER_MENU => {
                if self.locked {
                    return (0, 0, 0, 0, false, 15);
                }
                if let Some(m) = self.active_menu_rect() {
                    let ox = m.x.saturating_sub(pad);
                    let oy = m.y.saturating_sub(pad);
                    let lw = (m.w + pad * 2).min(self.width.saturating_sub(ox));
                    let lh = (m.h + pad * 2).min(self.height.saturating_sub(oy));
                    (ox, oy, lw, lh, true, 15)
                } else {
                    (0, 0, 0, 0, false, 15)
                }
            }
            id if (LAYER_WIN_BASE..LAYER_WIN_BASE + MAX_SHELL_WINDOWS as u32).contains(&id) => {
                if self.locked {
                    if id == LAYER_WIN_BASE {
                        return (0, 0, self.width, self.height, true, 2);
                    }
                    return (0, 0, 0, 0, false, 1);
                }
                if self.oobe_fullscreen {
                    if id == LAYER_WIN_BASE {
                        let c = self.oobe_card_rect();
                        let ox = c.x.saturating_sub(pad);
                        let oy = c.y.saturating_sub(pad);
                        let lw = (c.w + pad * 2).min(self.width.saturating_sub(ox));
                        let lh = (c.h + pad * 2).min(self.height.saturating_sub(oy));
                        return (ox, oy, lw, lh, true, 2);
                    }
                    return (0, 0, 0, 0, false, 1);
                }
                if self.mode == ShellMode::Phone {
                    if id == LAYER_WIN_BASE {
                        if native_phone {
                            return (0, 0, self.width, self.height, true, 2);
                        }
                        let ch = self.phone_chassis_rect();
                        let ox = ch.x.saturating_sub(pad);
                        let oy = ch.y.saturating_sub(pad);
                        let lw = (ch.w + pad * 2).min(self.width.saturating_sub(ox));
                        let lh = (ch.h + pad * 2).min(self.height.saturating_sub(oy));
                        return (ox, oy, lw, lh, true, 2);
                    }
                    return (0, 0, 0, 0, false, 1);
                }
                if self.mode == ShellMode::Tablet {
                    if id == LAYER_WIN_BASE {
                        return (0, 0, self.width, self.height, true, 2);
                    }
                    return (0, 0, 0, 0, false, 1);
                }
                let top_vis = self.top_visible_window_idx();
                for i in 0..self.win_count {
                    let w = &self.windows[i];
                    if w.layer_id == id {
                        let vis = w.open && !w.minimized;
                        if !vis {
                            return (0, 0, 0, 0, false, 1 + i as u32);
                        }
                        let vr = self.window_visual_rect(w, top_vis == Some(i));
                        let ox = vr.x.saturating_sub(pad);
                        let oy = vr.y.saturating_sub(pad);
                        let lw = (vr.w + pad * 2).min(self.width.saturating_sub(ox));
                        let lh = (vr.h + pad * 2).min(self.height.saturating_sub(oy));
                        return (ox, oy, lw, lh, true, 1 + i as u32);
                    }
                }
                (0, 0, 0, 0, false, 1)
            }
            _ => (0, 0, 0, 0, false, 0),
        }
    }
}
