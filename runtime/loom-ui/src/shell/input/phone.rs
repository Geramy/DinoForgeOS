//! Native portrait & framed phone touch navigation for `DinoShell`.

use crate::elements::element::contains;
use crate::layout::Rect;
use crate::shell::phone_view::{PHONE_DOCK_FAVS, PHONE_GRID_APPS};
use crate::shell::{DinoShell, ShellAction};

impl DinoShell {
    pub(crate) fn handle_phone_press(&mut self, x: u32, y: u32) -> ShellAction<'_> {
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
}
