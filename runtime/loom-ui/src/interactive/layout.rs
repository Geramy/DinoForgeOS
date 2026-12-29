//! Deterministic Flexbox layout geometry & hit-testing for `DesktopSession`.

use crate::interactive::state::DesktopSession;
use crate::interactive::types::MAX_WINDOWS;
use crate::layout::{FlexDir, Rect, Sizing, solve_flex};

impl DesktopSession {
    /// Axis-aligned rectangle hit test (`x in [r.x, r.x+r.w)`, `y in [r.y, r.y+r.h)`).
    #[inline]
    pub const fn hit_test(r: Rect, x: u32, y: u32) -> bool {
        x >= r.x
            && y >= r.y
            && x < r.x.saturating_add(r.w)
            && y < r.y.saturating_add(r.h)
    }

    /// Centered Login Greeter card rectangle.
    pub fn greeter_card_rect(&self) -> Rect {
        let card_w = (self.width / 2).clamp(240, 420);
        let card_h = (self.height / 2).clamp(130, 220);
        Rect {
            x: self.width.saturating_sub(card_w) / 2,
            y: self.height.saturating_sub(card_h) / 2,
            w: card_w,
            h: card_h,
        }
    }

    /// Clickable "UNLOCK" button rectangle inside the Login Greeter card.
    pub fn greeter_unlock_rect(&self) -> Rect {
        let card = self.greeter_card_rect();
        let btn_w = 104u32.min(card.w.saturating_sub(32));
        let btn_h = 26u32;
        Rect {
            x: card.x + card.w.saturating_sub(btn_w) / 2,
            y: card.y + card.h.saturating_sub(btn_h + 14),
            w: btn_w,
            h: btn_h,
        }
    }

    /// Top-level Workspace Flexbox layout: `[topbar, body, dock_row]`.
    pub(crate) fn workspace_rows(&self) -> [Rect; 3] {
        solve_flex(
            Rect { x: 0, y: 0, w: self.width, h: self.height },
            FlexDir::Column,
            8,
            10,
            [Sizing::Fixed(24), Sizing::Grow(1), Sizing::Fixed(32)],
        )
    }

    /// Clickable "LOCK" button in the Workspace top status bar.
    pub fn topbar_lock_rect(&self) -> Rect {
        let [topbar, _, _] = self.workspace_rows();
        let w = 52u32.min(topbar.w / 4);
        Rect {
            x: topbar.x + topbar.w.saturating_sub(w + 4),
            y: topbar.y + 3,
            w,
            h: topbar.h.saturating_sub(6),
        }
    }

    fn base_window_rect(&self) -> Rect {
        let [_, body, _] = self.workspace_rows();
        let [base_win, _] = solve_flex(
            body,
            FlexDir::Row,
            4,
            12,
            [Sizing::Percent(62), Sizing::Grow(1)],
        );
        base_win
    }

    /// Computes the clamped screen rectangle of window `idx` (when open).
    pub fn window_rect(&self, idx: usize) -> Option<Rect> {
        let win = self.windows.get(idx)?;
        if !win.open {
            return None;
        }
        let base_win = self.base_window_rect();
        let max_x = self.width.saturating_sub(base_win.w) as i32;
        let max_y = self.height.saturating_sub(base_win.h) as i32;
        let nx = (base_win.x as i32 + win.dx).clamp(0, max_x) as u32;
        let ny = (base_win.y as i32 + win.dy).clamp(0, max_y) as u32;
        Some(Rect {
            x: nx,
            y: ny,
            w: base_win.w,
            h: base_win.h,
        })
    }

    /// Computes the draggable titlebar rectangle of window `idx` (when open).
    pub fn window_titlebar_rect(&self, idx: usize) -> Option<Rect> {
        let win = self.window_rect(idx)?;
        Some(Rect {
            x: win.x.saturating_add(2),
            y: win.y.saturating_add(2),
            w: win.w.saturating_sub(4),
            h: 20u32.min(win.h),
        })
    }

    /// Focused Workspace main window rectangle after applying its drag offset `(win_dx, win_dy)`.
    pub fn main_window_rect(&self) -> Rect {
        self.window_rect(self.focused_window).unwrap_or_else(|| {
            let base_win = self.base_window_rect();
            let max_x = self.width.saturating_sub(base_win.w) as i32;
            let max_y = self.height.saturating_sub(base_win.h) as i32;
            let nx = (base_win.x as i32 + self.win_dx).clamp(0, max_x) as u32;
            let ny = (base_win.y as i32 + self.win_dy).clamp(0, max_y) as u32;
            Rect {
                x: nx,
                y: ny,
                w: base_win.w,
                h: base_win.h,
            }
        })
    }

    /// Draggable titlebar rectangle at the top of the focused Workspace main window.
    pub fn main_titlebar_rect(&self) -> Rect {
        let win = self.main_window_rect();
        Rect {
            x: win.x.saturating_add(2),
            y: win.y.saturating_add(2),
            w: win.w.saturating_sub(4),
            h: 20u32.min(win.h),
        }
    }

    /// Floating Dock container rectangle.
    pub(crate) fn dock_container_rect(&self) -> Rect {
        let [_, _, dock_row] = self.workspace_rows();
        let min_w = 240u32.min(dock_row.w);
        let dock_w = ((dock_row.w * 68) / 100).clamp(min_w, dock_row.w);
        Rect {
            x: dock_row.x + dock_row.w.saturating_sub(dock_w) / 2,
            y: dock_row.y,
            w: dock_w,
            h: dock_row.h,
        }
    }

    /// Four clickable Dock button rectangles solved directly by `solve_flex`,
    /// ordered `[Terminal, Files, Security, GpuDma]`.
    pub fn dock_button_rects(&self) -> [Rect; 4] {
        solve_flex(
            self.dock_container_rect(),
            FlexDir::Row,
            4,
            6,
            [Sizing::Grow(1), Sizing::Grow(1), Sizing::Grow(1), Sizing::Grow(1)],
        )
    }

    /// Returns indices of open windows sorted by ascending `z_order` (bottom to top).
    pub(crate) fn open_windows_z_sorted(&self) -> ([usize; MAX_WINDOWS], usize) {
        let mut order = [0usize; MAX_WINDOWS];
        let mut n = 0usize;
        for (i, w) in self.windows.iter().enumerate() {
            if w.open {
                order[n] = i;
                n += 1;
            }
        }
        for i in 1..n {
            let mut j = i;
            while j > 0 && self.windows[order[j - 1]].z_order > self.windows[order[j]].z_order {
                order.swap(j - 1, j);
                j -= 1;
            }
        }
        (order, n)
    }
}
