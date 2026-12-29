//! Adaptive layout geometry helpers for `DinoForge Store` (`ShellApp::Store`).

use crate::layout::Rect;
use crate::shell::DinoShell;

impl DinoShell {
    pub(crate) fn store_tab_rects(&self, body: Rect) -> [Rect; 3] {
        let y = body.y + 30;
        let gap = 8u32;
        let w = (body.w.saturating_sub(gap * 2)) / 3;
        [
            Rect { x: body.x, y, w, h: 28 },
            Rect { x: body.x + w + gap, y, w, h: 28 },
            Rect { x: body.x + (w + gap) * 2, y, w, h: 28 },
        ]
    }

    pub(crate) fn store_panes(&self, body: Rect) -> (Rect, Rect) {
        let top = body.y + 66;
        let h = body.h.saturating_sub(66);
        if body.w >= 460 {
            let lw = (body.w * 40 / 100).clamp(170, 240);
            let left = Rect { x: body.x, y: top, w: lw, h };
            let right = Rect {
                x: body.x + lw + 12,
                y: top,
                w: body.w.saturating_sub(lw + 12),
                h,
            };
            (left, right)
        } else {
            let lh = (h * 40 / 100).clamp(120, 172);
            let left = Rect { x: body.x, y: top, w: body.w, h: lh };
            let right = Rect {
                x: body.x,
                y: top + lh + 10,
                w: body.w,
                h: h.saturating_sub(lh + 10),
            };
            (left, right)
        }
    }

    pub(crate) fn store_action_rects(&self, detail: Rect) -> (Rect, Rect, Rect) {
        let btn_y = detail.y + detail.h.saturating_sub(38);
        let half = (detail.w.saturating_sub(34)) / 2;
        let primary = Rect {
            x: detail.x + 12,
            y: btn_y,
            w: half,
            h: 30,
        };
        let rollback = Rect {
            x: detail.x + 22 + half,
            y: btn_y,
            w: half,
            h: 30,
        };
        let consent = Rect {
            x: detail.x + 12,
            y: detail.y + 102,
            w: detail.w.saturating_sub(24),
            h: 24,
        };
        (primary, rollback, consent)
    }

    pub(crate) fn store_dpk_rects(&self, body: Rect) -> (Rect, Rect) {
        let card = Rect {
            x: body.x,
            y: body.y + 66,
            w: body.w,
            h: body.h.saturating_sub(66),
        };
        let input = Rect {
            x: card.x + 14,
            y: card.y + 46,
            w: card.w.saturating_sub(28),
            h: 32,
        };
        let btn = Rect {
            x: card.x + 14,
            y: card.y + card.h.saturating_sub(46),
            w: card.w.saturating_sub(28),
            h: 32,
        };
        (input, btn)
    }
}
