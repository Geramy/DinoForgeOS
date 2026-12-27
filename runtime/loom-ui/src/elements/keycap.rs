//! Reusable keyboard keycap, Swype suggestion pill, and sliding-ribbon glowing trail renderer.

use crate::elements::primitives::draw_pill;
use crate::layout::Rect;
use crate::shell::ModernFrame;
use runtime_abi::syscall::{GFX_OP_LINE, GFX_OP_ROUNDED_RECT, LoomGfxCmd};

/// Draws a rounded floating keyboard keycap with active/hover cyan highlight.
pub fn draw_keycap<'a>(f: &mut ModernFrame<'a>, r: Rect, label: &'static str, active: bool) {
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ROUNDED_RECT,
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: 8,
        color0: if active { 0x38BDF866 } else { 0x1E293BE8 },
        color1: if active { 0x0284C766 } else { 0x151E30E8 },
    });
    f.push_text_centered(
        r,
        if active { 0xFFFFFFFF } else { 0xE2E8F0FF },
        if label.len() > 2 { 12 } else { 14 },
        active,
        label,
    );
}

/// Draws a Swype word-prediction suggestion pill above the QWERTY rows.
pub fn draw_suggestion_pill<'a>(
    f: &mut ModernFrame<'a>,
    r: Rect,
    word: &'a str,
    highlight: bool,
) {
    draw_pill(
        f,
        r,
        10,
        if highlight { 0x38BDF844 } else { 0x162238D8 },
        if highlight { 0xFFFFFFFF } else { 0x38BDF8FF },
        12,
        highlight,
        word,
    );
}

/// Draws a smooth fading electric-cyan sliding-ribbon Swype trail over up to 48 sampled points.
pub fn draw_swype_trail<'a>(f: &mut ModernFrame<'a>, pts: &[(u32, u32)]) {
    let n = pts.len();
    if n < 2 {
        return;
    }
    for i in 1..n {
        let (x0, y0) = pts[i - 1];
        let (x1, y1) = pts[i];
        let alpha = ((i * 220 / n) + 35).min(255) as u32;
        let thick = if i + 6 >= n { 4 } else { 3 };
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_LINE,
            x: x0,
            y: y0,
            w: x1,
            h: y1,
            radius: thick,
            color0: 0x38BDF800 | alpha,
            color1: 0x2DD4BF00 | (alpha / 2),
        });
    }
}
