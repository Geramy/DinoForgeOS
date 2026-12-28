//! Core zero-allocation UI element primitives: buttons, pills, cards, progress bars,
//! toggle switches, app squircles, and geometry/string helpers.

use crate::layout::Rect;
use crate::shell::{ModernFrame, ShellApp};
use runtime_abi::syscall::{GFX_OP_CIRCLE, GFX_OP_ICON, GFX_OP_ROUNDED_RECT, ICON_DINO, LoomGfxCmd};

/// Draws a rounded button with optional 2-stop vertical gradient and centered styled label.
#[allow(clippy::too_many_arguments)]
pub fn draw_button<'a>(
    f: &mut ModernFrame<'a>,
    r: Rect,
    radius: u32,
    c0: u32,
    c1: u32,
    text_rgba: u32,
    size_px: u32,
    bold: bool,
    label: &'a str,
) {
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ROUNDED_RECT,
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius,
        color0: c0,
        color1: c1,
    });
    if !label.is_empty() {
        f.push_text_centered(r, text_rgba, size_px, bold, label);
    }
}

/// Draws a compact capsule/pill badge with centered text.
#[allow(clippy::too_many_arguments)]
pub fn draw_pill<'a>(
    f: &mut ModernFrame<'a>,
    r: Rect,
    radius: u32,
    bg_rgba: u32,
    text_rgba: u32,
    size_px: u32,
    bold: bool,
    label: &'a str,
) {
    draw_button(f, r, radius, bg_rgba, 0, text_rgba, size_px, bold, label);
}

/// Draws a rounded surface card with optional vertical gradient (`c1 = 0` for solid fill).
pub fn draw_card<'a>(f: &mut ModernFrame<'a>, r: Rect, radius: u32, c0: u32, c1: u32) {
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ROUNDED_RECT,
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius,
        color0: c0,
        color1: c1,
    });
}

/// Draws a smooth rounded progress bar filled to `pct` (`0..=100`).
#[allow(clippy::too_many_arguments)]
pub fn draw_progress_bar<'a>(
    f: &mut ModernFrame<'a>,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    pct: u32,
    c0: u32,
    c1: u32,
) {
    let r = h / 2;
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ROUNDED_RECT,
        x,
        y,
        w,
        h,
        radius: r,
        color0: 0xFFFFFF1A,
        color1: 0,
    });
    let fw = ((w * pct.min(100)) / 100).max(h);
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ROUNDED_RECT,
        x,
        y,
        w: fw,
        h,
        radius: r,
        color0: c0,
        color1: c1,
    });
}

/// Draws an iOS/macOS-style pill toggle switch with sliding white thumb.
pub fn draw_toggle_switch<'a>(f: &mut ModernFrame<'a>, x: u32, y: u32, on: bool) {
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ROUNDED_RECT,
        x,
        y,
        w: 44,
        h: 24,
        radius: 12,
        color0: if on { 0x34D399FF } else { 0x334155FF },
        color1: if on { 0x059669FF } else { 0x1E293BFF },
    });
    let knob_x = if on { x + 22 } else { x + 2 };
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_CIRCLE,
        x: knob_x,
        y: y + 2,
        w: 20,
        h: 20,
        radius: 0,
        color0: 0xFFFFFFFF,
        color1: 0,
    });
}

/// Draws a gradient rounded squircle icon for a `ShellApp`.
pub fn draw_app_squircle<'a>(f: &mut ModernFrame<'a>, r: Rect, app: ShellApp) {
    let (g0, g1, ic0, ic1) = app.squircle_theme();
    let rad = (r.w * 26 / 100).clamp(10, 18);
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ROUNDED_RECT,
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: rad,
        color0: g0,
        color1: g1,
    });
    let pad = (r.w * 20 / 100).max(6);
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ICON,
        x: r.x + pad,
        y: r.y + pad,
        w: r.w.saturating_sub(pad * 2),
        h: r.h.saturating_sub(pad * 2),
        radius: app.icon_id(),
        color0: ic0,
        color1: ic1,
    });
}

/// Draws a gradient rounded squircle icon for a dynamically discovered app.
pub fn draw_installed_app_squircle<'a>(
    f: &mut ModernFrame<'a>,
    r: Rect,
    icon_id: u32,
    accent_rgba: u32,
) {
    let top = if accent_rgba == 0 { 0x38BDF8FF } else { accent_rgba };
    let r_ch = ((top >> 24) & 0xFF) * 58 / 100;
    let g_ch = ((top >> 16) & 0xFF) * 58 / 100;
    let b_ch = ((top >> 8) & 0xFF) * 68 / 100;
    let bottom = (r_ch << 24) | (g_ch << 16) | (b_ch << 8) | 0xFF;
    let rad = (r.w * 26 / 100).clamp(10, 18);
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ROUNDED_RECT,
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: rad,
        color0: top,
        color1: bottom,
    });
    let pad = (r.w * 20 / 100).max(6);
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ICON,
        x: r.x + pad,
        y: r.y + pad,
        w: r.w.saturating_sub(pad * 2),
        h: r.h.saturating_sub(pad * 2),
        radius: if icon_id == 0 { ICON_DINO } else { icon_id },
        color0: 0xFFFFFFFF,
        color1: 0xE0F2FEFF,
    });
}

/// Inclusive-start / exclusive-end hit test of `(x, y)` inside `r`.
#[inline]
pub const fn contains(r: Rect, x: u32, y: u32) -> bool {
    x >= r.x && y >= r.y && x < r.x.saturating_add(r.w) && y < r.y.saturating_add(r.h)
}

/// Copies a UTF-8 string into a fixed-size byte buffer, returning the copied length.
#[inline]
pub fn copy_str(s: &str, dst: &mut [u8]) -> usize {
    let bytes = s.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
    n
}
