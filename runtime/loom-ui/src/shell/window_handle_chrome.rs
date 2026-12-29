//! Liquid Glass window chrome renderer for external client windows.

use crate::elements::window_chrome::window_body_rect;
use crate::layout::Rect;
use crate::shell::ModernFrame;
use runtime_abi::syscall::{
    GFX_OP_CIRCLE, GFX_OP_GLASS_PANEL, GFX_OP_ICON, GFX_OP_RECT, GFX_OP_ROUNDED_RECT,
    GFX_OP_SHADOW, ICON_BROWSER, ICON_CLOSE, ICON_DINO, ICON_MAXIMIZE, ICON_MINIMIZE, LoomGfxCmd,
};
use runtime_loom_gfx::measure_text;

/// Renders Liquid Glass window chrome (elevation shadow, frosted glass rounded frame with
/// zero muddy outer halos, macOS traffic lights `×`/`−`/`+`, centered title, and hairline
/// divider) around an external client surface, returning the client content body `Rect`.
pub fn draw_external_window_chrome<'a>(
    f: &mut ModernFrame<'a>,
    r: Rect,
    title: &'a str,
    focused: bool,
    glass_blur: bool,
    tl_hover: bool,
) -> Rect {
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_SHADOW,
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: 20,
        color0: if focused { 0x000000A8 } else { 0x0000005C },
        color1: if focused { 20 } else { 14 },
    });

    f.push_cmd(LoomGfxCmd {
        op: if glass_blur {
            GFX_OP_GLASS_PANEL
        } else {
            GFX_OP_ROUNDED_RECT
        },
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: 20,
        color0: if focused { 0x0C1528DE } else { 0x09101FCC },
        color1: if focused { 0xFFFFFF18 } else { 0xFFFFFF0C },
    });

    let red_col = if focused || tl_hover { 0xFF5F57FF } else { 0x475569FF };
    let yel_col = if focused || tl_hover { 0xFEBC2EFF } else { 0x475569FF };
    let grn_col = if focused || tl_hover { 0x28C840FF } else { 0x475569FF };

    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_CIRCLE,
        x: r.x + 13,
        y: r.y + 12,
        w: 13,
        h: 13,
        radius: 0,
        color0: red_col,
        color1: 0,
    });
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_CIRCLE,
        x: r.x + 33,
        y: r.y + 12,
        w: 13,
        h: 13,
        radius: 0,
        color0: yel_col,
        color1: 0,
    });
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_CIRCLE,
        x: r.x + 53,
        y: r.y + 12,
        w: 13,
        h: 13,
        radius: 0,
        color0: grn_col,
        color1: 0,
    });

    if tl_hover {
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: r.x + 14,
            y: r.y + 13,
            w: 11,
            h: 11,
            radius: ICON_CLOSE,
            color0: 0x4A0404FF,
            color1: 0,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: r.x + 34,
            y: r.y + 13,
            w: 11,
            h: 11,
            radius: ICON_MINIMIZE,
            color0: 0x5C3A00FF,
            color1: 0,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: r.x + 54,
            y: r.y + 13,
            w: 11,
            h: 11,
            radius: ICON_MAXIMIZE,
            color0: 0x053D12FF,
            color1: 0,
        });
    }

    let display_title = if title.is_empty() { "Application" } else { title };
    let tw = measure_text(display_title, 14, true);
    let tx = r.x + r.w.saturating_sub(tw) / 2;
    let is_firefox = display_title.starts_with("Firefox") || display_title.starts_with("Mozilla");
    let (icon_id, ic0, ic1) = if is_firefox {
        (ICON_BROWSER, 0xFB923CFF, 0x38BDF8FF)
    } else {
        (ICON_DINO, 0x38BDF8FF, 0x34D399FF)
    };
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ICON,
        x: tx.saturating_sub(22),
        y: r.y + 10,
        w: 16,
        h: 16,
        radius: icon_id,
        color0: ic0,
        color1: ic1,
    });
    f.push_text(
        tx,
        r.y + 11,
        if focused { 0xF8FAFCFF } else { 0x94A3B8FF },
        14,
        true,
        display_title,
    );

    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_RECT,
        x: r.x + 1,
        y: r.y + 36,
        w: r.w.saturating_sub(2),
        h: 1,
        radius: 0,
        color0: 0xFFFFFF16,
        color1: 0,
    });

    window_body_rect(r)
}
