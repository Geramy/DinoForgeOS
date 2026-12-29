//! Reusable frosted-glass window chrome: elevation drop shadow, hover-revealing macOS traffic
//! lights (`×`, `−`, `+`), centered icon + titlebar, and subtle hairline divider.

use crate::elements::element::UiElement;
use crate::layout::Rect;
use crate::shell::{LAYER_SHADOW_PAD, ModernFrame, ShellWindow};
use runtime_abi::syscall::{
    GFX_OP_CIRCLE, GFX_OP_GLASS_PANEL, GFX_OP_ICON, GFX_OP_RECT, GFX_OP_ROUNDED_RECT,
    GFX_OP_SHADOW, ICON_CLOSE, ICON_MAXIMIZE, ICON_MINIMIZE, LoomGfxCmd,
};
use runtime_loom_gfx::{DirtyRect, measure_text};

/// Liquid Glass window chrome component implementing `UiElement`.
#[derive(Debug, Clone, Copy)]
pub struct WindowChrome<'a> {
    pub win: &'a ShellWindow,
    pub focused: bool,
    pub glass_blur: bool,
    pub tl_hover: bool,
}

impl<'a> WindowChrome<'a> {
    #[inline]
    pub const fn new(
        win: &'a ShellWindow,
        focused: bool,
        glass_blur: bool,
        tl_hover: bool,
    ) -> Self {
        Self {
            win,
            focused,
            glass_blur,
            tl_hover,
        }
    }

    #[inline]
    pub const fn body_rect(&self) -> Rect {
        window_body_rect(self.win.rect)
    }
}

impl<'a> UiElement<'a> for WindowChrome<'a> {
    #[inline]
    fn measure(&self, max_w: u32, max_h: u32) -> (u32, u32) {
        (self.win.rect.w.min(max_w), self.win.rect.h.min(max_h))
    }

    #[inline]
    fn bounds(&self) -> Rect {
        self.win.rect
    }

    #[inline]
    fn dirty_rect(&self, surface_w: u32, surface_h: u32) -> DirtyRect {
        let r = self.win.rect;
        DirtyRect::new(
            r.x.saturating_sub(LAYER_SHADOW_PAD),
            r.y.saturating_sub(LAYER_SHADOW_PAD),
            r.w.saturating_add(LAYER_SHADOW_PAD * 2),
            r.h.saturating_add(LAYER_SHADOW_PAD * 2),
        )
        .clamp_to(surface_w, surface_h)
    }

    #[inline]
    fn draw(&self, frame: &mut ModernFrame<'a>) {
        let _ = draw_window_chrome(
            frame,
            self.win,
            self.focused,
            self.glass_blur,
            self.tl_hover,
        );
    }
}

#[inline]
pub const fn traffic_group_rect(r: Rect) -> Rect {
    Rect {
        x: r.x + 10,
        y: r.y + 8,
        w: 64,
        h: 22,
    }
}

#[inline]
pub const fn traffic_close_rect(r: Rect) -> Rect {
    Rect {
        x: r.x + 11,
        y: r.y + 10,
        w: 18,
        h: 18,
    }
}

#[inline]
pub const fn traffic_min_rect(r: Rect) -> Rect {
    Rect {
        x: r.x + 31,
        y: r.y + 10,
        w: 18,
        h: 18,
    }
}

#[inline]
pub const fn traffic_max_rect(r: Rect) -> Rect {
    Rect {
        x: r.x + 51,
        y: r.y + 10,
        w: 18,
        h: 18,
    }
}

#[inline]
pub const fn titlebar_rect(r: Rect) -> Rect {
    Rect {
        x: r.x,
        y: r.y,
        w: r.w,
        h: 36,
    }
}

#[inline]
pub const fn window_body_rect(r: Rect) -> Rect {
    Rect {
        x: r.x + 14,
        y: r.y + 44,
        w: r.w.saturating_sub(28),
        h: r.h.saturating_sub(56),
    }
}

/// Renders the frosted-glass window frame, soft drop shadow, macOS traffic lights (`×`, `−`, `+`),
/// centered app icon + title, and hairline divider, returning the inner content body `Rect`.
pub fn draw_window_chrome<'a>(
    f: &mut ModernFrame<'a>,
    win: &ShellWindow,
    focused: bool,
    glass_blur: bool,
    tl_hover: bool,
) -> Rect {
    let r = win.rect;

    // 1. Soft elevation drop shadow (smooth cubic falloff strictly inside LAYER_SHADOW_PAD=28)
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

    // 2. Refined dark Liquid Glass window shell (whisper-soft inner top hairline, zero bright halo!)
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

    // 3. macOS Traffic Lights (Close Red, Minimize Yellow, Maximize Green)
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

    // Reveal crisp `×`, `−`, and `+`/`⤢` glyphs inside all 3 dots on hover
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

    // 4. Centered title + mini app icon
    let title = win.app.title();
    let tw = measure_text(title, 14, true);
    let tx = r.x + r.w.saturating_sub(tw) / 2;
    let (_, _, ic0, ic1) = win.app.squircle_theme();
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ICON,
        x: tx.saturating_sub(22),
        y: r.y + 10,
        w: 16,
        h: 16,
        radius: win.app.icon_id(),
        color0: ic0,
        color1: ic1,
    });
    f.push_text(
        tx,
        r.y + 11,
        if focused { 0xF8FAFCFF } else { 0x94A3B8FF },
        14,
        true,
        title,
    );

    // 5. Subtle titlebar hairline separator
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
