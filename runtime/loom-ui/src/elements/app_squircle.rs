//! Gradient rounded squircle app icon widgets implementing `UiElement`.

use crate::elements::element::UiElement;
use crate::layout::Rect;
use crate::shell::{ModernFrame, ShellApp};
use runtime_abi::syscall::{GFX_OP_ICON, GFX_OP_ROUNDED_RECT, ICON_DINO, LoomGfxCmd};

/// Built-in `ShellApp` gradient rounded squircle icon widget.
#[derive(Debug, Clone, Copy)]
pub struct AppSquircle {
    pub rect: Rect,
    pub app: ShellApp,
}

impl AppSquircle {
    #[inline]
    pub const fn new(rect: Rect, app: ShellApp) -> Self {
        Self { rect, app }
    }
}

impl<'a> UiElement<'a> for AppSquircle {
    #[inline]
    fn measure(&self, max_w: u32, max_h: u32) -> (u32, u32) {
        (self.rect.w.min(max_w), self.rect.h.min(max_h))
    }

    #[inline]
    fn bounds(&self) -> Rect {
        self.rect
    }

    #[inline]
    fn draw(&self, frame: &mut ModernFrame<'a>) {
        let (g0, g1, ic0, ic1) = self.app.squircle_theme();
        let rad = (self.rect.w * 26 / 100).clamp(10, 18);
        frame.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: self.rect.x,
            y: self.rect.y,
            w: self.rect.w,
            h: self.rect.h,
            radius: rad,
            color0: g0,
            color1: g1,
        });
        let pad = (self.rect.w * 20 / 100).max(6);
        frame.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: self.rect.x + pad,
            y: self.rect.y + pad,
            w: self.rect.w.saturating_sub(pad * 2),
            h: self.rect.h.saturating_sub(pad * 2),
            radius: self.app.icon_id(),
            color0: ic0,
            color1: ic1,
        });
    }
}

/// Dynamically discovered external application gradient rounded squircle icon widget.
#[derive(Debug, Clone, Copy)]
pub struct InstalledAppSquircle {
    pub rect: Rect,
    pub icon_id: u32,
    pub accent_rgba: u32,
}

impl InstalledAppSquircle {
    #[inline]
    pub const fn new(rect: Rect, icon_id: u32, accent_rgba: u32) -> Self {
        Self {
            rect,
            icon_id,
            accent_rgba,
        }
    }
}

impl<'a> UiElement<'a> for InstalledAppSquircle {
    #[inline]
    fn measure(&self, max_w: u32, max_h: u32) -> (u32, u32) {
        (self.rect.w.min(max_w), self.rect.h.min(max_h))
    }

    #[inline]
    fn bounds(&self) -> Rect {
        self.rect
    }

    #[inline]
    fn draw(&self, frame: &mut ModernFrame<'a>) {
        let top = if self.accent_rgba == 0 {
            0x38BDF8FF
        } else {
            self.accent_rgba
        };
        let r_ch = ((top >> 24) & 0xFF) * 58 / 100;
        let g_ch = ((top >> 16) & 0xFF) * 58 / 100;
        let b_ch = ((top >> 8) & 0xFF) * 68 / 100;
        let bottom = (r_ch << 24) | (g_ch << 16) | (b_ch << 8) | 0xFF;
        let rad = (self.rect.w * 26 / 100).clamp(10, 18);
        frame.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: self.rect.x,
            y: self.rect.y,
            w: self.rect.w,
            h: self.rect.h,
            radius: rad,
            color0: top,
            color1: bottom,
        });
        let pad = (self.rect.w * 20 / 100).max(6);
        frame.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: self.rect.x + pad,
            y: self.rect.y + pad,
            w: self.rect.w.saturating_sub(pad * 2),
            h: self.rect.h.saturating_sub(pad * 2),
            radius: if self.icon_id == 0 {
                ICON_DINO
            } else {
                self.icon_id
            },
            color0: 0xFFFFFFFF,
            color1: 0xE0F2FEFF,
        });
    }
}

/// Draws a gradient rounded squircle icon for a `ShellApp`.
#[inline]
pub fn draw_app_squircle<'a>(f: &mut ModernFrame<'a>, r: Rect, app: ShellApp) {
    AppSquircle::new(r, app).draw(f);
}

/// Draws a gradient rounded squircle icon for a dynamically discovered app.
#[inline]
pub fn draw_installed_app_squircle<'a>(
    f: &mut ModernFrame<'a>,
    r: Rect,
    icon_id: u32,
    accent_rgba: u32,
) {
    InstalledAppSquircle::new(r, icon_id, accent_rgba).draw(f);
}
