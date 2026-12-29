//! Rounded surface / Liquid Glass card widget implementing `UiElement`.

use crate::elements::element::UiElement;
use crate::layout::Rect;
use crate::shell::ModernFrame;
use runtime_abi::syscall::{GFX_OP_GLASS_PANEL, GFX_OP_ROUNDED_RECT, LoomGfxCmd};

/// Rounded surface card supporting solid fill, 2-stop vertical gradient, or Liquid Glass blur.
#[derive(Debug, Clone, Copy)]
pub struct Card {
    pub rect: Rect,
    pub radius: u32,
    pub color0: u32,
    pub color1: u32,
    pub frosted: bool,
}

impl Card {
    #[inline]
    pub const fn new(rect: Rect, radius: u32, color0: u32, color1: u32) -> Self {
        Self {
            rect,
            radius,
            color0,
            color1,
            frosted: false,
        }
    }

    #[inline]
    pub const fn glass(rect: Rect, radius: u32, tint_rgba: u32, hairline_rgba: u32) -> Self {
        Self {
            rect,
            radius,
            color0: tint_rgba,
            color1: hairline_rgba,
            frosted: true,
        }
    }
}

impl<'a> UiElement<'a> for Card {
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
        frame.push_cmd(LoomGfxCmd {
            op: if self.frosted {
                GFX_OP_GLASS_PANEL
            } else {
                GFX_OP_ROUNDED_RECT
            },
            x: self.rect.x,
            y: self.rect.y,
            w: self.rect.w,
            h: self.rect.h,
            radius: self.radius,
            color0: self.color0,
            color1: self.color1,
        });
    }
}

/// Draws a rounded surface card with optional vertical gradient (`c1 = 0` for solid fill).
#[inline]
pub fn draw_card<'a>(f: &mut ModernFrame<'a>, r: Rect, radius: u32, c0: u32, c1: u32) {
    Card::new(r, radius, c0, c1).draw(f);
}
