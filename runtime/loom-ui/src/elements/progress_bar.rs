//! Smooth rounded progress bar widget implementing `UiElement`.

use crate::elements::element::UiElement;
use crate::layout::Rect;
use crate::shell::ModernFrame;
use runtime_abi::syscall::{GFX_OP_ROUNDED_RECT, LoomGfxCmd};

/// Smooth rounded horizontal progress bar filled to `pct` (`0..=100`).
#[derive(Debug, Clone, Copy)]
pub struct ProgressBar {
    pub rect: Rect,
    pub pct: u32,
    pub color0: u32,
    pub color1: u32,
}

impl ProgressBar {
    #[inline]
    pub const fn new(x: u32, y: u32, w: u32, h: u32, pct: u32, color0: u32, color1: u32) -> Self {
        Self {
            rect: Rect { x, y, w, h },
            pct,
            color0,
            color1,
        }
    }
}

impl<'a> UiElement<'a> for ProgressBar {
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
        let r = self.rect.h / 2;
        frame.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: self.rect.x,
            y: self.rect.y,
            w: self.rect.w,
            h: self.rect.h,
            radius: r,
            color0: 0xFFFFFF1A,
            color1: 0,
        });
        let fw = ((self.rect.w * self.pct.min(100)) / 100).max(self.rect.h);
        frame.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: self.rect.x,
            y: self.rect.y,
            w: fw,
            h: self.rect.h,
            radius: r,
            color0: self.color0,
            color1: self.color1,
        });
    }
}

/// Draws a smooth rounded progress bar filled to `pct` (`0..=100`).
#[allow(clippy::too_many_arguments)]
#[inline]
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
    ProgressBar::new(x, y, w, h, pct, c0, c1).draw(f);
}
