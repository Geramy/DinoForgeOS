//! Rounded gradient button widget implementing `UiElement`.

use crate::elements::element::UiElement;
use crate::layout::Rect;
use crate::shell::ModernFrame;
use runtime_abi::syscall::{GFX_OP_ROUNDED_RECT, LoomGfxCmd};
use runtime_loom_gfx::measure_text;

/// Rounded button with optional 2-stop vertical gradient and centered styled label.
#[derive(Debug, Clone, Copy)]
pub struct Button<'a> {
    pub rect: Rect,
    pub radius: u32,
    pub color0: u32,
    pub color1: u32,
    pub text_rgba: u32,
    pub size_px: u32,
    pub bold: bool,
    pub label: &'a str,
}

impl<'a> Button<'a> {
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const fn new(
        rect: Rect,
        radius: u32,
        color0: u32,
        color1: u32,
        text_rgba: u32,
        size_px: u32,
        bold: bool,
        label: &'a str,
    ) -> Self {
        Self {
            rect,
            radius,
            color0,
            color1,
            text_rgba,
            size_px,
            bold,
            label,
        }
    }
}

impl<'a> UiElement<'a> for Button<'a> {
    #[inline]
    fn measure(&self, max_w: u32, max_h: u32) -> (u32, u32) {
        if self.rect.w > 0 && self.rect.h > 0 {
            (self.rect.w.min(max_w), self.rect.h.min(max_h))
        } else {
            let tw = measure_text(self.label, self.size_px, self.bold);
            (tw.saturating_add(24).min(max_w), self.size_px.saturating_add(16).min(max_h))
        }
    }

    #[inline]
    fn bounds(&self) -> Rect {
        self.rect
    }

    #[inline]
    fn draw(&self, frame: &mut ModernFrame<'a>) {
        frame.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: self.rect.x,
            y: self.rect.y,
            w: self.rect.w,
            h: self.rect.h,
            radius: self.radius,
            color0: self.color0,
            color1: self.color1,
        });
        if !self.label.is_empty() {
            frame.push_text_centered(
                self.rect,
                self.text_rgba,
                self.size_px,
                self.bold,
                self.label,
            );
        }
    }
}

/// Draws a rounded button with optional 2-stop vertical gradient and centered styled label.
#[allow(clippy::too_many_arguments)]
#[inline]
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
    Button::new(r, radius, c0, c1, text_rgba, size_px, bold, label).draw(f);
}
