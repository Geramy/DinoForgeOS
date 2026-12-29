//! Compact capsule/pill badge widget implementing `UiElement`.

use crate::elements::button::Button;
use crate::elements::element::UiElement;
use crate::layout::Rect;
use crate::shell::ModernFrame;
use runtime_loom_gfx::measure_text;

/// Compact capsule/pill badge with centered text.
#[derive(Debug, Clone, Copy)]
pub struct Pill<'a> {
    pub rect: Rect,
    pub radius: u32,
    pub bg_rgba: u32,
    pub text_rgba: u32,
    pub size_px: u32,
    pub bold: bool,
    pub label: &'a str,
}

impl<'a> Pill<'a> {
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const fn new(
        rect: Rect,
        radius: u32,
        bg_rgba: u32,
        text_rgba: u32,
        size_px: u32,
        bold: bool,
        label: &'a str,
    ) -> Self {
        Self {
            rect,
            radius,
            bg_rgba,
            text_rgba,
            size_px,
            bold,
            label,
        }
    }
}

impl<'a> UiElement<'a> for Pill<'a> {
    #[inline]
    fn measure(&self, max_w: u32, max_h: u32) -> (u32, u32) {
        if self.rect.w > 0 && self.rect.h > 0 {
            (self.rect.w.min(max_w), self.rect.h.min(max_h))
        } else {
            let tw = measure_text(self.label, self.size_px, self.bold);
            (tw.saturating_add(16).min(max_w), self.size_px.saturating_add(10).min(max_h))
        }
    }

    #[inline]
    fn bounds(&self) -> Rect {
        self.rect
    }

    #[inline]
    fn draw(&self, frame: &mut ModernFrame<'a>) {
        Button::new(
            self.rect,
            self.radius,
            self.bg_rgba,
            0,
            self.text_rgba,
            self.size_px,
            self.bold,
            self.label,
        )
        .draw(frame);
    }
}

/// Draws a compact capsule/pill badge with centered text.
#[allow(clippy::too_many_arguments)]
#[inline]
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
    Pill::new(r, radius, bg_rgba, text_rgba, size_px, bold, label).draw(f);
}
