//! Reusable keyboard keycap, Swype suggestion pill, and sliding-ribbon glowing trail renderer.

use crate::elements::element::UiElement;
use crate::elements::pill::draw_pill;
use crate::layout::Rect;
use crate::shell::ModernFrame;
use runtime_abi::syscall::{GFX_OP_LINE, GFX_OP_ROUNDED_RECT, LoomGfxCmd};

/// Floating rounded keyboard keycap implementing `UiElement`.
#[derive(Debug, Clone, Copy)]
pub struct Keycap {
    pub rect: Rect,
    pub label: &'static str,
    pub active: bool,
}

impl Keycap {
    #[inline]
    pub const fn new(rect: Rect, label: &'static str, active: bool) -> Self {
        Self { rect, label, active }
    }
}

impl<'a> UiElement<'a> for Keycap {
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
            op: GFX_OP_ROUNDED_RECT,
            x: self.rect.x,
            y: self.rect.y,
            w: self.rect.w,
            h: self.rect.h,
            radius: 8,
            color0: if self.active { 0x38BDF866 } else { 0x1E293BE8 },
            color1: if self.active { 0x0284C766 } else { 0x151E30E8 },
        });
        frame.push_text_centered(
            self.rect,
            if self.active { 0xFFFFFFFF } else { 0xE2E8F0FF },
            if self.label.len() > 2 { 12 } else { 14 },
            self.active,
            self.label,
        );
    }
}

/// Swype word-prediction suggestion pill implementing `UiElement`.
#[derive(Debug, Clone, Copy)]
pub struct SuggestionPill<'a> {
    pub rect: Rect,
    pub word: &'a str,
    pub highlight: bool,
}

impl<'a> SuggestionPill<'a> {
    #[inline]
    pub const fn new(rect: Rect, word: &'a str, highlight: bool) -> Self {
        Self { rect, word, highlight }
    }
}

impl<'a> UiElement<'a> for SuggestionPill<'a> {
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
        draw_pill(
            frame,
            self.rect,
            10,
            if self.highlight { 0x38BDF844 } else { 0x162238D8 },
            if self.highlight { 0xFFFFFFFF } else { 0x38BDF8FF },
            12,
            self.highlight,
            self.word,
        );
    }
}

/// Draws a rounded floating keyboard keycap with active/hover cyan highlight.
pub fn draw_keycap<'a>(f: &mut ModernFrame<'a>, r: Rect, label: &'static str, active: bool) {
    Keycap::new(r, label, active).draw(f);
}

/// Draws a Swype word-prediction suggestion pill above the QWERTY rows.
pub fn draw_suggestion_pill<'a>(
    f: &mut ModernFrame<'a>,
    r: Rect,
    word: &'a str,
    highlight: bool,
) {
    SuggestionPill::new(r, word, highlight).draw(f);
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
