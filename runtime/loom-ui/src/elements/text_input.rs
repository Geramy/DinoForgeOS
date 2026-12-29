//! Single-line text input field widget implementing `UiElement`.

use crate::elements::element::UiElement;
use crate::layout::Rect;
use crate::shell::ModernFrame;
use runtime_abi::syscall::{GFX_OP_ROUNDED_RECT, LoomGfxCmd};

/// Rounded text input field with focused highlight border and placeholder support.
#[derive(Debug, Clone, Copy)]
pub struct TextInput<'a> {
    pub rect: Rect,
    pub radius: u32,
    pub value: &'a str,
    pub placeholder: &'a str,
    pub focused: bool,
    pub size_px: u32,
}

impl<'a> TextInput<'a> {
    #[inline]
    pub const fn new(rect: Rect, value: &'a str, placeholder: &'a str, focused: bool) -> Self {
        Self {
            rect,
            radius: 10,
            value,
            placeholder,
            focused,
            size_px: 13,
        }
    }
}

impl<'a> UiElement<'a> for TextInput<'a> {
    #[inline]
    fn measure(&self, max_w: u32, max_h: u32) -> (u32, u32) {
        let w = if self.rect.w > 0 { self.rect.w } else { 220 };
        let h = if self.rect.h > 0 { self.rect.h } else { 32 };
        (w.min(max_w), h.min(max_h))
    }

    #[inline]
    fn bounds(&self) -> Rect {
        self.rect
    }

    #[inline]
    fn draw(&self, frame: &mut ModernFrame<'a>) {
        if self.focused {
            frame.push_cmd(LoomGfxCmd {
                op: GFX_OP_ROUNDED_RECT,
                x: self.rect.x.saturating_sub(1),
                y: self.rect.y.saturating_sub(1),
                w: self.rect.w.saturating_add(2),
                h: self.rect.h.saturating_add(2),
                radius: self.radius.saturating_add(1),
                color0: 0x38BDF8AA,
                color1: 0,
            });
        }
        frame.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: self.rect.x,
            y: self.rect.y,
            w: self.rect.w,
            h: self.rect.h,
            radius: self.radius,
            color0: 0x09111EF0,
            color1: 0x0F172AF0,
        });
        let (text, rgba) = if self.value.is_empty() {
            (self.placeholder, 0x64748BFF)
        } else {
            (self.value, 0xF8FAFCFF)
        };
        if !text.is_empty() {
            let ty = self.rect.y + self.rect.h.saturating_sub(self.size_px) / 2;
            frame.push_text(self.rect.x + 10, ty, rgba, self.size_px, false, text);
        }
    }
}

/// Draws a focused-aware text input field with placeholder text.
#[inline]
pub fn draw_text_input<'a>(
    f: &mut ModernFrame<'a>,
    r: Rect,
    value: &'a str,
    placeholder: &'a str,
    focused: bool,
) {
    TextInput::new(r, value, placeholder, focused).draw(f);
}
