//! Pill toggle switch widget implementing `UiElement`.

use crate::elements::element::UiElement;
use crate::layout::Rect;
use crate::shell::ModernFrame;
use runtime_abi::syscall::{GFX_OP_CIRCLE, GFX_OP_ROUNDED_RECT, LoomGfxCmd};

/// Pill toggle switch with sliding white thumb (`44x24`).
#[derive(Debug, Clone, Copy)]
pub struct ToggleSwitch {
    pub x: u32,
    pub y: u32,
    pub on: bool,
}

impl ToggleSwitch {
    pub const WIDTH: u32 = 44;
    pub const HEIGHT: u32 = 24;

    #[inline]
    pub const fn new(x: u32, y: u32, on: bool) -> Self {
        Self { x, y, on }
    }
}

impl<'a> UiElement<'a> for ToggleSwitch {
    #[inline]
    fn measure(&self, max_w: u32, max_h: u32) -> (u32, u32) {
        (Self::WIDTH.min(max_w), Self::HEIGHT.min(max_h))
    }

    #[inline]
    fn bounds(&self) -> Rect {
        Rect {
            x: self.x,
            y: self.y,
            w: Self::WIDTH,
            h: Self::HEIGHT,
        }
    }

    #[inline]
    fn draw(&self, frame: &mut ModernFrame<'a>) {
        frame.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: self.x,
            y: self.y,
            w: Self::WIDTH,
            h: Self::HEIGHT,
            radius: 12,
            color0: if self.on { 0x34D399FF } else { 0x334155FF },
            color1: if self.on { 0x059669FF } else { 0x1E293BFF },
        });
        let knob_x = if self.on { self.x + 22 } else { self.x + 2 };
        frame.push_cmd(LoomGfxCmd {
            op: GFX_OP_CIRCLE,
            x: knob_x,
            y: self.y + 2,
            w: 20,
            h: 20,
            radius: 0,
            color0: 0xFFFFFFFF,
            color1: 0,
        });
    }
}

/// Draws a pill toggle switch with sliding white thumb.
#[inline]
pub fn draw_toggle_switch<'a>(f: &mut ModernFrame<'a>, x: u32, y: u32, on: bool) {
    ToggleSwitch::new(x, y, on).draw(f);
}
