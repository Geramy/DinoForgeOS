//! Floating Swype / Glide On-Screen Keyboard (`draw_osk`, `hit_osk_key`,
//! `nearest_osk_alpha_key`, `key_label`) using `elements::keycap`.

use crate::elements::keycap::{draw_keycap, draw_suggestion_pill, draw_swype_trail};
use crate::elements::primitives::{contains, draw_button};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellMode};
use runtime_abi::syscall::{GFX_OP_GLASS_PANEL, GFX_OP_ROUNDED_RECT, GFX_OP_SHADOW, LoomGfxCmd};

pub(crate) const QWERTY_R0: &str = "qwertyuiop";
pub(crate) const QWERTY_R1: &str = "asdfghjkl";
pub(crate) const QWERTY_R2: &str = "zxcvbnm";

impl DinoShell {
    pub fn osk_rect(&self) -> Rect {
        if self.mode == ShellMode::Phone {
            let scr = self.phone_screen_rect();
            let kh = 216;
            Rect {
                x: scr.x + 6,
                y: scr.y + scr.h.saturating_sub(kh + 20),
                w: scr.w.saturating_sub(12),
                h: kh,
            }
        } else {
            let kw = 640u32.min(self.width.saturating_sub(40));
            let kh = 216;
            let bottom_margin = if self.oobe_fullscreen || self.mode == ShellMode::Tablet {
                16
            } else {
                86
            };
            Rect {
                x: self.width.saturating_sub(kw) / 2,
                y: self.height.saturating_sub(kh + bottom_margin),
                w: kw,
                h: kh,
            }
        }
    }

    /// Bounding rectangle for the bottom-left "Hide" keyboard dismiss key on the OSK.
    pub fn osk_dismiss_rect(&self) -> Rect {
        let kr = self.osk_rect();
        let top = kr.y + 40;
        let row_h = (kr.h.saturating_sub(48)) / 4;
        Rect {
            x: kr.x + 10,
            y: top + row_h * 3,
            w: (kr.w * 18) / 100,
            h: row_h.saturating_sub(5),
        }
    }

    /// Bounding rectangle for prediction suggestion pill `idx` (`0..3`) in the OSK top bar.
    pub fn osk_suggestion_rect(&self, idx: usize) -> Rect {
        let kr = self.osk_rect();
        let sw = (kr.w.saturating_sub(32)) / 3;
        Rect {
            x: kr.x + 10 + (idx as u32) * (sw + 6),
            y: kr.y + 8,
            w: sw,
            h: 26,
        }
    }

    /// Returns the screen center `(x, y)` of a QWERTY letter key (`a..=z`) on the floating OSK.
    pub fn osk_key_center(&self, ch: u8) -> Option<(u32, u32)> {
        let target = ch.to_ascii_lowercase();
        let kr = self.osk_rect();
        let top = kr.y + 40;
        let row_h = (kr.h.saturating_sub(48)) / 4;
        let gap = 5u32;
        let kw0 = (kr.w.saturating_sub(20 + 9 * gap)) / 10;
        let kh = row_h.saturating_sub(5);

        if let Some(i) = QWERTY_R0.bytes().position(|b| b == target) {
            let rx = kr.x + 10 + (i as u32) * (kw0 + gap);
            return Some((rx + kw0 / 2, top + kh / 2));
        }
        let off1 = kw0 / 2;
        if let Some(i) = QWERTY_R1.bytes().position(|b| b == target) {
            let rx = kr.x + 10 + off1 + (i as u32) * (kw0 + gap);
            return Some((rx + kw0 / 2, top + row_h + kh / 2));
        }
        let shift_w = (kw0 * 14) / 10;
        if let Some(i) = QWERTY_R2.bytes().position(|b| b == target) {
            let rx = kr.x + 10 + shift_w + gap + (i as u32) * (kw0 + gap);
            return Some((rx + kw0 / 2, top + row_h * 2 + kh / 2));
        }
        None
    }

    /// Gap-free nearest QWERTY letter key lookup so gliding across 5px keycap gaps NEVER drops a letter!
    pub(crate) fn nearest_osk_alpha_key(&self, x: u32, y: u32) -> Option<u8> {
        let kr = self.osk_rect();
        let top = kr.y + 40;
        let row_h = (kr.h.saturating_sub(48)) / 4;
        if y < top || y >= top + row_h * 3 {
            return None;
        }
        let gap = 5u32;
        let kw0 = (kr.w.saturating_sub(20 + 9 * gap)) / 10;
        let kh = row_h.saturating_sub(5);
        let mut best_ch: Option<u8> = None;
        let mut best_d2 = u64::MAX;

        let mut check = |ch: u8, rx: u32, ry: u32, rw: u32| {
            let cx = rx + rw / 2;
            let cy = ry + kh / 2;
            let dx = x.abs_diff(cx) as u64;
            let dy = y.abs_diff(cy) as u64;
            let d2 = dx * dx + dy * dy;
            if d2 < best_d2 {
                best_d2 = d2;
                best_ch = Some(ch);
            }
        };

        for (i, b) in QWERTY_R0.bytes().enumerate() {
            check(b, kr.x + 10 + (i as u32) * (kw0 + gap), top, kw0);
        }
        let off1 = kw0 / 2;
        for (i, b) in QWERTY_R1.bytes().enumerate() {
            check(
                b,
                kr.x + 10 + off1 + (i as u32) * (kw0 + gap),
                top + row_h,
                kw0,
            );
        }
        let shift_w = (kw0 * 14) / 10;
        for (i, b) in QWERTY_R2.bytes().enumerate() {
            check(
                b,
                kr.x + 10 + shift_w + gap + (i as u32) * (kw0 + gap),
                top + row_h * 2,
                kw0,
            );
        }
        best_ch
    }

    pub(crate) fn hit_osk_key(&self, x: u32, y: u32) -> Option<u8> {
        let kr = self.osk_rect();
        let top = kr.y + 40;
        let row_h = (kr.h.saturating_sub(48)) / 4;
        let gap = 5u32;
        let kw0 = (kr.w.saturating_sub(20 + 9 * gap)) / 10;

        for (i, b) in QWERTY_R0.bytes().enumerate() {
            let r = Rect {
                x: kr.x + 10 + (i as u32) * (kw0 + gap),
                y: top,
                w: kw0,
                h: row_h.saturating_sub(5),
            };
            if contains(r, x, y) {
                return Some(b);
            }
        }
        let off1 = kw0 / 2;
        for (i, b) in QWERTY_R1.bytes().enumerate() {
            let r = Rect {
                x: kr.x + 10 + off1 + (i as u32) * (kw0 + gap),
                y: top + row_h,
                w: kw0,
                h: row_h.saturating_sub(5),
            };
            if contains(r, x, y) {
                return Some(b);
            }
        }
        let shift_w = (kw0 * 14) / 10;
        if contains(
            Rect {
                x: kr.x + 10,
                y: top + row_h * 2,
                w: shift_w,
                h: row_h.saturating_sub(5),
            },
            x,
            y,
        ) {
            return Some(0x0F);
        }
        for (i, b) in QWERTY_R2.bytes().enumerate() {
            let r = Rect {
                x: kr.x + 10 + shift_w + gap + (i as u32) * (kw0 + gap),
                y: top + row_h * 2,
                w: kw0,
                h: row_h.saturating_sub(5),
            };
            if contains(r, x, y) {
                return Some(b);
            }
        }
        let bs_x = kr.x + 10 + shift_w + gap + 7 * (kw0 + gap);
        if contains(
            Rect {
                x: bs_x,
                y: top + row_h * 2,
                w: kr.x + kr.w - 10 - bs_x,
                h: row_h.saturating_sub(5),
            },
            x,
            y,
        ) {
            return Some(0x08);
        }
        let hide_r = self.osk_dismiss_rect();
        if contains(hide_r, x, y) {
            return Some(0x1B);
        }
        let ent_w = (kr.w * 20) / 100;
        let ent_x = kr.x + kr.w - 10 - ent_w;
        let space_x = hide_r.x + hide_r.w + 8;
        let space_w = ent_x.saturating_sub(space_x + 8);
        if contains(
            Rect {
                x: space_x,
                y: top + row_h * 3,
                w: space_w,
                h: row_h.saturating_sub(4),
            },
            x,
            y,
        ) {
            return Some(b' ');
        }
        if contains(
            Rect {
                x: ent_x,
                y: top + row_h * 3,
                w: ent_w,
                h: row_h.saturating_sub(4),
            },
            x,
            y,
        ) {
            return Some(b'\n');
        }
        None
    }

    pub(crate) fn draw_osk<'a>(&'a self, f: &mut ModernFrame<'a>) {
        let kr = self.osk_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_SHADOW,
            x: kr.x,
            y: kr.y,
            w: kr.w,
            h: kr.h,
            radius: 18,
            color0: 0x0000009C,
            color1: 18,
        });
        f.push_cmd(LoomGfxCmd {
            op: if self.glass_blur {
                GFX_OP_GLASS_PANEL
            } else {
                GFX_OP_ROUNDED_RECT
            },
            x: kr.x,
            y: kr.y,
            w: kr.w,
            h: kr.h,
            radius: 18,
            color0: 0x0B1222EC,
            color1: 0xFFFFFF1C,
        });

        let suggestions = self.current_suggestion_labels();
        for (i, &word) in suggestions.iter().enumerate() {
            let sr = self.osk_suggestion_rect(i);
            let highlight =
                i == 0 && (self.swipe_key_len >= 2 || self.last_swype_cands[0].is_some());
            draw_suggestion_pill(f, sr, word, highlight);
        }

        let top = kr.y + 40;
        let row_h = (kr.h.saturating_sub(48)) / 4;
        let gap = 5u32;
        let kw0 = (kr.w.saturating_sub(20 + 9 * gap)) / 10;
        let kh = row_h.saturating_sub(5);

        for (i, b) in QWERTY_R0.bytes().enumerate() {
            let r = Rect {
                x: kr.x + 10 + (i as u32) * (kw0 + gap),
                y: top,
                w: kw0,
                h: kh,
            };
            draw_keycap(f, r, key_label(b, self.osk_shift), self.osk_hover_key == Some(b));
        }
        let off1 = kw0 / 2;
        for (i, b) in QWERTY_R1.bytes().enumerate() {
            let r = Rect {
                x: kr.x + 10 + off1 + (i as u32) * (kw0 + gap),
                y: top + row_h,
                w: kw0,
                h: kh,
            };
            draw_keycap(f, r, key_label(b, self.osk_shift), self.osk_hover_key == Some(b));
        }
        let shift_w = (kw0 * 14) / 10;
        draw_keycap(
            f,
            Rect {
                x: kr.x + 10,
                y: top + row_h * 2,
                w: shift_w,
                h: kh,
            },
            "Shift",
            self.osk_shift,
        );
        for (i, b) in QWERTY_R2.bytes().enumerate() {
            let r = Rect {
                x: kr.x + 10 + shift_w + gap + (i as u32) * (kw0 + gap),
                y: top + row_h * 2,
                w: kw0,
                h: kh,
            };
            draw_keycap(f, r, key_label(b, self.osk_shift), self.osk_hover_key == Some(b));
        }
        let bs_x = kr.x + 10 + shift_w + gap + 7 * (kw0 + gap);
        draw_keycap(
            f,
            Rect {
                x: bs_x,
                y: top + row_h * 2,
                w: kr.x + kr.w - 10 - bs_x,
                h: kh,
            },
            "Del",
            false,
        );
        let hide_r = self.osk_dismiss_rect();
        draw_keycap(f, hide_r, "Hide", self.osk_hover_key == Some(0x1B));
        let ent_w = (kr.w * 20) / 100;
        let ent_x = kr.x + kr.w - 10 - ent_w;
        let space_x = hide_r.x + hide_r.w + 8;
        let space_w = ent_x.saturating_sub(space_x + 8);
        draw_keycap(
            f,
            Rect {
                x: space_x,
                y: top + row_h * 3,
                w: space_w,
                h: kh,
            },
            "swype or tap",
            false,
        );
        let ent_r = Rect {
            x: ent_x,
            y: top + row_h * 3,
            w: ent_w,
            h: kh,
        };
        draw_button(f, ent_r, 8, 0x38BDF8F0, 0x0284C7F0, 0xFFFFFFFF, 12, true, "Enter");

        draw_swype_trail(f, &self.swipe_pts[..self.swipe_pt_len]);
    }
}

pub fn key_label(b: u8, upper: bool) -> &'static str {
    match (b, upper) {
        (b'q', false) => "q", (b'q', true) => "Q",
        (b'w', false) => "w", (b'w', true) => "W",
        (b'e', false) => "e", (b'e', true) => "E",
        (b'r', false) => "r", (b'r', true) => "R",
        (b't', false) => "t", (b't', true) => "T",
        (b'y', false) => "y", (b'y', true) => "Y",
        (b'u', false) => "u", (b'u', true) => "U",
        (b'i', false) => "i", (b'i', true) => "I",
        (b'o', false) => "o", (b'o', true) => "O",
        (b'p', false) => "p", (b'p', true) => "P",
        (b'a', false) => "a", (b'a', true) => "A",
        (b's', false) => "s", (b's', true) => "S",
        (b'd', false) => "d", (b'd', true) => "D",
        (b'f', false) => "f", (b'f', true) => "F",
        (b'g', false) => "g", (b'g', true) => "G",
        (b'h', false) => "h", (b'h', true) => "H",
        (b'j', false) => "j", (b'j', true) => "J",
        (b'k', false) => "k", (b'k', true) => "K",
        (b'l', false) => "l", (b'l', true) => "L",
        (b'z', false) => "z", (b'z', true) => "Z",
        (b'x', false) => "x", (b'x', true) => "X",
        (b'c', false) => "c", (b'c', true) => "C",
        (b'v', false) => "v", (b'v', true) => "V",
        (b'b', false) => "b", (b'b', true) => "B",
        (b'n', false) => "n", (b'n', true) => "N",
        (b'm', false) => "m", (b'm', true) => "M",
        _ => "?",
    }
}
