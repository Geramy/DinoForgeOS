//! On-Screen Virtual Touch Keyboard with QWERTY, Numeric PIN, Dialer Pad, and Swipe/Glide decoding.

use crate::UiFrame;
use crate::layout::Rect;
use crate::phone::keyboard_layout::match_swipe_dictionary;
use crate::phone::{rect_center, rect_contains};
use runtime_abi::syscall::{GFX_OP_GLASS_PANEL, GFX_OP_ROUNDED_RECT, LoomGfxCmd};

/// Maximum keys emitted by a single virtual keyboard layout.
pub const MAX_OSK_KEYS: usize = 36;
/// Maximum distinct keys tracked during a single swipe/glide typing gesture.
pub const MAX_SWIPE_KEYS: usize = 24;
/// Maximum sampled pointer trail points recorded during a swipe/glide gesture.
pub const MAX_SWIPE_TRAIL: usize = 32;

/// Virtual keyboard layout modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyboardMode {
    QwertyLower,
    QwertyUpper,
    Numbers,
    NumericPin,
    DialerPad,
}

/// Logical key emitted by `TouchKeyboard::hit_test`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OskKey {
    Char(u8),
    Shift,
    ToggleNumbers,
    Backspace,
    Space,
    Enter,
    Call,
}

/// Single key hitbox computed by `TouchKeyboard::layout_keys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyHitbox {
    pub key: OskKey,
    pub label: &'static str,
    pub rect: Rect,
}

impl KeyHitbox {
    pub const EMPTY: Self = Self {
        key: OskKey::Space,
        label: "",
        rect: Rect::ZERO,
    };
}

/// Zero-allocation On-Screen Virtual Touch Keyboard supporting QWERTY, Swipe/Glide typing,
/// Numeric PIN, and Dialer Pad layouts with exact bounding-box hit-testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchKeyboard {
    pub bounds: Rect,
    pub mode: KeyboardMode,
    swipe_active: bool,
    swipe_keys: [u8; MAX_SWIPE_KEYS],
    swipe_key_len: usize,
    swipe_trail: [(u32, u32); MAX_SWIPE_TRAIL],
    swipe_trail_len: usize,
    decoded_word: [u8; MAX_SWIPE_KEYS],
    decoded_len: usize,
}

impl TouchKeyboard {
    pub const fn new(bounds: Rect, mode: KeyboardMode) -> Self {
        Self {
            bounds,
            mode,
            swipe_active: false,
            swipe_keys: [0u8; MAX_SWIPE_KEYS],
            swipe_key_len: 0,
            swipe_trail: [(0, 0); MAX_SWIPE_TRAIL],
            swipe_trail_len: 0,
            decoded_word: [0u8; MAX_SWIPE_KEYS],
            decoded_len: 0,
        }
    }

    pub fn set_bounds(&mut self, bounds: Rect) {
        self.bounds = bounds;
    }

    pub fn set_mode(&mut self, mode: KeyboardMode) {
        self.mode = mode;
    }

    pub const fn is_qwerty(&self) -> bool {
        matches!(
            self.mode,
            KeyboardMode::QwertyLower | KeyboardMode::QwertyUpper | KeyboardMode::Numbers
        )
    }

    pub const fn swipe_is_active(&self) -> bool {
        self.swipe_active
    }

    /// Returns the sampled pointer trail `(x, y)` points recorded during the active glide gesture.
    pub fn swipe_trail(&self) -> &[(u32, u32)] {
        &self.swipe_trail[..self.swipe_trail_len]
    }

    /// Returns the ordered sequence of distinct keys visited during the active/last swipe gesture.
    pub fn swipe_path(&self) -> &str {
        core::str::from_utf8(&self.swipe_keys[..self.swipe_key_len]).unwrap_or("")
    }

    /// Begins a swipe/glide typing gesture at `(x, y)`. Returns `true` if `(x, y)` landed on a
    /// character key inside the QWERTY keyboard.
    pub fn swipe_begin(&mut self, x: u32, y: u32) -> bool {
        self.swipe_active = false;
        self.swipe_key_len = 0;
        self.swipe_trail_len = 0;
        if !self.is_qwerty() || !rect_contains(self.bounds, x, y) {
            return false;
        }
        if let Some(OskKey::Char(ch)) = self.hit_test(x, y) {
            self.swipe_active = true;
            self.record_swipe_point(x, y);
            self.record_swipe_key(ch);
            true
        } else {
            false
        }
    }

    /// Advances an active swipe/glide typing gesture to `(x, y)`, recording trail points and any
    /// new distinct character keys dragged across.
    pub fn swipe_move(&mut self, x: u32, y: u32) {
        if !self.swipe_active {
            return;
        }
        self.record_swipe_point(x, y);
        if let Some(OskKey::Char(ch)) = self.hit_test(x, y) {
            self.record_swipe_key(ch);
        }
    }

    /// Completes a swipe/glide typing gesture and resolves the swiped word using the built-in
    /// zero-alloc word/command matcher (with raw key-path fallback when no dictionary word matches).
    pub fn swipe_end(&mut self) -> Option<&str> {
        let was_active = self.swipe_active;
        self.swipe_active = false;
        if !was_active || self.swipe_key_len < 2 {
            self.swipe_trail_len = 0;
            return None;
        }

        let path = &self.swipe_keys[..self.swipe_key_len];
        let matched = match_swipe_dictionary(path);
        self.decoded_word.fill(0);
        if let Some(dict_word) = matched {
            let b = dict_word.as_bytes();
            let n = b.len().min(self.decoded_word.len());
            self.decoded_word[..n].copy_from_slice(&b[..n]);
            self.decoded_len = n;
        } else {
            let n = path.len().min(self.decoded_word.len());
            self.decoded_word[..n].copy_from_slice(&path[..n]);
            self.decoded_len = n;
        }

        if self.mode == KeyboardMode::QwertyUpper && self.decoded_len > 0 {
            self.decoded_word[0] = self.decoded_word[0].to_ascii_uppercase();
        }
        self.swipe_trail_len = 0;
        core::str::from_utf8(&self.decoded_word[..self.decoded_len]).ok()
    }

    fn record_swipe_point(&mut self, x: u32, y: u32) {
        if self.swipe_trail_len > 0 {
            let (px, py) = self.swipe_trail[self.swipe_trail_len - 1];
            if px.abs_diff(x) < 4 && py.abs_diff(y) < 4 {
                return;
            }
        }
        if self.swipe_trail_len < MAX_SWIPE_TRAIL {
            self.swipe_trail[self.swipe_trail_len] = (x, y);
            self.swipe_trail_len += 1;
        }
    }

    fn record_swipe_key(&mut self, ch: u8) {
        let lower = ch.to_ascii_lowercase();
        if self.swipe_key_len > 0 && self.swipe_keys[self.swipe_key_len - 1] == lower {
            return;
        }
        if self.swipe_key_len < MAX_SWIPE_KEYS {
            self.swipe_keys[self.swipe_key_len] = lower;
            self.swipe_key_len += 1;
        }
    }

    /// Computes deterministic non-overlapping key hitboxes for the current mode.
    pub fn layout_keys(&self, out: &mut [KeyHitbox; MAX_OSK_KEYS]) -> usize {
        for slot in out.iter_mut() {
            *slot = KeyHitbox::EMPTY;
        }
        match self.mode {
            KeyboardMode::QwertyLower => self.layout_qwerty(out, false, false),
            KeyboardMode::QwertyUpper => self.layout_qwerty(out, true, false),
            KeyboardMode::Numbers => self.layout_qwerty(out, false, true),
            KeyboardMode::NumericPin => self.layout_numeric(out, false),
            KeyboardMode::DialerPad => self.layout_numeric(out, true),
        }
    }

    /// Exact bounding-box hit-test returning the tapped `OskKey`, if any.
    pub fn hit_test(&self, x: u32, y: u32) -> Option<OskKey> {
        let mut keys = [KeyHitbox::EMPTY; MAX_OSK_KEYS];
        let count = self.layout_keys(&mut keys);
        for k in &keys[..count] {
            if rect_contains(k.rect, x, y) {
                return Some(k.key);
            }
        }
        None
    }

    /// Returns the exact bounding rectangle for `target` in the current keyboard layout.
    pub fn key_rect(&self, target: OskKey) -> Option<Rect> {
        let mut keys = [KeyHitbox::EMPTY; MAX_OSK_KEYS];
        let count = self.layout_keys(&mut keys);
        keys[..count]
            .iter()
            .find(|k| k.key == target)
            .map(|k| k.rect)
    }

    /// Returns the center `(x, y)` tap coordinates for `target` in the current keyboard layout.
    pub fn key_center(&self, target: OskKey) -> Option<(u32, u32)> {
        self.key_rect(target).map(rect_center)
    }

    /// Appends keyboard background panel, rounded keys, labels, and optional glide-trail markers
    /// directly into `frame`.
    pub fn render_into<'a>(&self, frame: &mut UiFrame<'a>) {
        frame.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: self.bounds.x,
            y: self.bounds.y,
            w: self.bounds.w,
            h: self.bounds.h,
            radius: 16,
            color0: 0x0C1322EA,
            color1: 0x4EA8DEAA,
        });

        let mut keys = [KeyHitbox::EMPTY; MAX_OSK_KEYS];
        let count = self.layout_keys(&mut keys);
        for k in &keys[..count] {
            let (bg, fg) = match k.key {
                OskKey::Enter => (0x2A9D8FE8, 0xFFFFFFFF),
                OskKey::Call => (0x2DC653E8, 0xFFFFFFFF),
                OskKey::Backspace | OskKey::Shift | OskKey::ToggleNumbers => {
                    (0x233554E8, 0x90E0EFFF)
                }
                _ => (0x18253CE8, 0xF1FAEEFF),
            };
            frame.push_cmd(LoomGfxCmd {
                op: GFX_OP_ROUNDED_RECT,
                x: k.rect.x,
                y: k.rect.y,
                w: k.rect.w,
                h: k.rect.h,
                radius: 10,
                color0: bg,
                color1: 0,
            });
            let text_w = (k.label.len() as u32).saturating_mul(8);
            let tx = k.rect.x + k.rect.w.saturating_sub(text_w) / 2;
            let ty = k.rect.y + k.rect.h.saturating_sub(8) / 2;
            frame.push_text(tx, ty, fg, k.label);
        }

        if self.swipe_active {
            let step = (self.swipe_trail_len / 8).max(1);
            let mut i = 0;
            while i < self.swipe_trail_len {
                let (px, py) = self.swipe_trail[i];
                frame.push_cmd(LoomGfxCmd {
                    op: GFX_OP_ROUNDED_RECT,
                    x: px.saturating_sub(4),
                    y: py.saturating_sub(4),
                    w: 8,
                    h: 8,
                    radius: 4,
                    color0: 0x64DFDFC8,
                    color1: 0,
                });
                i += step;
            }
        }
    }
}
