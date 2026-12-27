//! On-Screen Virtual Touch Keyboard with QWERTY, Numeric PIN, Dialer Pad, and Swipe/Glide decoding.

use crate::UiFrame;
use crate::layout::{FlexDir, Rect, Sizing, solve_flex};
use crate::phone::{rect_center, rect_contains};
use runtime_abi::syscall::{GFX_OP_GLASS_PANEL, GFX_OP_ROUNDED_RECT, LoomGfxCmd};

/// Maximum keys emitted by a single virtual keyboard layout.
pub const MAX_OSK_KEYS: usize = 36;
/// Maximum distinct keys tracked during a single swipe/glide typing gesture.
pub const MAX_SWIPE_KEYS: usize = 24;
/// Maximum sampled pointer trail points recorded during a swipe/glide gesture.
pub const MAX_SWIPE_TRAIL: usize = 32;

/// Compact zero-allocation built-in swipe/glide dictionary (English, Spanish, and DinoForgeOS
/// shell commands). When no dictionary entry matches, raw key-path fallback is returned.
const SWIPE_DICTIONARY: &[&str] = &[
    // DinoForgeOS shell & network commands
    "netstat", "ping", "ls", "cat", "dhcp", "curl", "vpp", "help", "clear", "desktop", "status",
    "exit",
    // Common English words
    "hello", "world", "thanks", "please", "morning", "night", "good", "yes", "no", "home",
    "phone", "wifi", "camera", "music", "dinoforge", "ready", "message", "call", "love", "okay",
    "where", "when", "what", "test", "quick", "speed", "secure",
    // Common Spanish words
    "hola", "gracias", "buenos", "dias", "noche", "casa", "telefono", "si", "por", "favor",
    "amigo", "listo",
];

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

    fn layout_qwerty(&self, out: &mut [KeyHitbox; MAX_OSK_KEYS], upper: bool, nums: bool) -> usize {
        const ROW0_LOWER: [(u8, &str); 10] = [
            (b'q', "q"), (b'w', "w"), (b'e', "e"), (b'r', "r"), (b't', "t"),
            (b'y', "y"), (b'u', "u"), (b'i', "i"), (b'o', "o"), (b'p', "p"),
        ];
        const ROW0_UPPER: [(u8, &str); 10] = [
            (b'Q', "Q"), (b'W', "W"), (b'E', "E"), (b'R', "R"), (b'T', "T"),
            (b'Y', "Y"), (b'U', "U"), (b'I', "I"), (b'O', "O"), (b'P', "P"),
        ];
        const ROW0_NUMS: [(u8, &str); 10] = [
            (b'1', "1"), (b'2', "2"), (b'3', "3"), (b'4', "4"), (b'5', "5"),
            (b'6', "6"), (b'7', "7"), (b'8', "8"), (b'9', "9"), (b'0', "0"),
        ];

        const ROW1_LOWER: [(u8, &str); 9] = [
            (b'a', "a"), (b's', "s"), (b'd', "d"), (b'f', "f"), (b'g', "g"),
            (b'h', "h"), (b'j', "j"), (b'k', "k"), (b'l', "l"),
        ];
        const ROW1_UPPER: [(u8, &str); 9] = [
            (b'A', "A"), (b'S', "S"), (b'D', "D"), (b'F', "F"), (b'G', "G"),
            (b'H', "H"), (b'J', "J"), (b'K', "K"), (b'L', "L"),
        ];
        const ROW1_NUMS: [(u8, &str); 9] = [
            (b'-', "-"), (b'/', "/"), (b':', ":"), (b';', ";"), (b'(', "("),
            (b')', ")"), (b'$', "$"), (b'&', "&"), (b'@', "@"),
        ];

        const ROW2_LOWER: [(u8, &str); 7] = [
            (b'z', "z"), (b'x', "x"), (b'c', "c"), (b'v', "v"), (b'b', "b"),
            (b'n', "n"), (b'm', "m"),
        ];
        const ROW2_UPPER: [(u8, &str); 7] = [
            (b'Z', "Z"), (b'X', "X"), (b'C', "C"), (b'V', "V"), (b'B', "B"),
            (b'N', "N"), (b'M', "M"),
        ];
        const ROW2_NUMS: [(u8, &str); 7] = [
            (b'.', "."), (b',', ","), (b'?', "?"), (b'!', "!"), (b'_', "_"),
            (b'#', "#"), (b'+', "+"),
        ];

        let pad = (self.bounds.w / 60).clamp(4, 16);
        let gap = (self.bounds.w / 90).clamp(3, 12);
        let [r0, r1, r2, r3] = solve_flex(
            self.bounds,
            FlexDir::Column,
            pad,
            gap,
            [Sizing::Grow(1), Sizing::Grow(1), Sizing::Grow(1), Sizing::Grow(1)],
        );

        let mut idx = 0usize;

        let row0_data = if nums {
            &ROW0_NUMS
        } else if upper {
            &ROW0_UPPER
        } else {
            &ROW0_LOWER
        };
        let row0_rects = solve_flex(r0, FlexDir::Row, 0, gap, [Sizing::Grow(1); 10]);
        for i in 0..10 {
            out[idx] = KeyHitbox {
                key: OskKey::Char(row0_data[i].0),
                label: row0_data[i].1,
                rect: row0_rects[i],
            };
            idx += 1;
        }

        let r1_inset_x = r1.w / 20;
        let r1_box = Rect {
            x: r1.x + r1_inset_x,
            y: r1.y,
            w: r1.w.saturating_sub(r1_inset_x * 2),
            h: r1.h,
        };
        let row1_data = if nums {
            &ROW1_NUMS
        } else if upper {
            &ROW1_UPPER
        } else {
            &ROW1_LOWER
        };
        let row1_rects = solve_flex(r1_box, FlexDir::Row, 0, gap, [Sizing::Grow(1); 9]);
        for i in 0..9 {
            out[idx] = KeyHitbox {
                key: OskKey::Char(row1_data[i].0),
                label: row1_data[i].1,
                rect: row1_rects[i],
            };
            idx += 1;
        }

        let row2_data = if nums {
            &ROW2_NUMS
        } else if upper {
            &ROW2_UPPER
        } else {
            &ROW2_LOWER
        };
        let row2_rects = solve_flex(
            r2,
            FlexDir::Row,
            0,
            gap,
            [
                Sizing::Grow(2),
                Sizing::Grow(1),
                Sizing::Grow(1),
                Sizing::Grow(1),
                Sizing::Grow(1),
                Sizing::Grow(1),
                Sizing::Grow(1),
                Sizing::Grow(1),
                Sizing::Grow(2),
            ],
        );
        out[idx] = KeyHitbox {
            key: OskKey::Shift,
            label: if upper { "SHF*" } else { "SHF" },
            rect: row2_rects[0],
        };
        idx += 1;
        for i in 0..7 {
            out[idx] = KeyHitbox {
                key: OskKey::Char(row2_data[i].0),
                label: row2_data[i].1,
                rect: row2_rects[i + 1],
            };
            idx += 1;
        }
        out[idx] = KeyHitbox {
            key: OskKey::Backspace,
            label: "DEL",
            rect: row2_rects[8],
        };
        idx += 1;

        let row3_rects = solve_flex(
            r3,
            FlexDir::Row,
            0,
            gap,
            [Sizing::Grow(2), Sizing::Grow(6), Sizing::Grow(2)],
        );
        out[idx] = KeyHitbox {
            key: OskKey::ToggleNumbers,
            label: if nums { "ABC" } else { "123" },
            rect: row3_rects[0],
        };
        idx += 1;
        out[idx] = KeyHitbox {
            key: OskKey::Space,
            label: "SPACE",
            rect: row3_rects[1],
        };
        idx += 1;
        out[idx] = KeyHitbox {
            key: OskKey::Enter,
            label: "ENT",
            rect: row3_rects[2],
        };
        idx += 1;

        idx
    }

    fn layout_numeric(&self, out: &mut [KeyHitbox; MAX_OSK_KEYS], is_dialer: bool) -> usize {
        const DIGITS: [[(u8, &str); 3]; 4] = [
            [(b'1', "1"), (b'2', "2"), (b'3', "3")],
            [(b'4', "4"), (b'5', "5"), (b'6', "6")],
            [(b'7', "7"), (b'8', "8"), (b'9', "9")],
            [(b'*', "*"), (b'0', "0"), (b'#', "#")],
        ];
        let pad = (self.bounds.w / 48).clamp(6, 20);
        let gap = (self.bounds.w / 72).clamp(4, 14);
        let rows = solve_flex(
            self.bounds,
            FlexDir::Column,
            pad,
            gap,
            [
                Sizing::Grow(1),
                Sizing::Grow(1),
                Sizing::Grow(1),
                Sizing::Grow(1),
                Sizing::Grow(1),
            ],
        );

        let mut idx = 0usize;
        for r in 0..4 {
            let cols = solve_flex(
                rows[r],
                FlexDir::Row,
                0,
                gap,
                [Sizing::Grow(1), Sizing::Grow(1), Sizing::Grow(1)],
            );
            for c in 0..3 {
                out[idx] = KeyHitbox {
                    key: OskKey::Char(DIGITS[r][c].0),
                    label: DIGITS[r][c].1,
                    rect: cols[c],
                };
                idx += 1;
            }
        }

        let bottom = solve_flex(
            rows[4],
            FlexDir::Row,
            0,
            gap,
            [Sizing::Grow(2), Sizing::Grow(1)],
        );
        out[idx] = KeyHitbox {
            key: if is_dialer { OskKey::Call } else { OskKey::Enter },
            label: if is_dialer { "CALL" } else { "OK" },
            rect: bottom[0],
        };
        idx += 1;
        out[idx] = KeyHitbox {
            key: OskKey::Backspace,
            label: "DEL",
            rect: bottom[1],
        };
        idx += 1;
        idx
    }
}

/// Zero-allocation swipe/glide word matcher against `SWIPE_DICTIONARY`.
fn match_swipe_dictionary(path: &[u8]) -> Option<&'static str> {
    if path.len() < 2 {
        return None;
    }

    for &word in SWIPE_DICTIONARY {
        if word.as_bytes() == path {
            return Some(word);
        }
    }

    for &word in SWIPE_DICTIONARY {
        let mut collapsed = [0u8; MAX_SWIPE_KEYS];
        let clen = collapse_consecutive(word.as_bytes(), &mut collapsed);
        if &collapsed[..clen] == path {
            return Some(word);
        }
    }

    let first = path[0];
    let last = path[path.len() - 1];
    let mut best: Option<(&'static str, usize)> = None;

    for &word in SWIPE_DICTIONARY {
        let wb = word.as_bytes();
        if wb.len() < 2 || wb[0] != first || wb[wb.len() - 1] != last {
            continue;
        }
        let mut collapsed = [0u8; MAX_SWIPE_KEYS];
        let clen = collapse_consecutive(wb, &mut collapsed);
        if clen <= path.len() && is_subsequence(&collapsed[..clen], path) {
            let penalty = path.len() - clen;
            if best.is_none_or(|(_, best_pen)| penalty < best_pen) {
                best = Some((word, penalty));
            }
        }
    }

    best.map(|(w, _)| w)
}

fn collapse_consecutive(src: &[u8], out: &mut [u8; MAX_SWIPE_KEYS]) -> usize {
    let mut len = 0usize;
    for &b in src {
        if len > 0 && out[len - 1] == b {
            continue;
        }
        if len < out.len() {
            out[len] = b;
            len += 1;
        }
    }
    len
}

fn is_subsequence(needle: &[u8], haystack: &[u8]) -> bool {
    let mut ni = 0usize;
    for &h in haystack {
        if ni < needle.len() && needle[ni] == h {
            ni += 1;
        }
    }
    ni == needle.len()
}
