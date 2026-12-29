//! Flexbox keyboard layouts (QWERTY, Numbers, PIN, Dialer) and swipe dictionary matcher.

use crate::layout::{FlexDir, Rect, Sizing, solve_flex};
use crate::phone::keyboard::{KeyHitbox, MAX_OSK_KEYS, MAX_SWIPE_KEYS, OskKey, TouchKeyboard};

const SWIPE_DICTIONARY: &[&str] = &[
    "netstat", "ping", "ls", "cat", "dhcp", "curl", "vpp", "help", "clear", "desktop", "status",
    "exit",
    "hello", "world", "thanks", "please", "morning", "night", "good", "yes", "no", "home",
    "phone", "wifi", "camera", "music", "dinoforge", "ready", "message", "call", "love", "okay",
    "where", "when", "what", "test", "quick", "speed", "secure",
    "hola", "gracias", "buenos", "dias", "noche", "casa", "telefono", "si", "por", "favor",
    "amigo", "listo",
];

impl TouchKeyboard {
    pub(crate) fn layout_qwerty(
        &self,
        out: &mut [KeyHitbox; MAX_OSK_KEYS],
        upper: bool,
        nums: bool,
    ) -> usize {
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
        let row0_data = if nums { &ROW0_NUMS } else if upper { &ROW0_UPPER } else { &ROW0_LOWER };
        let row0_rects = solve_flex(r0, FlexDir::Row, 0, gap, [Sizing::Grow(1); 10]);
        for i in 0..10 {
            out[idx] = KeyHitbox { key: OskKey::Char(row0_data[i].0), label: row0_data[i].1, rect: row0_rects[i] };
            idx += 1;
        }

        let r1_inset_x = r1.w / 20;
        let r1_box = Rect { x: r1.x + r1_inset_x, y: r1.y, w: r1.w.saturating_sub(r1_inset_x * 2), h: r1.h };
        let row1_data = if nums { &ROW1_NUMS } else if upper { &ROW1_UPPER } else { &ROW1_LOWER };
        let row1_rects = solve_flex(r1_box, FlexDir::Row, 0, gap, [Sizing::Grow(1); 9]);
        for i in 0..9 {
            out[idx] = KeyHitbox { key: OskKey::Char(row1_data[i].0), label: row1_data[i].1, rect: row1_rects[i] };
            idx += 1;
        }

        let row2_data = if nums { &ROW2_NUMS } else if upper { &ROW2_UPPER } else { &ROW2_LOWER };
        let row2_rects = solve_flex(
            r2, FlexDir::Row, 0, gap,
            [
                Sizing::Grow(2), Sizing::Grow(1), Sizing::Grow(1), Sizing::Grow(1), Sizing::Grow(1),
                Sizing::Grow(1), Sizing::Grow(1), Sizing::Grow(1), Sizing::Grow(2),
            ],
        );
        out[idx] = KeyHitbox { key: OskKey::Shift, label: if upper { "SHF*" } else { "SHF" }, rect: row2_rects[0] };
        idx += 1;
        for i in 0..7 {
            out[idx] = KeyHitbox { key: OskKey::Char(row2_data[i].0), label: row2_data[i].1, rect: row2_rects[i + 1] };
            idx += 1;
        }
        out[idx] = KeyHitbox { key: OskKey::Backspace, label: "DEL", rect: row2_rects[8] };
        idx += 1;

        let row3_rects = solve_flex(r3, FlexDir::Row, 0, gap, [Sizing::Grow(2), Sizing::Grow(6), Sizing::Grow(2)]);
        out[idx] = KeyHitbox { key: OskKey::ToggleNumbers, label: if nums { "ABC" } else { "123" }, rect: row3_rects[0] };
        idx += 1;
        out[idx] = KeyHitbox { key: OskKey::Space, label: "SPACE", rect: row3_rects[1] };
        idx += 1;
        out[idx] = KeyHitbox { key: OskKey::Enter, label: "ENT", rect: row3_rects[2] };
        idx + 1
    }

    pub(crate) fn layout_numeric(&self, out: &mut [KeyHitbox; MAX_OSK_KEYS], is_dialer: bool) -> usize {
        const DIGITS: [[(u8, &str); 3]; 4] = [
            [(b'1', "1"), (b'2', "2"), (b'3', "3")],
            [(b'4', "4"), (b'5', "5"), (b'6', "6")],
            [(b'7', "7"), (b'8', "8"), (b'9', "9")],
            [(b'*', "*"), (b'0', "0"), (b'#', "#")],
        ];
        let pad = (self.bounds.w / 48).clamp(6, 20);
        let gap = (self.bounds.w / 72).clamp(4, 14);
        let rows = solve_flex(self.bounds, FlexDir::Column, pad, gap, [Sizing::Grow(1); 5]);

        let mut idx = 0usize;
        for r in 0..4 {
            let cols = solve_flex(rows[r], FlexDir::Row, 0, gap, [Sizing::Grow(1); 3]);
            for c in 0..3 {
                out[idx] = KeyHitbox { key: OskKey::Char(DIGITS[r][c].0), label: DIGITS[r][c].1, rect: cols[c] };
                idx += 1;
            }
        }
        let bottom = solve_flex(rows[4], FlexDir::Row, 0, gap, [Sizing::Grow(2), Sizing::Grow(1)]);
        out[idx] = KeyHitbox {
            key: if is_dialer { OskKey::Call } else { OskKey::Enter },
            label: if is_dialer { "CALL" } else { "OK" },
            rect: bottom[0],
        };
        idx += 1;
        out[idx] = KeyHitbox { key: OskKey::Backspace, label: "DEL", rect: bottom[1] };
        idx + 1
    }
}

/// Zero-allocation swipe/glide word matcher against `SWIPE_DICTIONARY`.
pub(crate) fn match_swipe_dictionary(path: &[u8]) -> Option<&'static str> {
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
