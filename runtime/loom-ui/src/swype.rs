//! Geometric 2D QWERTY Swype / Glide Keyboard Decoder (`#![no_std]`, zero heap).
//!
//! Uses exact QWERTY key coordinates + ordered path-proximity scoring with tolerance for
//! adjacent-key start/end imprecision, returning the top 3 real-time word predictions as the
//! user glides across the keyboard.

/// Compact high-frequency dictionary (English + Spanish + DinoForgeOS / mobile / tech terms).
pub const DICTIONARY: &[&str] = &[
    // Top English words (conversational, testing, OS, mobile)
    "the", "be", "to", "of", "and", "in", "that", "have", "it", "for", "not", "on", "with", "he",
    "as", "you", "do", "at", "this", "but", "his", "by", "from", "they", "we", "say", "her", "she",
    "or", "an", "will", "my", "one", "all", "would", "there", "their", "what", "so", "up", "out",
    "if", "about", "who", "get", "which", "go", "me", "when", "make", "can", "like", "time", "no",
    "just", "him", "know", "take", "people", "into", "year", "your", "good", "some", "could",
    "them", "see", "other", "than", "then", "now", "look", "only", "come", "its", "over", "think",
    "also", "back", "after", "use", "two", "how", "our", "work", "first", "well", "way", "even",
    "new", "want", "because", "any", "these", "give", "day", "most", "us", "is", "are", "was",
    "were", "been", "has", "had", "did", "does", "done", "doing", "going", "working", "works",
    "worked", "making", "looking", "trying", "testing", "test", "tests", "tested", "hello", "hey",
    "hi", "world", "yes", "yeah", "yep", "nope", "okay", "ok", "sure", "thanks", "thank", "please",
    "sorry", "welcome", "great", "awesome", "nice", "cool", "amazing", "sweet", "perfect", "super",
    "fast", "faster", "slow", "smooth", "clean", "looks", "really", "very", "much", "more", "less",
    "here", "where", "why", "right", "left", "down", "open", "close", "start", "stop", "save",
    "send", "sent", "call", "text", "chat", "swipe", "swype", "type", "typing", "keyboard",
    "mouse", "touch", "screen", "window", "windows", "menu", "bar", "dock", "icon", "icons",
    "font", "color", "dark", "light", "glass", "blur", "shadow", "frame", "speed", "power", "mode",
    "home", "house", "room", "car", "food", "water", "coffee", "beer", "lunch", "dinner", "today",
    "tomorrow", "tonight", "morning", "afternoon", "evening", "night", "week", "month", "ready",
    "almost", "still", "again", "never", "always", "maybe", "probably", "actually", "literally",
    "love", "hate", "need", "needs", "wanted", "found", "find", "check", "fix", "fixed", "fixing",
    "broken", "bug", "bugs", "error", "build", "built", "run", "running", "boot", "booting",
    "flash", "unlock", "locked", "lock", "key", "code", "password", "pin", "login", "user",
    "admin", "root", "system", "kernel", "driver", "drivers", "device", "devices", "hardware",
    "software", "update", "install", "download", "upload", "share", "shared", "nearby", "near",
    "tap", "pay", "card", "wallet", "bank", "money", "price", "buy", "bought", "store", "shop",
    "phone", "tablet", "laptop", "desktop", "computer", "monitor", "display", "camera", "photo",
    "video", "audio", "sound", "music", "mic", "speaker", "volume", "battery", "charge",
    "charging", "signal", "network", "internet", "online", "offline", "connect", "connected",
    "wifi", "bluetooth", "nfc", "uwb", "cellular", "sim", "esim", "data", "gpu", "cpu", "ram",
    "memory", "disk", "file", "files", "folder", "app", "apps", "settings", "setup", "guide",
    "help", "search", "security", "vault", "secure", "private", "privacy", "finger",
    "fingerprint", "face", "name", "language", "region", "clock", "date", "weather", "map",
    "maps", "location", "friend", "friends", "family", "happy", "fun", "play", "game", "games",
    "read", "write", "copy", "paste", "delete", "clear", "refresh", "reload", "restart", "reboot",
    "sleep", "wake", "show", "hide", "move", "drag", "click", "press", "hold", "release",
    "predict", "prediction", "word", "words", "letter", "letters", "saying", "something",
    "nothing", "everything", "anything", "someone", "everyone", "better", "best", "worse", "bad",
    "ugly", "pretty", "beautiful", "huge", "small", "big", "tiny", "short", "long", "high", "low",
    "hot", "cold", "warm", "true", "false", "zero", "hundred",
    // Brand / project / OS commands
    "dinoforge", "dinopay", "dinofs", "loom", "adreno", "snapdragon", "motorola", "edge",
    "fusion", "apple", "iphone", "ipad", "mac", "macbook", "android", "pixel", "samsung",
    "galaxy", "google", "amd", "ryzen", "intel", "qemu", "rust", "clang", "linux", "netstat",
    "ping", "dhcp", "curl", "vpp", "ls", "cat", "stat", "accel", "sessiond", "userd", "geramy",
    "mexico", "paz",
    // Common Spanish words
    "hola", "adios", "gracias", "por", "favor", "buenos", "dias", "buenas", "tardes", "noches",
    "como", "estas", "estoy", "bien", "mal", "si", "claro", "listo", "amigo", "amiga", "casa",
    "agua", "comida", "cafe", "playa", "sol", "calor", "telefono", "celular", "clave", "red",
    "donde", "cuando", "quien", "que", "porque", "pero", "tambien", "ahora", "hoy", "manana",
    "aqui", "alla", "mucho", "poco", "todo", "nada", "nuevo", "viejo", "grande", "pequeno",
    "abrir", "cerrar", "enviar", "llamar", "mensaje", "foto", "camara", "musica", "dinero",
    "pagar", "tarjeta", "buscar", "ayuda", "seguro", "nombre", "idioma", "espanol", "ingles",
];

/// Returns `(x, y)` in 10x scaled QWERTY units for ASCII letter `a..=z`.
#[inline]
pub const fn qwerty_pos(ch: u8) -> (i32, i32) {
    match ch.to_ascii_lowercase() {
        b'q' => (0, 0),   b'w' => (10, 0),  b'e' => (20, 0),  b'r' => (30, 0),  b't' => (40, 0),
        b'y' => (50, 0),  b'u' => (60, 0),  b'i' => (70, 0),  b'o' => (80, 0),  b'p' => (90, 0),
        b'a' => (5, 10),  b's' => (15, 10), b'd' => (25, 10), b'f' => (35, 10), b'g' => (45, 10),
        b'h' => (55, 10), b'j' => (65, 10), b'k' => (75, 10), b'l' => (85, 10),
        b'z' => (15, 20), b'x' => (25, 20), b'c' => (35, 20), b'v' => (45, 20), b'b' => (55, 20),
        b'n' => (65, 20), b'm' => (75, 20),
        _ => (45, 10),
    }
}

/// Squared Euclidean distance in 10x QWERTY units (`0` = same key, `<= 150` = adjacent key).
#[inline]
const fn key_dist2(a: u8, b: u8) -> i32 {
    let (ax, ay) = qwerty_pos(a);
    let (bx, by) = qwerty_pos(b);
    let dx = ax - bx;
    let dy = ay - by;
    dx * dx + dy * dy
}

/// Decodes a sequence of touched QWERTY keys (`a..=z`, deduplicated consecutive keys) into the
/// top 3 distinct best-matching words using 2D QWERTY geometric alignment + corner detection.
///
/// Tolerates 1-key-adjacent start/end imprecision and extra intermediate keys passed over during
/// gliding, while rewarding words that explain intentional direction-reversal corners on the path.
pub fn decode_top3(path: &[u8]) -> [Option<&'static str>; 3] {
    if path.len() < 2 {
        return [None, None, None];
    }
    let first = path[0].to_ascii_lowercase();
    let last = path[path.len() - 1].to_ascii_lowercase();

    // Detect geometric direction-change corners (dot(v_in, v_out) <= 0) along the swipe path.
    let mut is_corner = [false; 64];
    let plen = path.len().min(is_corner.len());
    for k in 1..plen.saturating_sub(1) {
        let (x0, y0) = qwerty_pos(path[k - 1]);
        let (x1, y1) = qwerty_pos(path[k]);
        let (x2, y2) = qwerty_pos(path[k + 1]);
        let v1x = x1 - x0;
        let v1y = y1 - y0;
        let v2x = x2 - x1;
        let v2y = y2 - y1;
        if v1x * v2x + v1y * v2y <= 0 {
            is_corner[k] = true;
        }
    }

    let mut best: [(Option<&'static str>, i32); 3] = [(None, i32::MAX); 3];

    for &word in DICTIONARY {
        let wb = word.as_bytes();
        if wb.len() < 2 {
            continue;
        }
        // Start & end geometric tolerance: exact = 0, adjacent key (<= 150) allowed with small cost
        let d_start = key_dist2(first, wb[0]);
        if d_start > 150 {
            continue;
        }
        let d_end = key_dist2(last, wb[wb.len() - 1]);
        if d_end > 150 {
            continue;
        }

        // Ordered greedy alignment of word's letters against the glide path (allowing adjacent hits)
        let mut pi = 0usize;
        let mut total_cost = d_start * 3 + d_end * 3;
        let mut missed = 0i32;

        // Collapse consecutive duplicate letters in word (e.g. "hello" -> 'h','e','l','o')
        let mut prev_wc = 0u8;
        let mut unique_letters = 0usize;
        for &wc in wb {
            if !wc.is_ascii_alphabetic() {
                continue;
            }
            if wc == prev_wc {
                continue;
            }
            prev_wc = wc;
            unique_letters += 1;

            // Search forward from `pi` for exact match (preferring corner hits) or closest adjacent
            let mut found_idx: Option<usize> = None;
            let mut found_d2 = i32::MAX;
            let mut found_corner = false;
            for j in pi..path.len() {
                let d2 = key_dist2(path[j], wc);
                let corner = j < is_corner.len() && is_corner[j];
                if d2 == 0 {
                    if found_d2 > 0 || (corner && !found_corner) {
                        found_idx = Some(j);
                        found_d2 = 0;
                        found_corner = corner;
                        if corner {
                            break;
                        }
                    }
                } else if found_d2 > 0 && d2 <= 150 && d2 < found_d2 {
                    found_idx = Some(j);
                    found_d2 = d2;
                    found_corner = corner;
                }
            }
            if let Some(idx) = found_idx {
                total_cost += found_d2;
                if found_d2 == 0 && found_corner {
                    total_cost -= 25;
                }
                pi = idx;
            } else {
                missed += 1;
                total_cost += 420;
            }
        }

        // Reject words that missed more than ~30% of their unique letters
        if missed > 1 || (unique_letters <= 3 && missed > 0) {
            continue;
        }

        // Mild preference for words whose unique-letter count is close to the swipe complexity
        let len_diff = (path.len() as i32 - unique_letters as i32).abs();
        total_cost += len_diff * 18;
        // Small reward for exact start + exact end
        if d_start == 0 && d_end == 0 {
            total_cost -= 40;
        }

        // Skip duplicate word if already ranked
        if best.iter().any(|&(w, _)| w == Some(word)) {
            continue;
        }

        // Insert into sorted top-3 leaderboard (lower cost = better match)
        for slot in 0..3 {
            if total_cost < best[slot].1 {
                for shift in (slot + 1..3).rev() {
                    best[shift] = best[shift - 1];
                }
                best[slot] = (Some(word), total_cost);
                break;
            }
        }
    }

    [best[0].0, best[1].0, best[2].0]
}
