//! Pure `#![no_std]` FIPS 180-4 SHA-256, salted PBKDF-style PIN stretching,
//! constant-time digest comparison, and hex encoding helpers.

/// Pure `#![no_std]` SHA-256 compression (FIPS 180-4) used for salted PIN verification.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let total_blocks = (data.len() + 9 + 63) / 64;
    for blk in 0..total_blocks {
        let mut block = [0u8; 64];
        let start = blk * 64;
        for i in 0..64 {
            let idx = start + i;
            if idx < data.len() {
                block[i] = data[idx];
            } else if idx == data.len() {
                block[i] = 0x80;
            }
        }
        if blk + 1 == total_blocks {
            block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        }

        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes a 256-bit salted stretched verifier hash (`128` rounds of SHA-256) for `pin`.
pub fn derive_pin_verifier(salt: &[u8; 16], pin: &[u8]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..16].copy_from_slice(salt);
    let plen = pin.len().min(32);
    buf[16..16 + plen].copy_from_slice(&pin[..plen]);
    buf[48..64].copy_from_slice(b"DINOFORGE_PIN_V1");
    let mut digest = sha256(&buf[..64]);
    for round in 0..128u32 {
        let mut rbuf = [0u8; 52];
        rbuf[..32].copy_from_slice(&digest);
        rbuf[32..48].copy_from_slice(salt);
        rbuf[48..52].copy_from_slice(&round.to_le_bytes());
        digest = sha256(&rbuf);
    }
    digest
}

/// Constant-time 32-byte digest comparison preventing timing side-channels.
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Formats `bytes` into lowercase ASCII hex in `out`, returning bytes written (`bytes.len() * 2`).
pub fn encode_hex(bytes: &[u8], out: &mut [u8]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut pos = 0usize;
    for &b in bytes {
        if pos + 2 > out.len() {
            break;
        }
        out[pos] = HEX[(b >> 4) as usize];
        out[pos + 1] = HEX[(b & 0x0F) as usize];
        pos += 2;
    }
    pos
}

/// Parses lowercase/uppercase ASCII hex into `out`, returning `true` if exact length matched.
pub fn decode_hex(hex: &str, out: &mut [u8]) -> bool {
    let b = hex.trim().as_bytes();
    if b.len() != out.len() * 2 {
        return false;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for i in 0..out.len() {
        let (Some(hi), Some(lo)) = (val(b[i * 2]), val(b[i * 2 + 1])) else {
            return false;
        };
        out[i] = (hi << 4) | lo;
    }
    true
}
