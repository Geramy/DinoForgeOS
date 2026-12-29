//! Top status bar telemetry model and ASCII buffer helpers for `PhoneSession`.

/// Top status bar metrics (clock, 5G signal bars, Wi-Fi, battery % + 68W charging).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhoneStatusBar {
    clock_buf: [u8; 8],
    clock_len: usize,
    pub signal_bars: u8,
    pub wifi_connected: bool,
    pub battery_pct: u8,
    pub charging_68w: bool,
    battery_label: [u8; 12],
    battery_label_len: usize,
}

impl PhoneStatusBar {
    pub fn new() -> Self {
        let mut s = Self {
            clock_buf: [0u8; 8],
            clock_len: 0,
            signal_bars: 5,
            wifi_connected: false,
            battery_pct: 87,
            charging_68w: true,
            battery_label: [0u8; 12],
            battery_label_len: 0,
        };
        s.set_clock("09:41");
        s.refresh_battery_label();
        s
    }

    pub fn set_clock(&mut self, hhmm: &str) {
        self.clock_len = copy_str_to_buf(hhmm, &mut self.clock_buf);
    }

    pub fn clock(&self) -> &str {
        core::str::from_utf8(&self.clock_buf[..self.clock_len]).unwrap_or("00:00")
    }

    pub fn set_battery(&mut self, pct: u8, charging_68w: bool) {
        self.battery_pct = pct.min(100);
        self.charging_68w = charging_68w;
        self.refresh_battery_label();
    }

    pub fn battery_text(&self) -> &str {
        core::str::from_utf8(&self.battery_label[..self.battery_label_len]).unwrap_or("87%")
    }

    pub fn signal_text(&self) -> &'static str {
        match self.signal_bars {
            0 => "NO 5G",
            1 => "5G .",
            2 => "5G ..",
            3 => "5G ...",
            4 => "5G ....",
            _ => "5G 5/5",
        }
    }

    fn refresh_battery_label(&mut self) {
        self.battery_label.fill(0);
        let mut len = write_u32_ascii(self.battery_pct as u32, &mut self.battery_label, 0);
        if len < self.battery_label.len() {
            self.battery_label[len] = b'%';
            len += 1;
        }
        if self.charging_68w {
            for &b in b" 68W+" {
                if len < self.battery_label.len() {
                    self.battery_label[len] = b;
                    len += 1;
                }
            }
        }
        self.battery_label_len = len;
    }
}

pub(crate) fn copy_str_to_buf(src: &str, dst: &mut [u8]) -> usize {
    let b = src.as_bytes();
    let n = b.len().min(dst.len());
    dst.fill(0);
    dst[..n].copy_from_slice(&b[..n]);
    n
}

fn write_u32_ascii(mut val: u32, dst: &mut [u8], start: usize) -> usize {
    if start >= dst.len() {
        return start;
    }
    if val == 0 {
        dst[start] = b'0';
        return start + 1;
    }
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    while val > 0 && count < digits.len() {
        digits[count] = b'0' + (val % 10) as u8;
        val /= 10;
        count += 1;
    }
    let mut pos = start;
    for i in (0..count).rev() {
        if pos < dst.len() {
            dst[pos] = digits[i];
            pos += 1;
        }
    }
    pos
}
