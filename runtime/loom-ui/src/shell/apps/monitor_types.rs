//! Zero-heap live CPU, RAM (EMC/LPDDR), and GPU telemetry model for System Studio.

use core::fmt::{self, Write};
use runtime_abi::syscall::PowerStateAbi;

struct FixedFmt<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Write for FixedFmt<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let take = s.len().min(self.buf.len().saturating_sub(self.len));
        self.buf[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

fn fmt_into<const N: usize>(buf: &mut [u8; N], args: fmt::Arguments<'_>) -> usize {
    buf.fill(0);
    let mut w = FixedFmt { buf, len: 0 };
    let _ = w.write_fmt(args);
    w.len
}

fn write_bw(buf: &mut [u8; 32], cur_mb_s: u32, max_mb_s: u32) -> usize {
    if max_mb_s >= 1000 {
        let max_g_int = max_mb_s / 1000;
        let max_g_dec = (max_mb_s % 1000) / 100;
        if cur_mb_s >= 1000 {
            fmt_into(
                buf,
                format_args!(
                    "{}.{} / {}.{} GB/s",
                    cur_mb_s / 1000,
                    (cur_mb_s % 1000) / 100,
                    max_g_int,
                    max_g_dec
                ),
            )
        } else {
            fmt_into(
                buf,
                format_args!("{} MB/s / {}.{} GB/s", cur_mb_s, max_g_int, max_g_dec),
            )
        }
    } else {
        fmt_into(buf, format_args!("{} / {} MB/s", cur_mb_s, max_mb_s.max(1)))
    }
}

/// Live CPU, RAM, and GPU frequency, utilization, and memory-bandwidth telemetry for System Studio.
#[derive(Clone, Copy)]
pub struct SystemStudioTelemetry {
    pub cpu_freq_mhz: u32,
    pub cpu_max_mhz: u32,
    pub cpu_usage_pct: u8,
    pub cpu_bw_mb_s: u32,
    pub cpu_bw_pct: u8,

    pub ram_freq_mhz: u32,
    pub ram_max_mhz: u32,
    pub ram_used_mib: u32,
    pub ram_total_mib: u32,
    pub ram_usage_pct: u8,
    pub ram_bw_mb_s: u32,
    pub ram_bw_max_mb_s: u32,
    pub ram_bw_pct: u8,

    pub gpu_freq_mhz: u32,
    pub gpu_max_mhz: u32,
    pub gpu_usage_pct: u8,
    pub gpu_bw_mb_s: u32,
    pub gpu_bw_pct: u8,

    cpu_freq_buf: [u8; 20],
    cpu_freq_len: usize,
    cpu_use_buf: [u8; 16],
    cpu_use_len: usize,
    cpu_bw_buf: [u8; 32],
    cpu_bw_len: usize,

    ram_freq_buf: [u8; 20],
    ram_freq_len: usize,
    ram_use_buf: [u8; 32],
    ram_use_len: usize,
    ram_bw_buf: [u8; 32],
    ram_bw_len: usize,

    gpu_freq_buf: [u8; 20],
    gpu_freq_len: usize,
    gpu_use_buf: [u8; 16],
    gpu_use_len: usize,
    gpu_bw_buf: [u8; 32],
    gpu_bw_len: usize,
}

impl SystemStudioTelemetry {
    pub fn new() -> Self {
        let mut s = Self {
            cpu_freq_mhz: 0,
            cpu_max_mhz: 0,
            cpu_usage_pct: 0,
            cpu_bw_mb_s: 0,
            cpu_bw_pct: 0,
            ram_freq_mhz: 0,
            ram_max_mhz: 0,
            ram_used_mib: 0,
            ram_total_mib: 0,
            ram_usage_pct: 0,
            ram_bw_mb_s: 0,
            ram_bw_max_mb_s: 0,
            ram_bw_pct: 0,
            gpu_freq_mhz: 0,
            gpu_max_mhz: 0,
            gpu_usage_pct: 0,
            gpu_bw_mb_s: 0,
            gpu_bw_pct: 0,
            cpu_freq_buf: [0; 20],
            cpu_freq_len: 0,
            cpu_use_buf: [0; 16],
            cpu_use_len: 0,
            cpu_bw_buf: [0; 32],
            cpu_bw_len: 0,
            ram_freq_buf: [0; 20],
            ram_freq_len: 0,
            ram_use_buf: [0; 32],
            ram_use_len: 0,
            ram_bw_buf: [0; 32],
            ram_bw_len: 0,
            gpu_freq_buf: [0; 20],
            gpu_freq_len: 0,
            gpu_use_buf: [0; 16],
            gpu_use_len: 0,
            gpu_bw_buf: [0; 32],
            gpu_bw_len: 0,
        };
        let mut def = PowerStateAbi::default();
        def.domain_freq_khz[0] = 1_020_000;
        def.domain_max_khz[0] = 1_785_000;
        def.domain_freq_khz[1] = 800_000;
        def.domain_max_khz[1] = 1_600_000;
        def.domain_freq_khz[2] = 307_200;
        def.domain_max_khz[2] = 768_000;
        def.ram_total_mib = 4096;
        def.ram_used_mib = 256;
        def.ram_usage_pct = 6;
        def.ram_bw_max_mb_s = 12_800;
        def.sched_busy_pct = 8;
        s.update_from_power_state(&def);
        s
    }

    pub fn update_from_power_state(&mut self, p: &PowerStateAbi) {
        self.cpu_freq_mhz = p.domain_freq_khz[0] / 1000;
        self.cpu_max_mhz = p.domain_max_khz[0].max(p.domain_freq_khz[0]) / 1000;
        self.cpu_usage_pct = p.sched_busy_pct.min(100);
        self.cpu_bw_mb_s = p.cpu_bw_mb_s;

        self.ram_freq_mhz = p.domain_freq_khz[1] / 1000;
        self.ram_max_mhz = p.domain_max_khz[1].max(p.domain_freq_khz[1]) / 1000;
        self.ram_used_mib = p.ram_used_mib;
        self.ram_total_mib = p.ram_total_mib;
        self.ram_usage_pct = p.ram_usage_pct.min(100);
        self.ram_bw_mb_s = p.ram_bw_mb_s;
        self.ram_bw_max_mb_s = p.ram_bw_max_mb_s.max(1_000);

        self.gpu_freq_mhz = p.domain_freq_khz[2] / 1000;
        self.gpu_max_mhz = p.domain_max_khz[2].max(p.domain_freq_khz[2]) / 1000;
        self.gpu_usage_pct = p.gpu_usage_pct.min(100);
        self.gpu_bw_mb_s = p.gpu_bw_mb_s;

        let cpu_bw_cap = (self.ram_bw_max_mb_s / 2).max(1_000);
        let gpu_bw_cap = (self.ram_bw_max_mb_s / 2).max(1_000);
        self.cpu_bw_pct = ((self.cpu_bw_mb_s as u64 * 100) / cpu_bw_cap as u64).min(100) as u8;
        self.ram_bw_pct =
            ((self.ram_bw_mb_s as u64 * 100) / self.ram_bw_max_mb_s as u64).min(100) as u8;
        self.gpu_bw_pct = ((self.gpu_bw_mb_s as u64 * 100) / gpu_bw_cap as u64).min(100) as u8;

        self.cpu_freq_len = fmt_into(&mut self.cpu_freq_buf, format_args!("{} MHz", self.cpu_freq_mhz));
        self.cpu_use_len = fmt_into(&mut self.cpu_use_buf, format_args!("{}%", self.cpu_usage_pct));
        self.cpu_bw_len = write_bw(&mut self.cpu_bw_buf, self.cpu_bw_mb_s, cpu_bw_cap);

        self.ram_freq_len = fmt_into(&mut self.ram_freq_buf, format_args!("{} MHz", self.ram_freq_mhz));
        self.ram_use_len = fmt_into(
            &mut self.ram_use_buf,
            format_args!("{}/{} MiB ({}%)", self.ram_used_mib, self.ram_total_mib, self.ram_usage_pct),
        );
        self.ram_bw_len = write_bw(&mut self.ram_bw_buf, self.ram_bw_mb_s, self.ram_bw_max_mb_s);

        self.gpu_freq_len = fmt_into(&mut self.gpu_freq_buf, format_args!("{} MHz", self.gpu_freq_mhz));
        self.gpu_use_len = fmt_into(&mut self.gpu_use_buf, format_args!("{}%", self.gpu_usage_pct));
        self.gpu_bw_len = write_bw(&mut self.gpu_bw_buf, self.gpu_bw_mb_s, gpu_bw_cap);
    }

    pub fn cpu_freq_str(&self) -> &str {
        core::str::from_utf8(&self.cpu_freq_buf[..self.cpu_freq_len]).unwrap_or("0 MHz")
    }
    pub fn cpu_use_str(&self) -> &str {
        core::str::from_utf8(&self.cpu_use_buf[..self.cpu_use_len]).unwrap_or("0%")
    }
    pub fn cpu_bw_str(&self) -> &str {
        core::str::from_utf8(&self.cpu_bw_buf[..self.cpu_bw_len]).unwrap_or("0 MB/s")
    }
    pub fn ram_freq_str(&self) -> &str {
        core::str::from_utf8(&self.ram_freq_buf[..self.ram_freq_len]).unwrap_or("0 MHz")
    }
    pub fn ram_use_str(&self) -> &str {
        core::str::from_utf8(&self.ram_use_buf[..self.ram_use_len]).unwrap_or("0 MiB")
    }
    pub fn ram_bw_str(&self) -> &str {
        core::str::from_utf8(&self.ram_bw_buf[..self.ram_bw_len]).unwrap_or("0 MB/s")
    }
    pub fn gpu_freq_str(&self) -> &str {
        core::str::from_utf8(&self.gpu_freq_buf[..self.gpu_freq_len]).unwrap_or("0 MHz")
    }
    pub fn gpu_use_str(&self) -> &str {
        core::str::from_utf8(&self.gpu_use_buf[..self.gpu_use_len]).unwrap_or("0%")
    }
    pub fn gpu_bw_str(&self) -> &str {
        core::str::from_utf8(&self.gpu_bw_buf[..self.gpu_bw_len]).unwrap_or("0 MB/s")
    }
}

impl Default for SystemStudioTelemetry {
    fn default() -> Self {
        Self::new()
    }
}
