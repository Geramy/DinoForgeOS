//! System Studio / Hardware Monitor app:
//! Live CPU, RAM (EMC/LPDDR), and GPU Frequency, Usage, and Bandwidth telemetry,
//! plus Hardware FBE Vault controls and System Power Profile selector.

use crate::elements::primitives::{contains, draw_card, draw_pill, draw_progress_bar};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, PowerProfile, ShellAction};
use runtime_abi::syscall::{GFX_OP_CIRCLE, LoomGfxCmd};

#[allow(clippy::too_many_arguments)]
fn draw_metric_card<'a>(
    f: &mut ModernFrame<'a>,
    r: Rect,
    title: &'a str,
    title_col: u32,
    freq_label: &'a str,
    use_label: &'a str,
    use_pct: u8,
    bw_label: &'a str,
    bw_pct: u8,
    bar_c0: u32,
    bar_c1: u32,
) {
    draw_card(f, r, 12, 0x111C32E0, 0x0B1324E0);
    f.push_text(r.x + 14, r.y + 10, title_col, 13, true, title);
    let fpill = Rect {
        x: r.x + r.w.saturating_sub(100),
        y: r.y + 7,
        w: 88,
        h: 20,
    };
    draw_pill(
        f,
        fpill,
        10,
        (title_col & 0xFFFF_FF00) | 0x2A,
        title_col,
        11,
        true,
        freq_label,
    );

    // Row 1: Usage % + bar
    f.push_text(r.x + 14, r.y + 34, 0x94A3B8FF, 11, false, "Usage");
    let use_w = (use_label.len() as u32 * 7).min(r.w.saturating_sub(90));
    f.push_text(
        r.x + r.w.saturating_sub(use_w + 14),
        r.y + 34,
        0xF8FAFCFF,
        11,
        true,
        use_label,
    );
    draw_progress_bar(
        f,
        r.x + 14,
        r.y + 49,
        r.w.saturating_sub(28),
        6,
        use_pct as u32,
        bar_c0,
        bar_c1,
    );

    // Row 2: Bandwidth usage + bar
    f.push_text(r.x + 14, r.y + 62, 0x94A3B8FF, 11, false, "Bandwidth");
    let bw_w = (bw_label.len() as u32 * 7).min(r.w.saturating_sub(100));
    f.push_text(
        r.x + r.w.saturating_sub(bw_w + 14),
        r.y + 62,
        0xCBD5E1FF,
        11,
        true,
        bw_label,
    );
    draw_progress_bar(
        f,
        r.x + 14,
        r.y + 77,
        r.w.saturating_sub(28),
        6,
        bw_pct as u32,
        0xA78BFAFF,
        bar_c0,
    );
}

impl DinoShell {
    pub(crate) fn draw_monitor_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        let t = &self.studio_telemetry;

        // Card 1: CPU Frequency, Usage & Bandwidth
        let c_cpu = Rect {
            x: body.x,
            y: body.y,
            w: body.w,
            h: 92,
        };
        draw_metric_card(
            f,
            c_cpu,
            "CPU Compute",
            0x60A5FAFF,
            t.cpu_freq_str(),
            t.cpu_use_str(),
            t.cpu_usage_pct,
            t.cpu_bw_str(),
            t.cpu_bw_pct,
            0x60A5FAFF,
            0x38BDF8FF,
        );

        // Card 2: RAM (EMC / Unified LPDDR) Frequency, Usage & Bandwidth
        let c_ram = Rect {
            x: body.x,
            y: body.y + 100,
            w: body.w,
            h: 92,
        };
        draw_metric_card(
            f,
            c_ram,
            "RAM · Unified Memory",
            0x34D399FF,
            t.ram_freq_str(),
            t.ram_use_str(),
            t.ram_usage_pct,
            t.ram_bw_str(),
            t.ram_bw_pct,
            0x34D399FF,
            0x10B981FF,
        );

        // Card 3: GPU (Loom Compute) Frequency, Usage & Bandwidth
        let c_gpu = Rect {
            x: body.x,
            y: body.y + 200,
            w: body.w,
            h: 108,
        };
        draw_card(f, c_gpu, 12, 0x111C32E0, 0x0B1324E0);
        f.push_text(c_gpu.x + 14, c_gpu.y + 10, 0x38BDF8FF, 13, true, "GPU · Loom Compute");
        let gpu_fpill = Rect {
            x: c_gpu.x + c_gpu.w.saturating_sub(100),
            y: c_gpu.y + 7,
            w: 88,
            h: 20,
        };
        draw_pill(f, gpu_fpill, 10, 0x38BDF82A, 0x38BDF8FF, 11, true, t.gpu_freq_str());

        let gpu_name = core::str::from_utf8(&self.gpu_line[..self.gpu_line_len]).unwrap_or("Loom GPU");
        f.push_text(c_gpu.x + 14, c_gpu.y + 30, 0xE2E8F0FF, 11, false, gpu_name);

        f.push_text(c_gpu.x + 14, c_gpu.y + 49, 0x94A3B8FF, 11, false, "Usage");
        let gu_w = (t.gpu_use_str().len() as u32 * 7).min(80);
        f.push_text(
            c_gpu.x + c_gpu.w.saturating_sub(gu_w + 14),
            c_gpu.y + 49,
            0xF8FAFCFF,
            11,
            true,
            t.gpu_use_str(),
        );
        draw_progress_bar(
            f,
            c_gpu.x + 14,
            c_gpu.y + 64,
            c_gpu.w.saturating_sub(28),
            6,
            t.gpu_usage_pct as u32,
            0x38BDF8FF,
            0x2DD4BFFF,
        );

        f.push_text(c_gpu.x + 14, c_gpu.y + 77, 0x94A3B8FF, 11, false, "Bandwidth");
        let gbw_w = (t.gpu_bw_str().len() as u32 * 7).min(c_gpu.w.saturating_sub(100));
        f.push_text(
            c_gpu.x + c_gpu.w.saturating_sub(gbw_w + 14),
            c_gpu.y + 77,
            0xCBD5E1FF,
            11,
            true,
            t.gpu_bw_str(),
        );
        draw_progress_bar(
            f,
            c_gpu.x + 14,
            c_gpu.y + 92,
            c_gpu.w.saturating_sub(28),
            6,
            t.gpu_bw_pct as u32,
            0xA78BFAFF,
            0x38BDF8FF,
        );

        // Card 4: Compact Hardware FBE Vault strip
        let c_sec = Rect {
            x: body.x,
            y: body.y + 316,
            w: body.w,
            h: 46,
        };
        if c_sec.y + c_sec.h <= body.y + body.h + 12 {
            draw_card(f, c_sec, 12, 0x111C32E0, 0x0B1324E0);
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_CIRCLE,
                x: c_sec.x + 14,
                y: c_sec.y + 18,
                w: 9,
                h: 9,
                radius: 0,
                color0: if self.vault_unlocked { 0x34D399FF } else { 0xFB7185FF },
                color1: 0,
            });
            f.push_text(c_sec.x + 30, c_sec.y + 9, 0xA78BFAFF, 12, true, "Hardware FBE Vault");
            let chip = core::str::from_utf8(&self.sec_chip[..self.sec_chip_len]).unwrap_or("vTPM 2.0");
            f.push_text(c_sec.x + 30, c_sec.y + 25, 0x94A3B8FF, 11, false, chip);
            let btn = Rect {
                x: c_sec.x + c_sec.w.saturating_sub(118),
                y: c_sec.y + 9,
                w: 106,
                h: 28,
            };
            draw_pill(
                f,
                btn,
                11,
                if self.vault_unlocked { 0xFB718540 } else { 0x34D39944 },
                if self.vault_unlocked { 0xFDA4AFFF } else { 0x6EE7B7FF },
                11,
                true,
                if self.vault_unlocked { "Lock Vault" } else { "Unlock Vault" },
            );
        }

        // Card 5: System Power Profile selector
        let c_pwr = Rect {
            x: body.x,
            y: body.y + 370,
            w: body.w,
            h: 58,
        };
        if c_pwr.y + c_pwr.h <= body.y + body.h + 18 {
            f.push_text(c_pwr.x + 4, c_pwr.y, 0xCBD5E1FF, 12, true, "System Power Profile");
            let cw = (c_pwr.w.saturating_sub(24)) / 4;
            for (i, &p) in PowerProfile::ALL.iter().enumerate() {
                let active = self.power == p;
                let cr = Rect {
                    x: c_pwr.x + (i as u32) * (cw + 8),
                    y: c_pwr.y + 20,
                    w: cw,
                    h: 34,
                };
                draw_pill(
                    f,
                    cr,
                    10,
                    if active {
                        (p.accent() & 0xFFFF_FF00) | 0x48
                    } else {
                        0x142036D8
                    },
                    if active { 0xFFFFFFFF } else { 0x94A3B8FF },
                    11,
                    active,
                    p.label(),
                );
            }
        }
    }

    pub(crate) fn handle_monitor_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let sec_y = body.y + 316;
        let btn = Rect {
            x: body.x + body.w.saturating_sub(118),
            y: sec_y + 9,
            w: 106,
            h: 28,
        };
        if contains(btn, x, y) {
            self.vault_unlocked = !self.vault_unlocked;
            return if self.vault_unlocked {
                ShellAction::UnlockVault
            } else {
                ShellAction::LockVault
            };
        }
        let pwr_y = body.y + 370;
        let cw = (body.w.saturating_sub(24)) / 4;
        for (i, &p) in PowerProfile::ALL.iter().enumerate() {
            let cr = Rect {
                x: body.x + (i as u32) * (cw + 8),
                y: pwr_y + 20,
                w: cw,
                h: 34,
            };
            if contains(cr, x, y) {
                self.power = p;
                return ShellAction::PowerModeChanged(p);
            }
        }
        ShellAction::Redraw
    }
}
