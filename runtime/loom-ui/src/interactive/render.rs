//! Zero-heap `UiFrame` compositor and hardware cursor renderer for `DesktopSession`.

use crate::UiFrame;
use crate::interactive::state::DesktopSession;
use crate::interactive::types::{AppTab, SessionMode};
use crate::layout::{FlexDir, Rect, Sizing, solve_flex};
use runtime_abi::syscall::{
    GFX_OP_CLEAR_GRADIENT, GFX_OP_GLASS_PANEL, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, LoomGfxCmd,
};
use runtime_loom_gfx::HardwareSurface;

impl DesktopSession {
    /// Composes a zero-heap `UiFrame` for either the interactive `LoginGreeter`
    /// or the full interactive multi-window `Workspace` desktop.
    pub fn compose_frame<'a>(&'a self, user: &'a str, sec_chip: &'a str) -> UiFrame<'a> {
        match self.mode {
            SessionMode::LoginGreeter => self.compose_greeter_frame(user, sec_chip),
            SessionMode::Workspace => self.compose_workspace_frame(user, sec_chip),
        }
    }

    fn compose_greeter_frame<'a>(&'a self, user: &'a str, sec_chip: &'a str) -> UiFrame<'a> {
        let mut f = UiFrame::new();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_CLEAR_GRADIENT,
            x: 0,
            y: 0,
            w: self.width,
            h: self.height,
            radius: 0,
            color0: 0x070B19FF,
            color1: 0x162E42FF,
        });

        let card = self.greeter_card_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: card.x,
            y: card.y,
            w: card.w,
            h: card.h,
            radius: 16,
            color0: 0x101A2CE0,
            color1: 0x64DFDFFF,
        });

        let field = Rect {
            x: card.x + 16,
            y: card.y + 56,
            w: card.w.saturating_sub(32),
            h: 24,
        };
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: field.x,
            y: field.y,
            w: field.w,
            h: field.h,
            radius: 6,
            color0: 0x09111EF0,
            color1: 0,
        });

        let btn = self.greeter_unlock_rect();
        let hovered = Self::hit_test(btn, self.cursor_x, self.cursor_y);
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: btn.x,
            y: btn.y,
            w: btn.w,
            h: btn.h,
            radius: 8,
            color0: if hovered { 0x38B6FFFF } else { 0x227C9DFF },
            color1: 0,
        });

        f.push_text(card.x + 16, card.y + 14, 0xE0FBFBFF, "DINOFORGE OS SESSIOND");
        f.push_text(card.x + 16, card.y + 32, 0x7BF1A8FF, user);
        let masked = if self.pass_len == 0 {
            "ENTER PASSPHRASE"
        } else {
            core::str::from_utf8(&self.pass_mask[..self.pass_len]).unwrap_or("****")
        };
        f.push_text(field.x + 8, field.y + 8, 0x90E0EFFF, masked);
        f.push_text(btn.x + 24, btn.y + 9, 0xFFFFFFFF, "UNLOCK");
        f.push_text(card.x + 16, card.y + card.h.saturating_sub(14), 0xA0C4FFFF, sec_chip);
        f
    }

    fn tab_content<'a>(&'a self, tab: AppTab, sec_chip: &'a str) -> (u32, &'a str, &'a str, &'a str) {
        match tab {
            AppTab::Terminal => {
                let line1 = if self.term_output_lens[0] > 0 {
                    core::str::from_utf8(&self.term_output[0][..self.term_output_lens[0]])
                        .unwrap_or("")
                } else {
                    self.last_command().unwrap_or("PATH=/BIN READY")
                };
                let line2 = if self.cmd_len > 0 {
                    self.current_command()
                } else if self.term_output_lens[0] > 0 {
                    self.last_command().unwrap_or("TYPE CMD + ENTER")
                } else {
                    "TYPE CMD + ENTER"
                };
                (0x5BC0BEFF, "TERMINAL /BIN", line1, line2)
            }
            AppTab::Files => {
                let line1 = self.live_file_entry(0).unwrap_or("NO FILES LOADED");
                let line2 = self.live_file_entry(1).unwrap_or("");
                (0xFFD166FF, "FILES", line1, line2)
            }
            AppTab::Security => {
                let s1 = self.live_security_line(0);
                let s2 = self.live_security_line(1);
                let line1 = if !s1.is_empty() { s1 } else { sec_chip };
                let line2 = if !s2.is_empty() { s2 } else { "AWAITING SEC STATUS" };
                (0x7BF1A8FF, "SECURITY", line1, line2)
            }
            AppTab::GpuDma => {
                let g1 = self.live_gpu_line(0);
                let g2 = self.live_gpu_line(1);
                let line1 = if !g1.is_empty() { g1 } else { "AWAITING GPU STATUS" };
                (0xA0C4FFFF, "GPU DMA", line1, g2)
            }
        }
    }

    fn compose_workspace_frame<'a>(&'a self, user: &'a str, sec_chip: &'a str) -> UiFrame<'a> {
        let mut f = UiFrame::new();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_CLEAR_GRADIENT,
            x: 0,
            y: 0,
            w: self.width,
            h: self.height,
            radius: 0,
            color0: 0x0B132BFF,
            color1: 0x1C3F52FF,
        });

        let [topbar, body, _] = self.workspace_rows();

        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: topbar.x,
            y: topbar.y,
            w: topbar.w,
            h: topbar.h,
            radius: 8,
            color0: 0x090D16D8,
            color1: 0,
        });
        let lock_btn = self.topbar_lock_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: lock_btn.x,
            y: lock_btn.y,
            w: lock_btn.w,
            h: lock_btn.h,
            radius: 5,
            color0: 0x9E2A2BE0,
            color1: 0,
        });
        f.push_text(topbar.x + 8, topbar.y + 8, 0xE0FBFBFF, "LOOM-UI");
        f.push_text(topbar.x + topbar.w / 4, topbar.y + 8, 0x7BF1A8FF, user);
        f.push_text(
            topbar.x + (topbar.w * 55) / 100,
            topbar.y + 8,
            0x90E0EFFF,
            self.cursor_info_str(),
        );
        f.push_text(lock_btn.x + 8, lock_btn.y + 5, 0xFFFFFFFF, "LOCK");

        let [_, right_col] = solve_flex(
            body,
            FlexDir::Row,
            4,
            12,
            [Sizing::Percent(62), Sizing::Grow(1)],
        );
        let [sec_card, gpu_card] = solve_flex(
            right_col,
            FlexDir::Column,
            0,
            10,
            [Sizing::Grow(1), Sizing::Grow(1)],
        );
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: sec_card.x,
            y: sec_card.y,
            w: sec_card.w,
            h: sec_card.h,
            radius: 12,
            color0: 0x142230D4,
            color1: if self.active_tab == AppTab::Security { 0xFFFFFFFF } else { 0x7BF1A8FF },
        });
        f.push_text(sec_card.x + 10, sec_card.y + 10, 0x7BF1A8FF, "SECURITY");
        let sec_card_val = {
            let s1 = self.live_security_line(0);
            if !s1.is_empty() { s1 } else { sec_chip }
        };
        f.push_text(sec_card.x + 10, sec_card.y + 24, 0xE0FBFBFF, sec_card_val);

        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: gpu_card.x,
            y: gpu_card.y,
            w: gpu_card.w,
            h: gpu_card.h,
            radius: 12,
            color0: 0x181E34D4,
            color1: if self.active_tab == AppTab::GpuDma { 0xFFFFFFFF } else { 0xA0C4FFFF },
        });
        f.push_text(gpu_card.x + 10, gpu_card.y + 10, 0xA0C4FFFF, "GPU DMA");
        let gpu_card_val = {
            let g1 = self.live_gpu_line(0);
            if !g1.is_empty() { g1 } else { "NO GPU TELEMETRY" }
        };
        f.push_text(gpu_card.x + 10, gpu_card.y + 24, 0xE0FBFBFF, gpu_card_val);

        let (sorted, win_count) = self.open_windows_z_sorted();
        for &idx in sorted.iter().take(win_count) {
            let Some(wrect) = self.window_rect(idx) else {
                continue;
            };
            let Some(tb) = self.window_titlebar_rect(idx) else {
                continue;
            };
            let is_focused = idx == self.focused_window;
            let is_dragged = self.dragging && self.dragging_window == Some(idx);
            let tab = self.windows[idx].tab;
            let (win_border, win_title, body_line1, body_line2) = self.tab_content(tab, sec_chip);

            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_GLASS_PANEL,
                x: wrect.x,
                y: wrect.y,
                w: wrect.w,
                h: wrect.h,
                radius: 12,
                color0: if is_focused { 0x111A29EC } else { 0x0C1320C8 },
                color1: if is_focused { win_border } else { 0x3A506BFF },
            });
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_RECT,
                x: tb.x,
                y: tb.y,
                w: tb.w,
                h: tb.h,
                radius: 0,
                color0: if is_dragged {
                    0x2B4C7EE8
                } else if is_focused {
                    0x1D2D44E8
                } else {
                    0x141F30D0
                },
                color1: 0,
            });
            f.push_text(wrect.x + 10, wrect.y + 8, 0xFFFFFFFF, win_title);
            if !body_line1.is_empty() {
                f.push_text(wrect.x + 10, wrect.y + 30, 0x90E0EFFF, body_line1);
            }
            if !body_line2.is_empty() {
                f.push_text(wrect.x + 10, wrect.y + 46, 0x7BF1A8FF, body_line2);
            }
            if tab == AppTab::Files {
                if let Some(f3) = self.live_file_entry(2) {
                    f.push_text(wrect.x + 10, wrect.y + 62, 0xE0FBFBFF, f3);
                }
                if let Some(f4) = self.live_file_entry(3) {
                    f.push_text(wrect.x + 10, wrect.y + 78, 0xE0FBFBFF, f4);
                }
            }
        }

        let dock = self.dock_container_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: dock.x,
            y: dock.y,
            w: dock.w,
            h: dock.h,
            radius: 14,
            color0: 0x0E1624DC,
            color1: 0x90E0EFFF,
        });

        let dock_btns = self.dock_button_rects();
        let tab_specs = [
            (AppTab::Terminal, "TERM"),
            (AppTab::Files, "FILES"),
            (AppTab::Security, "SEC"),
            (AppTab::GpuDma, "GPU"),
        ];
        for (btn, (tab, label)) in dock_btns.iter().zip(tab_specs.iter()) {
            let active = self.active_tab == *tab;
            let open = self.windows[tab.index()].open;
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ROUNDED_RECT,
                x: btn.x,
                y: btn.y,
                w: btn.w,
                h: btn.h,
                radius: 8,
                color0: if active {
                    0x2A6F97F0
                } else if open {
                    0x1E3A54D8
                } else {
                    0x162235D0
                },
                color1: 0,
            });
            f.push_text(
                btn.x + 6,
                btn.y + btn.h.saturating_sub(8) / 2,
                if active { 0xFFFFFFFF } else { 0x90E0EFFF },
                label,
            );
        }
        f
    }

    pub(crate) fn refresh_cursor_label(&mut self) {
        let mut buf = *b"X:0000 Y:0000";
        write_u32_4digits(&mut buf[2..6], self.cursor_x);
        write_u32_4digits(&mut buf[9..13], self.cursor_y);
        self.cursor_label = buf;
    }
}

#[inline]
fn write_u32_4digits(dst: &mut [u8], val: u32) {
    let v = val.min(9999);
    dst[0] = b'0' + ((v / 1000) % 10) as u8;
    dst[1] = b'0' + ((v / 100) % 10) as u8;
    dst[2] = b'0' + ((v / 10) % 10) as u8;
    dst[3] = b'0' + (v % 10) as u8;
}

/// Crisp 10x14 pointer arrow bitmap: `0` = transparent, `1` = dark outline, `2` = white fill.
const CURSOR_BITMAP: [&[u8; 10]; 14] = [
    b"1000000000",
    b"1100000000",
    b"1210000000",
    b"1221000000",
    b"1222100000",
    b"1222210000",
    b"1222221000",
    b"1222222100",
    b"1222222210",
    b"1222211111",
    b"1221221000",
    b"1210122100",
    b"1100012210",
    b"1000001100",
];

/// Renders a crisp white arrow cursor with dark outline directly onto `HardwareSurface`.
pub fn render_cursor(surface: &mut HardwareSurface, x: u32, y: u32) {
    for (row_idx, row) in CURSOR_BITMAP.iter().enumerate() {
        let py = y.saturating_add(row_idx as u32);
        for (col_idx, &px) in row.iter().enumerate() {
            let color = match px {
                b'1' => 0x0A0E18FF,
                b'2' => 0xFFFFFFFF,
                _ => continue,
            };
            surface.put_pixel_blend(x.saturating_add(col_idx as u32), py, color);
        }
    }
}
