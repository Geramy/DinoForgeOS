//! Terminal application view & quick-command pill interactions.

use crate::elements::primitives::{contains, copy_str, draw_card, draw_pill};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, QUICK_CMDS, ShellAction};
use runtime_abi::syscall::{GFX_OP_ROUNDED_RECT, LoomGfxCmd};
use runtime_loom_gfx::measure_text;

impl DinoShell {
    pub(crate) fn draw_terminal_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        let term_h = body.h.saturating_sub(40);
        draw_card(
            f,
            Rect {
                x: body.x,
                y: body.y,
                w: body.w,
                h: term_h,
            },
            12,
            0x060A14F0,
            0x090F1EF0,
        );

        for i in 0..self.term_count {
            let line = core::str::from_utf8(&self.term_lines[i][..self.term_lens[i]]).unwrap_or("");
            let col = if i == 0 {
                0x38BDF8FF
            } else if line.starts_with('$') {
                0x34D399FF
            } else {
                0xCBD5E1FF
            };
            f.push_text(body.x + 14, body.y + 14 + (i as u32) * 24, col, 14, i == 0, line);
        }

        let py = body.y + 20 + (self.term_count as u32) * 24;
        if py + 20 < body.y + term_h {
            f.push_text(body.x + 14, py, 0x34D399FF, 14, true, "admin@dinoforge");
            let px_tilde = body.x + 14 + measure_text("admin@dinoforge ", 14, true);
            f.push_text(px_tilde, py, 0x38BDF8FF, 14, true, "~ $");
            let inp_x = px_tilde + measure_text("~ $ ", 14, true);
            let inp = core::str::from_utf8(&self.term_input[..self.term_input_len]).unwrap_or("");
            f.push_text(inp_x, py, 0xF8FAFCFF, 14, false, inp);
            let caret_x = inp_x + measure_text(inp, 14, false) + 2;
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ROUNDED_RECT,
                x: caret_x,
                y: py,
                w: 8,
                h: 16,
                radius: 2,
                color0: 0x38BDF8DD,
                color1: 0,
            });
        }

        let pill_y = body.y + body.h.saturating_sub(32);
        let pill_w = ((body.w.saturating_sub(30)) / QUICK_CMDS.len() as u32).clamp(46, 92);
        for (i, &cmd) in QUICK_CMDS.iter().enumerate() {
            let pr = Rect {
                x: body.x + (i as u32) * (pill_w + 6),
                y: pill_y,
                w: pill_w,
                h: 28,
            };
            let hovered = contains(pr, self.cursor_x, self.cursor_y);
            draw_pill(
                f,
                pr,
                9,
                if hovered { 0x38BDF848 } else { 0x1E293BD0 },
                if hovered { 0xFFFFFFFF } else { 0x94A3B8FF },
                12,
                hovered,
                cmd,
            );
        }
    }

    pub(crate) fn handle_terminal_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let pill_y = body.y + body.h.saturating_sub(32);
        let pill_w = ((body.w.saturating_sub(30)) / QUICK_CMDS.len() as u32).clamp(46, 92);
        for (i, &cmd) in QUICK_CMDS.iter().enumerate() {
            let pr = Rect {
                x: body.x + (i as u32) * (pill_w + 6),
                y: pill_y,
                w: pill_w,
                h: 28,
            };
            if contains(pr, x, y) {
                if cmd == "clear" {
                    self.term_count = 0;
                    self.push_terminal_line("Terminal cleared.");
                    return ShellAction::Redraw;
                }
                self.term_last_exec_len = copy_str(cmd, &mut self.term_last_exec);
                let c = core::str::from_utf8(&self.term_last_exec[..self.term_last_exec_len])
                    .unwrap_or("");
                return ShellAction::SpawnCommand(c);
            }
        }
        ShellAction::Redraw
    }
}
