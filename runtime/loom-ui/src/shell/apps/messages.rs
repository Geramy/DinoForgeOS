//! 5G RCS/SMS Messages application view & draft composer.

use crate::elements::primitives::{contains, draw_card};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellAction};
use runtime_abi::syscall::{GFX_OP_ICON, ICON_SEND, LoomGfxCmd};
use runtime_loom_gfx::measure_text;

impl DinoShell {
    pub(crate) fn draw_messages_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        f.push_text(body.x + 8, body.y + 4, 0x94A3B8FF, 12, true, "+1 (555) 0199 · 5G RCS/SMS");
        let mut cy = body.y + 28;
        for i in 0..self.msg_count {
            let txt = core::str::from_utf8(&self.msgs[i][..self.msg_lens[i]]).unwrap_or("");
            let out = self.msg_outgoing[i];
            let bw = (measure_text(txt, 14, false) + 28).clamp(90, body.w.saturating_sub(40));
            let bx = if out {
                body.x + body.w.saturating_sub(bw + 6)
            } else {
                body.x + 6
            };
            let br = Rect {
                x: bx,
                y: cy,
                w: bw,
                h: 36,
            };
            draw_card(
                f,
                br,
                14,
                if out { 0x0EA5E9F0 } else { 0x1E293BF0 },
                if out { 0x2563EBF0 } else { 0 },
            );
            f.push_text(br.x + 14, br.y + 10, 0xFFFFFFFF, 14, false, txt);
            cy += 44;
        }

        let inp = Rect {
            x: body.x + 4,
            y: body.y + body.h.saturating_sub(40),
            w: body.w.saturating_sub(84),
            h: 36,
        };
        draw_card(f, inp, 18, 0x091122F0, 0);
        let draft = if self.msg_draft_len > 0 {
            core::str::from_utf8(&self.msg_draft[..self.msg_draft_len]).unwrap_or("")
        } else {
            "Type or swipe message..."
        };
        f.push_text(
            inp.x + 14,
            inp.y + 10,
            if self.msg_draft_len > 0 { 0xFFFFFFFF } else { 0x64748BFF },
            14,
            false,
            draft,
        );

        let send_r = Rect {
            x: body.x + body.w.saturating_sub(74),
            y: inp.y,
            w: 68,
            h: 36,
        };
        draw_card(f, send_r, 18, 0x38BDF8FF, 0x0284C7FF);
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: send_r.x + 22,
            y: send_r.y + 7,
            w: 22,
            h: 22,
            radius: ICON_SEND,
            color0: 0xFFFFFFFF,
            color1: 0xBAE6FDFF,
        });
    }

    pub(crate) fn handle_messages_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let send_r = Rect {
            x: body.x + body.w.saturating_sub(74),
            y: body.y + body.h.saturating_sub(40),
            w: 68,
            h: 36,
        };
        if contains(send_r, x, y) && self.msg_draft_len > 0 {
            return self.send_draft_message();
        }
        let input_r = Rect {
            x: body.x + 4,
            y: body.y + body.h.saturating_sub(40),
            w: body.w.saturating_sub(84),
            h: 36,
        };
        if contains(input_r, x, y) {
            self.request_osk_for_text_input();
        }
        ShellAction::Redraw
    }
}
