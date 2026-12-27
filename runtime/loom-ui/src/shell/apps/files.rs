//! DinoFS v3 File Manager application view & row selection.

use crate::elements::primitives::{contains, draw_card};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellAction};
use runtime_abi::syscall::{GFX_OP_ICON, ICON_FILES, LoomGfxCmd};

impl DinoShell {
    pub(crate) fn draw_files_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        let hdr = Rect {
            x: body.x,
            y: body.y,
            w: body.w,
            h: 34,
        };
        draw_card(f, hdr, 10, 0x0A1224E8, 0);
        f.push_text(hdr.x + 12, hdr.y + 10, 0x38BDF8FF, 14, true, "DinoFS v3  /");
        f.push_text(
            hdr.x + hdr.w.saturating_sub(106),
            hdr.y + 11,
            0x34D399FF,
            12,
            false,
            "CoW + CRC32C",
        );

        for i in 0..self.file_count {
            let sel = i == self.selected_file;
            let row = Rect {
                x: body.x + 4,
                y: body.y + 42 + (i as u32) * 36,
                w: body.w.saturating_sub(8),
                h: 30,
            };
            if row.y + row.h > body.y + body.h {
                break;
            }
            draw_card(f, row, 9, if sel { 0x38BDF838 } else { 0x111B30C0 }, 0);
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ICON,
                x: row.x + 10,
                y: row.y + 6,
                w: 18,
                h: 18,
                radius: ICON_FILES,
                color0: if sel { 0x38BDF8FF } else { 0x64748BFF },
                color1: 0xBAE6FDFF,
            });
            let name = core::str::from_utf8(&self.files[i][..self.file_lens[i]]).unwrap_or("");
            f.push_text(
                row.x + 36,
                row.y + 8,
                if sel { 0xFFFFFFFF } else { 0xCBD5E1FF },
                14,
                sel,
                name,
            );
        }
    }

    pub(crate) fn handle_files_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        for i in 0..self.file_count {
            let row = Rect {
                x: body.x + 4,
                y: body.y + 42 + (i as u32) * 36,
                w: body.w.saturating_sub(8),
                h: 30,
            };
            if contains(row, x, y) {
                self.selected_file = i;
                return ShellAction::Redraw;
            }
        }
        ShellAction::Redraw
    }
}
