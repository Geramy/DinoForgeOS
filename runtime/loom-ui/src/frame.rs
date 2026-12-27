//! Zero-allocation legacy `UiFrame` draw list and Flexbox desktop/greeter composers.

use crate::layout::{FlexDir, Rect, Sizing, solve_flex};
use runtime_abi::syscall::{
    GFX_OP_CLEAR_GRADIENT, GFX_OP_GLASS_PANEL, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, LoomGfxCmd,
};

#[derive(Debug, Clone, Copy)]
pub struct TextSpan<'a> {
    pub x: u32,
    pub y: u32,
    pub rgba: u32,
    pub text: &'a str,
}

pub struct UiFrame<'a> {
    pub cmds: [LoomGfxCmd; 80],
    pub cmd_len: usize,
    pub texts: [TextSpan<'a>; 80],
    pub text_len: usize,
}

impl<'a> UiFrame<'a> {
    pub const fn new() -> Self {
        Self {
            cmds: [LoomGfxCmd::empty(); 80],
            cmd_len: 0,
            texts: [TextSpan {
                x: 0,
                y: 0,
                rgba: 0,
                text: "",
            }; 80],
            text_len: 0,
        }
    }

    pub fn push_cmd(&mut self, cmd: LoomGfxCmd) {
        if self.cmd_len < self.cmds.len() {
            self.cmds[self.cmd_len] = cmd;
            self.cmd_len += 1;
        }
    }

    pub fn push_text(&mut self, x: u32, y: u32, rgba: u32, text: &'a str) {
        if self.text_len < self.texts.len() {
            self.texts[self.text_len] = TextSpan { x, y, rgba, text };
            self.text_len += 1;
        }
    }

    pub fn cmds(&self) -> &[LoomGfxCmd] {
        &self.cmds[..self.cmd_len]
    }

    pub fn texts(&self) -> &[TextSpan<'a>] {
        &self.texts[..self.text_len]
    }
}

/// Composes the flicker-free `sessiond` Login Greeter screen using Flexbox layout.
pub fn compose_login_greeter<'a>(width: u32, height: u32, user: &'a str) -> UiFrame<'a> {
    let mut f = UiFrame::new();
    let root = Rect {
        x: 0,
        y: 0,
        w: width,
        h: height,
    };
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_CLEAR_GRADIENT,
        x: 0,
        y: 0,
        w: width,
        h: height,
        radius: 0,
        color0: 0x070B19FF,
        color1: 0x162E42FF,
    });

    let card_w = (width / 2).clamp(220, 420);
    let card_h = (height / 2).clamp(110, 220);
    let card = Rect {
        x: root.w.saturating_sub(card_w) / 2,
        y: root.h.saturating_sub(card_h) / 2,
        w: card_w,
        h: card_h,
    };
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
    f.push_text(card.x + 18, card.y + 18, 0xE0FBFBFF, "DINOFORGE OS SESSIOND");
    f.push_text(card.x + 18, card.y + 42, 0x7BF1A8FF, user);
    f.push_text(card.x + 18, card.y + 66, 0x90E0EFFF, "FBE CLASS D S C A READY");
    f
}

/// Composes the full `loom-ui` Flexbox Desktop Workspace (Status Bar + Multi-Window Split + Dock).
pub fn compose_desktop_workspace<'a>(
    width: u32,
    height: u32,
    user_label: &'a str,
    sec_label: &'a str,
) -> UiFrame<'a> {
    let mut f = UiFrame::new();
    let root = Rect {
        x: 0,
        y: 0,
        w: width,
        h: height,
    };

    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_CLEAR_GRADIENT,
        x: 0,
        y: 0,
        w: width,
        h: height,
        radius: 0,
        color0: 0x0B132BFF,
        color1: 0x1C3F52FF,
    });

    let [topbar, body, dock_row] = solve_flex(
        root,
        FlexDir::Column,
        8,
        10,
        [Sizing::Fixed(24), Sizing::Grow(1), Sizing::Fixed(32)],
    );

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
    f.push_text(topbar.x + 10, topbar.y + 8, 0xE0FBFBFF, "DINOFORGE LOOM-UI");
    f.push_text(topbar.x + topbar.w / 2, topbar.y + 8, 0x7BF1A8FF, user_label);

    let [term_win, right_col] = solve_flex(
        body,
        FlexDir::Row,
        4,
        12,
        [Sizing::Percent(62), Sizing::Grow(1)],
    );

    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_GLASS_PANEL,
        x: term_win.x,
        y: term_win.y,
        w: term_win.w,
        h: term_win.h,
        radius: 12,
        color0: 0x111A29DC,
        color1: 0x5BC0BEFF,
    });
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_RECT,
        x: term_win.x + 2,
        y: term_win.y + 2,
        w: term_win.w.saturating_sub(4),
        h: 20,
        radius: 0,
        color0: 0x1D2D44E8,
        color1: 0,
    });
    f.push_text(term_win.x + 10, term_win.y + 8, 0xFFFFFFFF, "TERMINAL /BIN");
    f.push_text(term_win.x + 10, term_win.y + 32, 0x90E0EFFF, "PATH=/BIN READY");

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
        color1: 0x7BF1A8FF,
    });
    f.push_text(sec_card.x + 10, sec_card.y + 10, 0x7BF1A8FF, "SECURITY FBE");
    f.push_text(sec_card.x + 10, sec_card.y + 26, 0xE0FBFBFF, sec_label);

    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_GLASS_PANEL,
        x: gpu_card.x,
        y: gpu_card.y,
        w: gpu_card.w,
        h: gpu_card.h,
        radius: 12,
        color0: 0x181E34D4,
        color1: 0xA0C4FFFF,
    });
    f.push_text(gpu_card.x + 10, gpu_card.y + 10, 0xA0C4FFFF, "LOOM GPU DMA");
    f.push_text(gpu_card.x + 10, gpu_card.y + 26, 0xE0FBFBFF, "ZERO-COPY SCANOUT");

    let dock_w = (dock_row.w * 45) / 100;
    let dock_x = dock_row.x + dock_row.w.saturating_sub(dock_w) / 2;
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_GLASS_PANEL,
        x: dock_x,
        y: dock_row.y,
        w: dock_w,
        h: dock_row.h,
        radius: 14,
        color0: 0x0E1624DC,
        color1: 0x90E0EFFF,
    });
    f.push_text(dock_x + 12, dock_row.y + 12, 0xFFFFFFFF, "TERM  FILES  GPU  SEC");
    f
}
