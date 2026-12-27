//! Spectra CamSS multi-sensor Camera viewfinder, mode selector, flash, and shutter.

use crate::elements::primitives::{contains, draw_card, draw_pill};
use crate::layout::Rect;
use crate::phone::CameraMode;
use crate::shell::{DinoShell, ModernFrame, ShellAction};
use runtime_abi::syscall::{GFX_OP_CIRCLE, GFX_OP_RECT, LoomGfxCmd};

impl DinoShell {
    pub(crate) fn draw_camera_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        let vf_h = body.h.saturating_sub(120);
        let vf = Rect {
            x: body.x,
            y: body.y,
            w: body.w,
            h: vf_h,
        };
        draw_card(f, vf, 16, 0x050912FF, 0x0E1B30FF);
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_RECT,
            x: vf.x + vf.w / 3,
            y: vf.y + 12,
            w: 1,
            h: vf.h.saturating_sub(24),
            radius: 0,
            color0: 0xFFFFFF18,
            color1: 0,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_RECT,
            x: vf.x + (vf.w * 2) / 3,
            y: vf.y + 12,
            w: 1,
            h: vf.h.saturating_sub(24),
            radius: 0,
            color0: 0xFFFFFF18,
            color1: 0,
        });
        let r_d = 64u32;
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_CIRCLE,
            x: vf.x + vf.w / 2 - r_d / 2,
            y: vf.y + vf.h / 2 - r_d / 2,
            w: r_d,
            h: r_d,
            radius: 2,
            color0: 0x38BDF8BB,
            color1: 0,
        });
        f.push_text(vf.x + 14, vf.y + 14, 0x34D399FF, 12, true, "SPECTRA CAMSS · OIS + AF");
        f.push_text(
            vf.x + 14,
            vf.y + vf.h.saturating_sub(24),
            0xE2E8F0FF,
            12,
            false,
            self.camera_mode.label(),
        );

        let mode_y = body.y + body.h.saturating_sub(108);
        let mw = (body.w.saturating_sub(24)) / 4;
        for (i, &m) in CameraMode::ALL.iter().enumerate() {
            let sel = self.camera_mode == m;
            let mr = Rect {
                x: body.x + (i as u32) * (mw + 8),
                y: mode_y,
                w: mw,
                h: 30,
            };
            let short = match m {
                CameraMode::Front32Mp => "32MP",
                CameraMode::Back50Mp => "50MP",
                CameraMode::Ultrawide13Mp => "0.5x",
                CameraMode::DualBackFusion => "Dual",
            };
            draw_pill(
                f,
                mr,
                12,
                if sel { 0x38BDF848 } else { 0x162238D0 },
                if sel { 0xFFFFFFFF } else { 0x94A3B8FF },
                12,
                sel,
                short,
            );
        }

        let flash_r = Rect {
            x: body.x + 12,
            y: body.y + body.h.saturating_sub(60),
            w: 84,
            h: 34,
        };
        draw_pill(
            f,
            flash_r,
            14,
            if self.camera_flash { 0xFBBF2444 } else { 0x162238D0 },
            if self.camera_flash { 0xFDE047FF } else { 0x94A3B8FF },
            12,
            true,
            if self.camera_flash { "Flash On" } else { "Flash Off" },
        );

        let sx = body.x + body.w / 2;
        let sy = body.y + body.h.saturating_sub(36);
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_CIRCLE,
            x: sx - 28,
            y: sy - 28,
            w: 56,
            h: 56,
            radius: 3,
            color0: 0xFFFFFFFF,
            color1: 0,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_CIRCLE,
            x: sx - 21,
            y: sy - 21,
            w: 42,
            h: 42,
            radius: 0,
            color0: 0xF8FAFCFF,
            color1: 0xCBD5E1FF,
        });
    }

    pub(crate) fn handle_camera_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let mode_y = body.y + body.h.saturating_sub(108);
        let mw = (body.w.saturating_sub(24)) / 4;
        for (i, &m) in CameraMode::ALL.iter().enumerate() {
            let mr = Rect {
                x: body.x + (i as u32) * (mw + 8),
                y: mode_y,
                w: mw,
                h: 30,
            };
            if contains(mr, x, y) {
                self.camera_mode = m;
                return ShellAction::Redraw;
            }
        }
        let flash_r = Rect {
            x: body.x + 12,
            y: body.y + body.h.saturating_sub(60),
            w: 84,
            h: 34,
        };
        if contains(flash_r, x, y) {
            self.camera_flash = !self.camera_flash;
            return ShellAction::Redraw;
        }
        let shutter = Rect {
            x: body.x + body.w / 2 - 28,
            y: body.y + body.h.saturating_sub(64),
            w: 56,
            h: 56,
        };
        if contains(shutter, x, y) {
            self.photos_taken = self.photos_taken.saturating_add(1);
            return ShellAction::CapturePhoto {
                mode: self.camera_mode,
                flash: self.camera_flash,
            };
        }
        ShellAction::Redraw
    }
}
