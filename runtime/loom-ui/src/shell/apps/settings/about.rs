//! Settings -> About Phone / About Tablet / About Device card & actions.

use crate::elements::primitives::{contains, draw_button, draw_card};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellAction, ShellApp, ShellMode};

impl DinoShell {
    pub(crate) fn draw_settings_about<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        let hero = Rect {
            x: r.x,
            y: r.y,
            w: r.w,
            h: 74,
        };
        draw_card(f, hero, 14, 0x0F2744E8, 0x1E1B4BE8);
        f.push_text(hero.x + 14, hero.y + 12, 0xF8FAFCFF, 16, true, self.device_name_str());
        f.push_text(
            hero.x + 14,
            hero.y + 38,
            0x7DD3FCFF,
            12,
            true,
            "DinoForgeOS 2.2 · Pure Rust #![no_std] Modular-Monolithic",
        );

        let form_str = match self.mode {
            ShellMode::Phone => "Smartphone (Native Portrait)",
            ShellMode::Tablet => "Tablet / Touch-Laptop Split",
            ShellMode::Desktop => "Desktop / Workstation",
        };
        let gpu = core::str::from_utf8(&self.gpu_line[..self.gpu_line_len]).unwrap_or("Loom GPU");
        let sec = core::str::from_utf8(&self.sec_chip[..self.sec_chip_len]).unwrap_or("vTPM 2.0");
        let machine = core::str::from_utf8(&self.machine_id[..self.machine_id_len])
            .unwrap_or("qemu-aarch64");

        let specs: [(&str, &str); 6] = [
            ("Machine Profile", machine),
            ("Form Factor", form_str),
            ("GPU Compute", gpu),
            ("Security Root", sec),
            ("Storage & FS", "DinoFS v3 · CoW + AEAD"),
            ("Region / Lang", self.setup_country_name()),
        ];

        let card = Rect {
            x: r.x,
            y: r.y + 86,
            w: r.w,
            h: 230,
        };
        draw_card(f, card, 14, 0x111C34DC, 0);
        let val_x = card.x + if card.w < 340 { 112 } else { 142 };
        for (i, &(k, v)) in specs.iter().enumerate() {
            let ry = card.y + 14 + (i as u32) * 35;
            if ry + 20 > card.y + card.h {
                break;
            }
            f.push_text(card.x + 14, ry, 0x94A3B8FF, 12, false, k);
            f.push_text(val_x, ry, 0xF8FAFCFF, 12, true, v);
        }

        let rename_btn = Rect {
            x: r.x,
            y: r.y + 328,
            w: r.w,
            h: 34,
        };
        if rename_btn.y + rename_btn.h <= r.y + r.h {
            draw_button(
                f,
                rename_btn,
                11,
                0x1E293BE8,
                0x132036E8,
                0x7DD3FCFF,
                12,
                true,
                "Rename Device or Change Region ->",
            );
        }
    }

    pub(crate) fn click_settings_about(&mut self, r: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let rename_btn = Rect {
            x: r.x,
            y: r.y + 328,
            w: r.w,
            h: 34,
        };
        if contains(rename_btn, x, y) {
            self.open_or_focus_app(ShellApp::Setup);
            self.setup_step = 0;
        }
        ShellAction::Redraw
    }
}
