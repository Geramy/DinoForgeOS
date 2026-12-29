//! Liquid Glass `DinoForge Store` (`ShellApp::Store`) view using CRTP `UiElement`s.
//!
//! Features verified publisher badges (`Source-Verified` Tier-3 OID `1.3.6.1.4.1.61337.1.3` vs
//! `Signed-Binary` vs `UNVERIFIED`), signed `elf_audit` capability chips + `PendingConsentQueue`
//! gating, live download + `loomc` ISA progress, `<100ms` atomic rollback, and offline `.dpk` bundles.

use crate::elements::{Button, Card, Pill, ProgressBar, TextInput, emit_ui_element};
use crate::layout::Rect;
use crate::shell::apps::store_types::{PublisherTrust, StoreStage, StoreTab};
use crate::shell::{DinoShell, ModernFrame};

impl DinoShell {
    pub(crate) fn draw_store_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        f.push_text(body.x + 2, body.y + 4, 0xF8FAFCFF, 15, true, "DinoForge Store");
        let oid_badge = Pill::new(
            Rect {
                x: body.x + body.w.saturating_sub(186),
                y: body.y,
                w: 184,
                h: 22,
            },
            10,
            0x10B9812E,
            0x34D399FF,
            11,
            true,
            "OID 1.3.6.1.4.1.61337.1.3",
        );
        emit_ui_element(f, &oid_badge);

        let tabs = self.store_tab_rects(body);
        let tab_specs = [
            (StoreTab::Catalog, "Catalog"),
            (StoreTab::Generations, "Generations"),
            (StoreTab::OfflineDpk, "Offline .dpk"),
        ];
        for (idx, &(tab, label)) in tab_specs.iter().enumerate() {
            let active = self.store.active_tab == tab;
            let btn = Pill::new(
                tabs[idx],
                10,
                if active { 0x0284C766 } else { 0x132036D8 },
                if active { 0xFFFFFFFF } else { 0x94A3B8FF },
                12,
                active,
                label,
            );
            emit_ui_element(f, &btn);
        }

        match self.store.active_tab {
            StoreTab::Catalog => self.draw_store_catalog(f, body),
            StoreTab::Generations => self.draw_store_generations(f, body),
            StoreTab::OfflineDpk => self.draw_store_offline_dpk(f, body),
        }
    }

    fn draw_store_catalog<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        let (list_r, detail_r) = self.store_panes(body);
        for i in 0..self.store.pkg_count {
            let row = Rect {
                x: list_r.x,
                y: list_r.y + (i as u32) * 56,
                w: list_r.w,
                h: 50,
            };
            if row.y + row.h > list_r.y + list_r.h {
                break;
            }
            let pkg = &self.store.packages[i];
            let selected = i == self.store.selected_idx;
            let card = Card::new(
                row,
                12,
                if selected { 0x172A4CE8 } else { 0x0F192ED8 },
                if selected { 0x38BDF840 } else { 0 },
            );
            emit_ui_element(f, &card);
            f.push_text(row.x + 12, row.y + 7, 0xF8FAFCFF, 13, true, pkg.name_str());
            f.push_text(row.x + 12, row.y + 27, 0x94A3B8FF, 11, false, pkg.version_str());

            let (t_bg, t_fg) = pkg.trust.badge_colors();
            let badge = Pill::new(
                Rect {
                    x: row.x + row.w.saturating_sub(112),
                    y: row.y + 13,
                    w: 102,
                    h: 22,
                },
                9,
                t_bg,
                t_fg,
                11,
                true,
                pkg.trust.label(),
            );
            emit_ui_element(f, &badge);
        }

        let panel = Card::glass(detail_r, 14, 0x101C34E2, 0xFFFFFF18);
        emit_ui_element(f, &panel);
        let pkg = self.store.selected_pkg();
        f.push_text(detail_r.x + 14, detail_r.y + 12, 0xF8FAFCFF, 15, true, pkg.name_str());
        f.push_text(
            detail_r.x + 14,
            detail_r.y + 33,
            0x94A3B8FF,
            11,
            false,
            pkg.publisher_str(),
        );

        let (t_bg, t_fg) = pkg.trust.badge_colors();
        let trust_pill = Pill::new(
            Rect {
                x: detail_r.x + detail_r.w.saturating_sub(124),
                y: detail_r.y + 12,
                w: 112,
                h: 22,
            },
            9,
            t_bg,
            t_fg,
            11,
            true,
            pkg.trust.label(),
        );
        emit_ui_element(f, &trust_pill);
        f.push_text(
            detail_r.x + 14,
            detail_r.y + 52,
            t_fg,
            11,
            false,
            pkg.trust.detail(),
        );

        // Signed elf_audit capability chips
        f.push_text(
            detail_r.x + 14,
            detail_r.y + 70,
            0xCBD5E1FF,
            11,
            true,
            "elf_audit Capabilities:",
        );
        let chip_w = ((detail_r.w.saturating_sub(36)) / 3).max(60);
        for c in 0..pkg.cap_count.min(3) {
            let cap = pkg.caps[c];
            let (bg, fg) = cap.badge_rgba();
            let chip = Pill::new(
                Rect {
                    x: detail_r.x + 14 + (c as u32) * (chip_w + 4),
                    y: detail_r.y + 84,
                    w: chip_w,
                    h: 18,
                },
                8,
                bg,
                fg,
                10,
                true,
                cap.label(),
            );
            emit_ui_element(f, &chip);
        }

        let (primary_r, rollback_r, consent_r) = self.store_action_rects(detail_r);
        let consent_pill = Pill::new(
            consent_r,
            9,
            if pkg.consent_granted { 0x10B98126 } else { 0xF59E0B30 },
            if pkg.consent_granted { 0x6EE7B7FF } else { 0xFDE68AFF },
            11,
            true,
            if pkg.consent_granted {
                "Consent Granted (PendingConsentQueue)"
            } else {
                "Review & Approve Consent Required"
            },
        );
        emit_ui_element(f, &consent_pill);

        // Live Download + BLAKE3 + loomc ISA progress bars
        let p_y = detail_r.y + 134;
        if p_y + 62 < primary_r.y {
            f.push_text(detail_r.x + 14, p_y, 0x94A3B8FF, 11, false, "Fetch & BLAKE3 Verify");
            let dl_bar = ProgressBar::new(
                detail_r.x + 14,
                p_y + 15,
                detail_r.w.saturating_sub(28),
                7,
                pkg.download_pct as u32,
                0x38BDF8FF,
                0x2DD4BFFF,
            );
            emit_ui_element(f, &dl_bar);

            f.push_text(detail_r.x + 14, p_y + 30, 0x94A3B8FF, 11, false, "loomc Shader Specialization");
            f.push_text(
                detail_r.x + detail_r.w.saturating_sub(116),
                p_y + 30,
                0xFBBF24FF,
                11,
                true,
                pkg.gpu_target_str(),
            );
            let lc_bar = ProgressBar::new(
                detail_r.x + 14,
                p_y + 45,
                detail_r.w.saturating_sub(28),
                7,
                pkg.loomc_pct as u32,
                0xF59E0BFF,
                0x34D399FF,
            );
            emit_ui_element(f, &lc_bar);
        }

        let primary_label = if pkg.installed && pkg.upgrade_available {
            "Upgrade"
        } else if pkg.installed {
            "Reinstall"
        } else if pkg.is_dpk_offline {
            "Install .dpk"
        } else {
            "Install"
        };
        let primary_btn = Button::new(
            primary_r,
            10,
            if pkg.trust == PublisherTrust::UnverifiedOffline {
                0xD97706FF
            } else {
                0x0284C7FF
            },
            0x2563EBFF,
            0xFFFFFFFF,
            12,
            true,
            primary_label,
        );
        let rollback_btn = Button::new(
            rollback_r,
            10,
            0x1E293BE8,
            0x334155E8,
            0xE2E8F0FF,
            12,
            true,
            "Rollback (<100ms)",
        );
        emit_ui_element(f, &primary_btn);
        emit_ui_element(f, &rollback_btn);
        if pkg.stage != StoreStage::Idle {
            f.push_text(
                detail_r.x + 14,
                primary_r.y.saturating_sub(16),
                0x7DD3FCFF,
                11,
                false,
                pkg.stage.label(),
            );
        }
    }

    fn draw_store_generations<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        let card = Card::glass(
            Rect {
                x: body.x,
                y: body.y + 66,
                w: body.w,
                h: body.h.saturating_sub(66),
            },
            14,
            0x101C34E2,
            0xFFFFFF18,
        );
        emit_ui_element(f, &card);
        f.push_text(
            card.rect.x + 14,
            card.rect.y + 12,
            0xF8FAFCFF,
            14,
            true,
            "Atomic Generations & <100ms Rollback History",
        );
        for i in 0..self.store.gen_count {
            let g = &self.store.generations[i];
            let row = Rect {
                x: card.rect.x + 14,
                y: card.rect.y + 42 + (i as u32) * 44,
                w: card.rect.w.saturating_sub(28),
                h: 36,
            };
            if row.y + row.h > card.rect.y + card.rect.h - 48 {
                break;
            }
            let rcard = Card::new(row, 10, 0x0B1426E0, 0);
            emit_ui_element(f, &rcard);
            f.push_text(row.x + 12, row.y + 10, 0xF8FAFCFF, 12, true, g.version);
            let pill = Pill::new(
                Rect {
                    x: row.x + row.w.saturating_sub(124),
                    y: row.y + 7,
                    w: 114,
                    h: 22,
                },
                9,
                if g.status_tag == "Active" {
                    0x10B98134
                } else {
                    0x38BDF82C
                },
                if g.status_tag == "Active" {
                    0x34D399FF
                } else {
                    0x7DD3FCFF
                },
                11,
                true,
                g.status_tag,
            );
            emit_ui_element(f, &pill);
        }
        let btn = Button::new(
            Rect {
                x: body.x + 14,
                y: body.y + body.h.saturating_sub(42),
                w: body.w.saturating_sub(28),
                h: 32,
            },
            10,
            0x0284C7FF,
            0x2563EBFF,
            0xFFFFFFFF,
            12,
            true,
            "Rollback Active Generation (<100ms)",
        );
        emit_ui_element(f, &btn);
    }

    fn draw_store_offline_dpk<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        let card = Card::glass(
            Rect { x: body.x, y: body.y + 66, w: body.w, h: body.h.saturating_sub(66) },
            14, 0x101C34E2, 0xFFFFFF18,
        );
        emit_ui_element(f, &card);
        f.push_text(card.rect.x + 14, card.rect.y + 14, 0xF8FAFCFF, 14, true, "Air-Gapped .dpk + .checkpoint Sideload");
        f.push_text(card.rect.x + 14, card.rect.y + 30, 0xFBBF24FF, 11, false, "Warning: Unverified .dpk bundles require explicit BLAKE3 + consent check");
        let (input_r, sideload_btn) = self.store_dpk_rects(body);
        let dpk_in = TextInput::new(input_r, self.store.dpk_path_str(), "/media/sdcard/bundle.dpk", self.store.dpk_focused);
        emit_ui_element(f, &dpk_in);
        f.push_text(card.rect.x + 14, input_r.y + 44, 0x94A3B8FF, 11, false, "Checkpoint Bundle:");
        f.push_text(card.rect.x + 14, input_r.y + 60, 0x7DD3FCFF, 11, false, self.store.checkpoint_path_str());
        let btn = Button::new(sideload_btn, 10, 0xD97706FF, 0xB45309FF, 0xFFFFFFFF, 12, true, "Verify BLAKE3 & Sideload .dpk");
        emit_ui_element(f, &btn);
    }
}
