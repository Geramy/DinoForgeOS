//! Settings -> Apps & Permissions (`Live grants.db` Approved/Denied Permission Manager).
//!
//! Displays real persisted per-app capabilities (`Network`, `Filesystem`, `GPU/DMA`, `Camera`,
//! `Audio`, `Listen Port`, `SysConfig`) from `data/services/userd/grants.db`, supports 1-tap
//! `[All]`, `[Approved]`, `[Denied]` filtering, and dispatches explicit **Allow**, **Revoke**,
//! and **Remove Deny** actions without ever auto-approving silently.

use super::permissions_types::{GrantFilterTab, LiveGrantEntry};
use crate::elements::primitives::{contains, draw_card, draw_pill};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellAction};
use runtime_abi::syscall::{
    GFX_OP_CIRCLE, LoomGfxCmd, PERM_OP_ALLOW, PERM_OP_REMOVE_DENY, PERM_OP_REVOKE,
};

struct RowButtons {
    remove_deny: Rect,
    allow: Rect,
    revoke: Rect,
}

impl DinoShell {
    fn filter_pill_rects(r: Rect) -> [Rect; 3] {
        let gap = 6u32;
        let pw = (r.w.saturating_sub(gap * 2)) / 3;
        [
            Rect { x: r.x, y: r.y + 20, w: pw, h: 26 },
            Rect { x: r.x + pw + gap, y: r.y + 20, w: pw, h: 26 },
            Rect { x: r.x + (pw + gap) * 2, y: r.y + 20, w: pw, h: 26 },
        ]
    }

    fn grants_page_metrics(r: Rect) -> (bool, u32, u32, usize) {
        let compact = r.w < 430;
        let row_h: u32 = if compact { 66 } else { 50 };
        let row_step: u32 = row_h + 6;
        let list_y = r.y + 52;
        let avail = r.h.saturating_sub(80);
        let max_rows = (avail / row_step).max(1) as usize;
        (compact, row_h, list_y, max_rows)
    }

    fn grant_row_buttons(row: Rect, compact: bool, denied: bool) -> RowButtons {
        if compact {
            let by = row.y + 34;
            if denied {
                RowButtons {
                    remove_deny: Rect {
                        x: row.x + row.w.saturating_sub(170),
                        y: by,
                        w: 98,
                        h: 24,
                    },
                    allow: Rect {
                        x: row.x + row.w.saturating_sub(66),
                        y: by,
                        w: 58,
                        h: 24,
                    },
                    revoke: Rect { x: 0, y: 0, w: 0, h: 0 },
                }
            } else {
                RowButtons {
                    remove_deny: Rect { x: 0, y: 0, w: 0, h: 0 },
                    allow: Rect { x: 0, y: 0, w: 0, h: 0 },
                    revoke: Rect {
                        x: row.x + row.w.saturating_sub(80),
                        y: by,
                        w: 72,
                        h: 24,
                    },
                }
            }
        } else if denied {
            let by = row.y + 12;
            RowButtons {
                remove_deny: Rect {
                    x: row.x + row.w.saturating_sub(176),
                    y: by,
                    w: 102,
                    h: 26,
                },
                allow: Rect {
                    x: row.x + row.w.saturating_sub(68),
                    y: by,
                    w: 60,
                    h: 26,
                },
                revoke: Rect { x: 0, y: 0, w: 0, h: 0 },
            }
        } else {
            RowButtons {
                remove_deny: Rect { x: 0, y: 0, w: 0, h: 0 },
                allow: Rect { x: 0, y: 0, w: 0, h: 0 },
                revoke: Rect {
                    x: row.x + row.w.saturating_sub(82),
                    y: row.y + 12,
                    w: 74,
                    h: 26,
                },
            }
        }
    }

    fn grants_pager_rects(r: Rect) -> (Rect, Rect) {
        let py = r.y + r.h.saturating_sub(24);
        (
            Rect { x: r.x, y: py, w: 72, h: 22 },
            Rect { x: r.x + r.w.saturating_sub(72), y: py, w: 72, h: 22 },
        )
    }

    fn grant_matches_filter(&self, entry: &LiveGrantEntry) -> bool {
        match self.live_grants.filter {
            GrantFilterTab::All => true,
            GrantFilterTab::Approved => !entry.denied,
            GrantFilterTab::Denied => entry.denied,
        }
    }

    pub fn draw_settings_live_grants<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        f.push_text(
            r.x + 2,
            r.y,
            0x94A3B8FF,
            12,
            false,
            "Live data/services/userd/grants.db · Kernel Sandbox Sync",
        );
        let pills = Self::filter_pill_rects(r);
        let tabs = [
            (GrantFilterTab::All, 0x38BDF840, 0x7DD3FCFF),
            (GrantFilterTab::Approved, 0x34D39938, 0x6EE7B7FF),
            (GrantFilterTab::Denied, 0xFB718538, 0xFDA4AFFF),
        ];
        for (i, &(tab, bg_on, fg_on)) in tabs.iter().enumerate() {
            let sel = self.live_grants.filter == tab;
            draw_pill(
                f,
                pills[i],
                10,
                if sel { bg_on } else { 0x15223CD4 },
                if sel { fg_on } else { 0x94A3B8FF },
                12,
                sel,
                self.live_grants.filter_label(i),
            );
        }

        let (compact, row_h, list_y, max_rows) = Self::grants_page_metrics(r);
        let row_step = row_h + 6;
        let filtered_total = self.live_grants.filtered_len();
        if filtered_total == 0 {
            let empty = Rect { x: r.x, y: list_y + 4, w: r.w, h: 64 };
            draw_card(f, empty, 14, 0x111C34DC, 0);
            f.push_text(empty.x + 14, empty.y + 14, 0xE2E8F0FF, 13, true, "No matching grants in grants.db");
            f.push_text(empty.x + 14, empty.y + 34, 0x94A3B8FF, 12, false, "Consent prompts append Approved or !deny entries here.");
            return;
        }

        let mut matched_idx = 0usize;
        let mut drawn = 0usize;
        let start = self.live_grants.scroll_offset;
        for i in 0..self.live_grants.count {
            let e = &self.live_grants.entries[i];
            if !self.grant_matches_filter(e) {
                continue;
            }
            if matched_idx < start {
                matched_idx += 1;
                continue;
            }
            matched_idx += 1;
            if drawn >= max_rows {
                break;
            }
            let row = Rect {
                x: r.x,
                y: list_y + (drawn as u32) * row_step,
                w: r.w,
                h: row_h,
            };
            draw_card(f, row, 12, 0x111C34E0, 0);
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_CIRCLE,
                x: row.x + 12,
                y: row.y + 16,
                w: 8,
                h: 8,
                radius: 0,
                color0: if e.denied { 0xFB7185FF } else { 0x34D399FF },
                color1: 0,
            });
            f.push_text(row.x + 28, row.y + 8, 0xF8FAFCFF, 13, true, e.title_str());

            // Capability badge + Approved/Denied state pill
            let cap_r = if compact {
                Rect { x: row.x + 12, y: row.y + 34, w: 92, h: 24 }
            } else {
                Rect { x: row.x + 28, y: row.y + 27, w: 88, h: 18 }
            };
            draw_pill(
                f,
                cap_r,
                8,
                (e.cap.accent_rgba() & 0xFFFF_FF00) | 0x24,
                e.cap.accent_rgba(),
                11,
                false,
                e.cap.label(),
            );
            let status_r = if compact {
                Rect { x: row.x + row.w.saturating_sub(80), y: row.y + 6, w: 72, h: 20 }
            } else {
                Rect { x: row.x + 122, y: row.y + 27, w: 70, h: 18 }
            };
            draw_pill(
                f,
                status_r,
                8,
                if e.denied { 0xFB718530 } else { 0x34D39930 },
                if e.denied { 0xFDA4AFFF } else { 0x6EE7B7FF },
                11,
                true,
                if e.denied { "Denied" } else { "Approved" },
            );

            let btns = Self::grant_row_buttons(row, compact, e.denied);
            if e.denied {
                draw_pill(f, btns.remove_deny, 9, 0xFBBF2430, 0xFDE68AFF, 11, true, "Remove Deny");
                draw_pill(f, btns.allow, 9, 0x34D39938, 0x6EE7B7FF, 11, true, "Allow");
            } else {
                draw_pill(f, btns.revoke, 9, 0xFB718538, 0xFDA4AFFF, 11, true, "Revoke");
            }
            drawn += 1;
        }

        if filtered_total > max_rows {
            let (prev_r, next_r) = Self::grants_pager_rects(r);
            draw_pill(f, prev_r, 9, 0x162440E0, 0xCBD5E1FF, 11, true, "< Prev");
            draw_pill(f, next_r, 9, 0x162440E0, 0xCBD5E1FF, 11, true, "Next >");
            f.push_text(r.x + r.w / 2 - 22, prev_r.y + 4, 0x94A3B8FF, 11, false, "More Grants");
        }
    }

    pub(crate) fn click_settings_live_grants(&mut self, r: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let pills = Self::filter_pill_rects(r);
        for (i, &tab) in GrantFilterTab::ALL.iter().enumerate() {
            if contains(pills[i], x, y) {
                self.live_grants.filter = tab;
                self.live_grants.scroll_offset = 0;
                return ShellAction::Redraw;
            }
        }

        let (compact, row_h, list_y, max_rows) = Self::grants_page_metrics(r);
        let filtered_total = self.live_grants.filtered_len();
        if filtered_total > max_rows {
            let (prev_r, next_r) = Self::grants_pager_rects(r);
            if contains(prev_r, x, y) {
                self.live_grants.scroll_offset = self.live_grants.scroll_offset.saturating_sub(max_rows);
                return ShellAction::Redraw;
            }
            if contains(next_r, x, y) {
                if self.live_grants.scroll_offset + max_rows < filtered_total {
                    self.live_grants.scroll_offset += max_rows;
                }
                return ShellAction::Redraw;
            }
        }

        let row_step = row_h + 6;
        let start = self.live_grants.scroll_offset;
        let mut matched_idx = 0usize;
        let mut drawn = 0usize;
        for i in 0..self.live_grants.count {
            let e = self.live_grants.entries[i];
            if !self.grant_matches_filter(&e) {
                continue;
            }
            if matched_idx < start {
                matched_idx += 1;
                continue;
            }
            matched_idx += 1;
            if drawn >= max_rows {
                break;
            }
            let row = Rect {
                x: r.x,
                y: list_y + (drawn as u32) * row_step,
                w: r.w,
                h: row_h,
            };
            let btns = Self::grant_row_buttons(row, compact, e.denied);
            let chosen_op = if e.denied && contains(btns.remove_deny, x, y) {
                Some(PERM_OP_REMOVE_DENY)
            } else if e.denied && contains(btns.allow, x, y) {
                Some(PERM_OP_ALLOW)
            } else if !e.denied && contains(btns.revoke, x, y) {
                Some(PERM_OP_REVOKE)
            } else {
                None
            };
            if let Some(op) = chosen_op {
                let cmd = e.cmd(op);
                self.live_grants.apply_local_op(&cmd);
                return ShellAction::ManageAppGrant(cmd);
            }
            drawn += 1;
        }
        ShellAction::Redraw
    }
}
