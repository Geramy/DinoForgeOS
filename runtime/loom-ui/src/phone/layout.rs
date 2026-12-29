//! Responsive Flexbox layout geometry for `PhoneSession` across Phone, Tablet, and Desktop.

use crate::layout::{FlexDir, Rect, Sizing, solve_flex};
use crate::phone::oobe::OobeStep;
use crate::phone::state::PhoneSession;
use crate::phone::types::{CameraMode, FormFactor, Orientation, PhoneApp};

impl PhoneSession {
    #[inline]
    pub const fn has_side_dock(&self) -> bool {
        matches!(self.oobe_step, OobeStep::Complete)
            && (matches!(self.orientation, Orientation::Landscape)
                || matches!(
                    self.form_factor,
                    FormFactor::Tablet | FormFactor::LaptopDesktop
                ))
    }

    pub fn landscape_dock_rect(&self) -> Option<Rect> {
        if !self.has_side_dock() {
            return None;
        }
        let content = self.content_rect();
        let dock_w = if self.dock_collapsed {
            ((self.width as u64 * 6) / 100).clamp(44, 72) as u32
        } else {
            let pct = match self.form_factor {
                FormFactor::LaptopDesktop => 16,
                FormFactor::Tablet => 20,
                FormFactor::Phone => 20,
            };
            ((self.width as u64 * pct) / 100).clamp(110, 360) as u32
        };
        Some(Rect {
            x: content.x,
            y: content.y,
            w: dock_w,
            h: content.h,
        })
    }

    pub fn landscape_dock_item_rect(&self, app: PhoneApp) -> Option<Rect> {
        let dock = self.landscape_dock_rect()?;
        let idx = PhoneApp::HOME_APPS.iter().position(|&a| a == app)?;
        let pad = (dock.w / 16).clamp(4, 20);
        let gap = (dock.h / 80).clamp(4, 14);
        let inner = dock.inset(pad);
        let count = PhoneApp::HOME_APPS.len() as u32;
        let item_h = inner.h.saturating_sub(gap * (count - 1)) / count;
        Some(Rect {
            x: inner.x,
            y: inner.y + (idx as u32) * (item_h + gap),
            w: inner.w,
            h: item_h,
        })
    }

    pub fn workspace_rect(&self) -> Rect {
        let content = self.content_rect();
        let right = if let Some(dock) = self.landscape_dock_rect() {
            let gap = (self.width / 120).clamp(4, 18);
            let x = dock.x + dock.w + gap;
            Rect {
                x,
                y: content.y,
                w: content.w.saturating_sub(dock.w + gap),
                h: content.h,
            }
        } else {
            content
        };
        if self.secondary_pane_rect_inner(right).is_some() {
            let gap = (right.w / 64).clamp(6, 20);
            let primary_w = (right.w.saturating_sub(gap) * 62) / 100;
            Rect {
                x: right.x,
                y: right.y,
                w: primary_w,
                h: right.h,
            }
        } else {
            right
        }
    }

    pub fn secondary_pane_rect(&self) -> Option<Rect> {
        let content = self.content_rect();
        let right = if let Some(dock) = self.landscape_dock_rect() {
            let gap = (self.width / 120).clamp(4, 18);
            Rect {
                x: dock.x + dock.w + gap,
                y: content.y,
                w: content.w.saturating_sub(dock.w + gap),
                h: content.h,
            }
        } else {
            content
        };
        self.secondary_pane_rect_inner(right)
    }

    fn secondary_pane_rect_inner(&self, right: Rect) -> Option<Rect> {
        if self.oobe_step != OobeStep::Complete
            || self.secondary_app.is_none()
            || self.form_factor == FormFactor::Phone
            || self.active_app == PhoneApp::Home
        {
            return None;
        }
        let gap = (right.w / 64).clamp(6, 20);
        let primary_w = (right.w.saturating_sub(gap) * 62) / 100;
        let sec_x = right.x + primary_w + gap;
        Some(Rect {
            x: sec_x,
            y: right.y,
            w: right.w.saturating_sub(primary_w + gap),
            h: right.h,
        })
    }

    pub fn status_bar_rect(&self) -> Rect {
        let max_h = if self.orientation == Orientation::Landscape {
            64
        } else {
            130
        };
        let h = ((self.height as u64 * 45) / 1000).clamp(24, max_h) as u32;
        Rect {
            x: 0,
            y: 0,
            w: self.width,
            h,
        }
    }

    pub fn home_bar_rect(&self) -> Rect {
        let max_h = if self.orientation == Orientation::Landscape {
            56
        } else {
            128
        };
        let h = ((self.height as u64 * 45) / 1000).clamp(24, max_h) as u32;
        Rect {
            x: 0,
            y: self.height.saturating_sub(h),
            w: self.width,
            h,
        }
    }

    pub fn content_rect(&self) -> Rect {
        let top = self.status_bar_rect();
        let bot = self.home_bar_rect();
        Rect {
            x: 0,
            y: top.h,
            w: self.width,
            h: bot.y.saturating_sub(top.h),
        }
    }

    pub fn keyboard_rect(&self) -> Rect {
        let ws = self.workspace_rect();
        let pct = if self.orientation == Orientation::Landscape {
            46
        } else {
            40
        };
        let kb_h = ((ws.h as u64 * pct) / 100) as u32;
        let pad_x = (ws.w / 36).clamp(6, 36);
        Rect {
            x: ws.x + pad_x,
            y: ws.y + ws.h.saturating_sub(kb_h),
            w: ws.w.saturating_sub(pad_x * 2),
            h: kb_h,
        }
    }

    pub fn home_tile_rect(&self, app: PhoneApp) -> Option<Rect> {
        let idx = PhoneApp::HOME_APPS.iter().position(|&a| a == app)?;
        let ws = self.workspace_rect();
        let pad = (ws.w / 18).clamp(12, 72);
        let gap = (ws.w / 32).clamp(8, 40);
        let top_header = ((ws.h as u64 * 12) / 100).clamp(32, 220) as u32;
        let grid = Rect {
            x: ws.x + pad,
            y: ws.y + top_header,
            w: ws.w.saturating_sub(pad * 2),
            h: ws.h.saturating_sub(top_header + pad),
        };
        let (cols, rows) = match (self.form_factor, self.orientation) {
            (_, Orientation::Landscape) | (FormFactor::LaptopDesktop, _) => (4u32, 2u32),
            (FormFactor::Tablet, Orientation::Portrait) => (3u32, 3u32),
            (FormFactor::Phone, Orientation::Portrait) => (2u32, 4u32),
        };
        let col = (idx as u32) % cols;
        let row = (idx as u32) / cols;
        let tile_w = grid.w.saturating_sub(gap * (cols - 1)) / cols;
        let tile_h = grid.h.saturating_sub(gap * (rows - 1)) / rows;
        Some(Rect {
            x: grid.x + col * (tile_w + gap),
            y: grid.y + row * (tile_h + gap),
            w: tile_w,
            h: tile_h,
        })
    }

    pub fn dialer_action_rects(&self) -> [Rect; 3] {
        let ws = self.workspace_rect();
        let kb = self.keyboard_rect();
        let bar_h = ((ws.h as u64 * 9) / 100).clamp(32, 200) as u32;
        let pad = (ws.w / 18).clamp(10, 64);
        let gap = (ws.w / 32).clamp(8, 36);
        let row = Rect {
            x: ws.x + pad,
            y: kb.y.saturating_sub(bar_h + (ws.h / 45).max(8)),
            w: ws.w.saturating_sub(pad * 2),
            h: bar_h,
        };
        solve_flex(
            row,
            FlexDir::Row,
            0,
            gap,
            [Sizing::Grow(1), Sizing::Grow(2), Sizing::Grow(1)],
        )
    }

    pub fn camera_mode_rect(&self, mode: CameraMode) -> Rect {
        let idx = CameraMode::ALL
            .iter()
            .position(|&m| m == mode)
            .unwrap_or(0);
        let ws = self.workspace_rect();
        let pad = (ws.w / 24).clamp(8, 48);
        let gap = (ws.w / 64).clamp(4, 20);
        let bar_h = ((ws.h as u64 * 7) / 100).clamp(28, 160) as u32;
        let row = Rect {
            x: ws.x + pad,
            y: ws.y + ((ws.h as u64 * 70) / 100) as u32,
            w: ws.w.saturating_sub(pad * 2),
            h: bar_h,
        };
        let rects = solve_flex(row, FlexDir::Row, 0, gap, [Sizing::Grow(1); 4]);
        rects[idx]
    }

    pub fn camera_flash_rect(&self) -> Rect {
        let ws = self.workspace_rect();
        let pad = (ws.w / 16).clamp(10, 64);
        let w = (ws.w / 4).clamp(72, 280);
        let h = ((ws.h as u64 * 7) / 100).clamp(28, 160) as u32;
        Rect {
            x: ws.x + pad,
            y: ws.y + ((ws.h as u64 * 82) / 100) as u32,
            w,
            h,
        }
    }

    pub fn camera_shutter_rect(&self) -> Rect {
        let ws = self.workspace_rect();
        let size = ((ws.h as u64 * 11) / 100)
            .min((ws.w as u64 * 26) / 100)
            .clamp(44, 260) as u32;
        Rect {
            x: ws.x + (ws.w.saturating_sub(size)) / 2,
            y: ws.y + ((ws.h as u64 * 80) / 100) as u32,
            w: size,
            h: size,
        }
    }

    pub fn messages_send_rect(&self) -> Rect {
        let ws = self.workspace_rect();
        let kb = self.keyboard_rect();
        let h = ((ws.h as u64 * 7) / 100).clamp(28, 160) as u32;
        let w = (ws.w / 4).clamp(64, 280);
        let pad = (ws.w / 24).clamp(8, 48);
        Rect {
            x: ws.x + ws.w.saturating_sub(pad + w),
            y: kb.y.saturating_sub(h + (ws.h / 60).max(6)),
            w,
            h,
        }
    }

    pub fn security_lock_rect(&self) -> Rect {
        let ws = self.workspace_rect();
        let pad = (ws.w / 10).clamp(16, 110);
        let h = ((ws.h as u64 * 9) / 100).clamp(32, 190) as u32;
        Rect {
            x: ws.x + pad,
            y: ws.y + ((ws.h as u64 * 74) / 100) as u32,
            w: ws.w.saturating_sub(pad * 2),
            h,
        }
    }

    pub fn settings_row_rect(&self, idx: usize) -> Rect {
        self.oobe_option_rect(idx)
    }
}
