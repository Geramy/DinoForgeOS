//! Retained-layer composition and hardware surface rendering for `DinoShell`.

use crate::elements::window_chrome::draw_window_chrome;
use crate::shell::state::DinoShell;
use crate::shell::types::{
    LAYER_DOCK, LAYER_MENU, LAYER_OSK, LAYER_TOPBAR, LAYER_WIN_BASE, MAX_SHELL_WINDOWS,
    MAX_TOTAL_LAYERS, ModernFrame, ShellMode,
};
use crate::shell::window_handle::draw_external_window_chrome;
use runtime_abi::syscall::{GFX_OP_CLEAR_GRADIENT, GFX_OP_LINE, LoomGfxCmd};
use runtime_loom_gfx::HardwareSurface;

impl DinoShell {
    /// Composes a single retained layer (`1..=14`) in local `(0, 0)` coordinates.
    pub fn compose_layer_into<'a>(&'a self, layer_id: u32, f: &mut ModernFrame<'a>) {
        f.clear();
        let (ox, oy, _, _, vis, _) = self.layer_placement(layer_id);
        if !vis {
            return;
        }
        match layer_id {
            LAYER_TOPBAR => self.draw_top_bar(f),
            LAYER_DOCK => self.draw_desktop_dock(f),
            LAYER_OSK => self.draw_osk(f),
            LAYER_MENU => self.draw_active_menu(f),
            id if (LAYER_WIN_BASE..LAYER_WIN_BASE + MAX_SHELL_WINDOWS as u32).contains(&id) => {
                if self.locked && id == LAYER_WIN_BASE {
                    self.draw_lock_screen(f);
                } else if self.oobe_fullscreen && id == LAYER_WIN_BASE {
                    self.draw_oobe_fullscreen(f);
                } else if self.mode == ShellMode::Phone && id == LAYER_WIN_BASE {
                    self.draw_phone_mode(f);
                } else if self.mode == ShellMode::Tablet && id == LAYER_WIN_BASE {
                    self.draw_tablet_mode(f);
                } else {
                    let top_vis = self.top_visible_window_idx();
                    for i in 0..self.win_count {
                        if self.windows[i].layer_id == id
                            && self.windows[i].open
                            && !self.windows[i].minimized
                        {
                            let focused = top_vis == Some(i);
                            let mut win = self.windows[i];
                            win.rect = self.window_visual_rect(&win, focused);
                            let tl_hover = self.hovered_tl_layer == Some(win.layer_id);
                            let ext_wid = self.window_ext_id[i];
                            if ext_wid != 0 {
                                let title = self
                                    .external_windows
                                    .find(ext_wid)
                                    .map_or("Application", |s| s.title_str());
                                let _ = draw_external_window_chrome(
                                    f,
                                    win.rect,
                                    title,
                                    focused,
                                    self.glass_blur,
                                    tl_hover,
                                );
                            } else {
                                let body = draw_window_chrome(
                                    f,
                                    &win,
                                    focused,
                                    self.glass_blur,
                                    tl_hover,
                                );
                                self.draw_app_body(f, win.app, body);
                            }
                            break;
                        }
                    }
                }
            }
            _ => return,
        }
        for c in &mut f.cmds[..f.cmd_len] {
            c.x = c.x.saturating_sub(ox);
            c.y = c.y.saturating_sub(oy);
            if c.op == GFX_OP_LINE {
                c.w = c.w.saturating_sub(ox);
                c.h = c.h.saturating_sub(oy);
            }
        }
        for t in &mut f.texts[..f.text_len] {
            t.x = t.x.saturating_sub(ox);
            t.y = t.y.saturating_sub(oy);
        }
    }

    /// Exact retained alpha-layer compositor render (pixel-identical to `kernel/core/src/compositor.rs`!).
    /// Renders every visible layer into `layer_buf` as a true `preserve_alpha` surface, then composites
    /// in strict Z-order onto `surface` using `blit_alpha_clipped_ex(..., self.glass_blur)`.
    pub fn render_composited_to_surface(
        &self,
        surface: &mut HardwareSurface,
        layer_buf: &mut [u32],
    ) {
        let mut frame = ModernFrame::new();
        surface.execute_cmd(&LoomGfxCmd {
            op: GFX_OP_CLEAR_GRADIENT,
            x: 0,
            y: 0,
            w: self.width,
            h: self.height,
            radius: 0,
            color0: 0x050914FF,
            color1: 0x0D1A34FF,
        });
        for z in 1..=15u32 {
            for lid in 1..=MAX_TOTAL_LAYERS {
                let (ox, oy, lw, lh, vis, lz) = self.layer_placement(lid);
                if !vis || lz != z || lw == 0 || lh == 0 {
                    continue;
                }
                let need = (lw as usize).saturating_mul(lh as usize);
                if need > layer_buf.len() {
                    continue;
                }
                let mut ls = HardwareSurface::new_alpha_layer(
                    layer_buf.as_mut_ptr(),
                    lw,
                    lh,
                    lw,
                    surface.is_bgr,
                );
                ls.clear_transparent();
                self.compose_layer_into(lid, &mut frame);
                for c in frame.cmds() {
                    ls.execute_cmd(c);
                }
                for t in frame.texts() {
                    ls.draw_text_styled(t.x, t.y, t.rgba, t.size_px, t.bold, t.text);
                }
                ls.blit_alpha_clipped_ex(
                    surface,
                    ox as i32,
                    oy as i32,
                    0,
                    0,
                    self.width,
                    self.height,
                    self.glass_blur,
                );
            }
        }
        if !self.is_native_phone() {
            surface.draw_arrow_cursor(self.cursor_x, self.cursor_y);
        }
    }

    /// Direct full-frame render onto a `HardwareSurface` (strict Z-order layer-by-layer so
    /// overlapping windows NEVER bleed text through front windows!).
    pub fn render_to_surface(&self, surface: &mut HardwareSurface) {
        let mut frame = ModernFrame::new();
        surface.execute_cmd(&LoomGfxCmd {
            op: GFX_OP_CLEAR_GRADIENT,
            x: 0,
            y: 0,
            w: self.width,
            h: self.height,
            radius: 0,
            color0: 0x050914FF,
            color1: 0x0D1A34FF,
        });
        for z in 1..=15u32 {
            for lid in 1..=MAX_TOTAL_LAYERS {
                let (ox, oy, _, _, vis, lz) = self.layer_placement(lid);
                if !vis || lz != z {
                    continue;
                }
                self.compose_layer_into(lid, &mut frame);
                for c in frame.cmds() {
                    let mut sc = *c;
                    sc.x = sc.x.saturating_add(ox);
                    sc.y = sc.y.saturating_add(oy);
                    if sc.op == GFX_OP_LINE {
                        sc.w = sc.w.saturating_add(ox);
                        sc.h = sc.h.saturating_add(oy);
                    }
                    surface.execute_cmd(&sc);
                }
                for t in frame.texts() {
                    surface.draw_text_styled(
                        t.x.saturating_add(ox),
                        t.y.saturating_add(oy),
                        t.rgba,
                        t.size_px,
                        t.bold,
                        t.text,
                    );
                }
            }
        }
        if !self.is_native_phone() {
            surface.draw_arrow_cursor(self.cursor_x, self.cursor_y);
        }
    }
}
