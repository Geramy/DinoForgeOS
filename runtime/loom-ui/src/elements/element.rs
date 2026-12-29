//! CRTP static-dispatch `UiElement` base trait and shared geometry/string helpers
//! (`#![no_std]`, zero `dyn`, zero heap).

use crate::layout::Rect;
use crate::shell::ModernFrame;
use runtime_loom_gfx::{DirtyRect, HardwareSurface};

/// Static-dispatch CRTP base trait for all `loom-ui` widgets (`#![no_std]`, zero `dyn`).
///
/// Widgets implement `measure`, `bounds`, `hit_test`, and `draw` (emitting `LoomGfxCmd`
/// batches to `ModernFrame`), and inherit zero-alloc `dirty_rect` computation and direct
/// `HardwareSurface` rasterization backed by `runtime-loom-gfx`'s `GfxElement` primitives.
pub trait UiElement<'a>: Sized {
    /// Returns preferred `(width, height)` inside `(max_w, max_h)`.
    fn measure(&self, max_w: u32, max_h: u32) -> (u32, u32);

    /// Returns the widget's bounding rectangle in screen/layer coordinates.
    fn bounds(&self) -> Rect;

    /// Returns `true` when `(x, y)` hits this widget's interactive region.
    #[inline]
    fn hit_test(&self, x: u32, y: u32) -> bool {
        contains(self.bounds(), x, y)
    }

    /// Computes the clamped `DirtyRect` covering this widget on `(surface_w, surface_h)`.
    #[inline]
    fn dirty_rect(&self, surface_w: u32, surface_h: u32) -> DirtyRect {
        let r = self.bounds();
        DirtyRect::new(r.x, r.y, r.w, r.h).clamp_to(surface_w, surface_h)
    }

    /// Emits `LoomGfxCmd` and styled text draw commands into `frame`.
    fn draw(&self, frame: &mut ModernFrame<'a>);

    /// Rasterizes this widget directly onto `surface` via `GfxElement` primitives and marks dirty.
    #[inline]
    fn draw_surface(&self, surface: &mut HardwareSurface) -> DirtyRect {
        let mut frame = ModernFrame::<'a>::new();
        self.draw(&mut frame);
        for cmd in frame.cmds() {
            surface.execute_cmd(cmd);
        }
        for span in frame.texts() {
            surface.draw_text_styled(
                span.x,
                span.y,
                span.rgba,
                span.size_px,
                span.bold,
                span.text,
            );
        }
        let dirty = self.dirty_rect(surface.width, surface.height);
        surface.mark_dirty(dirty);
        dirty
    }
}

/// Static-dispatch helper emitting a `UiElement` into `ModernFrame`.
#[inline]
pub fn emit_ui_element<'a, E: UiElement<'a>>(frame: &mut ModernFrame<'a>, elem: &E) {
    elem.draw(frame);
}

/// Static-dispatch helper rasterizing a `UiElement` onto `HardwareSurface` with dirty tracking.
#[inline]
pub fn render_ui_element<'a, E: UiElement<'a>>(
    surface: &mut HardwareSurface,
    elem: &E,
) -> DirtyRect {
    elem.draw_surface(surface)
}

/// Inclusive-start / exclusive-end hit test of `(x, y)` inside `r`.
#[inline]
pub const fn contains(r: Rect, x: u32, y: u32) -> bool {
    x >= r.x && y >= r.y && x < r.x.saturating_add(r.w) && y < r.y.saturating_add(r.h)
}

/// Copies a UTF-8 string into a fixed-size byte buffer, returning the copied length.
#[inline]
pub fn copy_str(s: &str, dst: &mut [u8]) -> usize {
    let bytes = s.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
    n
}
