use runtime_abi::syscall::{
    CapId, GFX_OP_COMPOSITE_FLUSH, GFX_OP_CURSOR_MOVE, GFX_OP_LAYER_BEGIN, GFX_OP_LAYER_END,
    GFX_OP_LAYER_PLACE, GFX_OP_PRESENT, GFX_SUBMIT_DEFER_PRESENT, GFX_SUBMIT_PRESENT,
    GfxSurfaceBlitAbi, GfxSurfaceInfo, InputEventAbi, LoomGfxCmd, SyscallNr,
};

use crate::raw::syscall6;

/// Packs signed `(x, y)` coordinates into the `u64` argument of `SyscallNr::GfxSetLayerProps`.
#[inline]
pub const fn pack_layer_xy(x: i32, y: i32) -> u64 {
    ((x as u32 as u64) & 0xFFFF_FFFF) | (((y as u32 as u64) & 0xFFFF_FFFF) << 32)
}

/// Unpacks `(x, y)` coordinates from a packed `GfxSetLayerProps` `u64`.
#[inline]
pub const fn unpack_layer_xy(packed: u64) -> (i32, i32) {
    let x = (packed & 0xFFFF_FFFF) as u32 as i32;
    let y = ((packed >> 32) & 0xFFFF_FFFF) as u32 as i32;
    (x, y)
}

/// Binds an external `CapObject::Vmo` directly as a compositor layer (`SyscallNr::GfxCreateLayer`).
pub fn create_layer(
    width: u32,
    height: u32,
    vmo_cap: CapId,
    flags: u32,
) -> Result<u32, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::GfxCreateLayer,
            width as u64,
            height as u64,
            vmo_cap.0 as u64,
            flags as u64,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as u32) }
}

/// Destroys a compositor layer created by [`create_layer`] (`SyscallNr::GfxDestroyLayer`).
pub fn destroy_layer(layer_id: u32) -> Result<(), isize> {
    let r = unsafe { syscall6(SyscallNr::GfxDestroyLayer, layer_id as u64, 0, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// Uploads a dirty rectangle from a client surface into a compositor layer (`SyscallNr::GfxBlitLayer`).
pub fn blit_layer(req: &GfxSurfaceBlitAbi) -> Result<usize, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::GfxBlitLayer,
            req as *const GfxSurfaceBlitAbi as u64,
            0,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

/// Updates a compositor layer's `(x, y)` position, `z_order`, and visibility (`SyscallNr::GfxSetLayerProps`).
pub fn set_layer_props(
    layer_id: u32,
    x: i32,
    y: i32,
    z_order: u32,
    visible: bool,
) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::GfxSetLayerProps,
            layer_id as u64,
            pack_layer_xy(x, y),
            z_order as u64,
            visible as u64,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

pub fn info() -> Result<GfxSurfaceInfo, isize> {
    let mut inf = GfxSurfaceInfo {
        width: 0,
        height: 0,
        stride_pixels: 0,
        is_bgr: 0,
        backend_kind: 0,
        _pad: 0,
        fb_phys: 0,
    };
    let r = unsafe {
        syscall6(
            SyscallNr::GfxInfo,
            &mut inf as *mut GfxSurfaceInfo as u64,
            0,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(inf) }
}

pub fn submit(cmds: &[LoomGfxCmd]) -> Result<usize, isize> {
    submit_flags(cmds, GFX_SUBMIT_PRESENT)
}

pub fn submit_deferred(cmds: &[LoomGfxCmd]) -> Result<usize, isize> {
    submit_flags(cmds, GFX_SUBMIT_DEFER_PRESENT)
}

pub fn submit_flags(cmds: &[LoomGfxCmd], flags: u64) -> Result<usize, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::GfxSubmit,
            cmds.as_ptr() as u64,
            cmds.len() as u64,
            flags,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

pub fn present() -> Result<usize, isize> {
    let cmd = [LoomGfxCmd {
        op: GFX_OP_PRESENT,
        x: 0,
        y: 0,
        w: 0,
        h: 0,
        radius: 0,
        color0: 0,
        color1: 0,
    }];
    submit_flags(&cmd, GFX_SUBMIT_PRESENT)
}

/// Ultra-fast cursor-only update: restores old cursor background from the cached backbuffer,
/// renders the crisp arrow pointer at `(x, y)`, and flushes only the tiny cursor patch.
pub fn move_cursor(x: u32, y: u32) -> Result<usize, isize> {
    let cmd = [LoomGfxCmd {
        op: GFX_OP_CURSOR_MOVE,
        x,
        y,
        w: 0,
        h: 0,
        radius: 0,
        color0: 0,
        color1: 0,
    }];
    submit_flags(&cmd, GFX_SUBMIT_PRESENT)
}

/// Redirects subsequent `submit_deferred` + `draw_text_sized` calls into retained offscreen
/// layer `layer_id` (`1..=6`) sized `(w, h)` and cleared to transparent alpha.
pub fn layer_begin(layer_id: u32, w: u32, h: u32) -> Result<usize, isize> {
    let cmd = [LoomGfxCmd {
        op: GFX_OP_LAYER_BEGIN,
        x: 0,
        y: 0,
        w,
        h,
        radius: layer_id,
        color0: 0,
        color1: 0,
    }];
    submit_flags(&cmd, GFX_SUBMIT_DEFER_PRESENT)
}

/// Ends rendering into the active retained layer and restores main backbuffer target.
pub fn layer_end(layer_id: u32) -> Result<usize, isize> {
    let cmd = [LoomGfxCmd {
        op: GFX_OP_LAYER_END,
        x: 0,
        y: 0,
        w: 0,
        h: 0,
        radius: layer_id,
        color0: 0,
        color1: 0,
    }];
    submit_flags(&cmd, GFX_SUBMIT_DEFER_PRESENT)
}

/// Updates a retained layer's `(x, y)` screen translation, visibility, and Z-order
/// without re-rendering a single pixel of its interior!
pub fn layer_place(
    layer_id: u32,
    x: u32,
    y: u32,
    visible: bool,
    z_order: u32,
) -> Result<usize, isize> {
    let cmd = [LoomGfxCmd {
        op: GFX_OP_LAYER_PLACE,
        x,
        y,
        w: visible as u32,
        h: z_order,
        radius: layer_id,
        color0: 0,
        color1: 0,
    }];
    submit_flags(&cmd, GFX_SUBMIT_DEFER_PRESENT)
}

/// Composites ONLY the dirty damage rectangle across wallpaper + placed retained layers,
/// draws the crisp arrow cursor at `(cursor_x, cursor_y)`, and flushes ONLY the dirty rect!
pub fn composite_flush(
    cursor_x: u32,
    cursor_y: u32,
    full_damage: bool,
) -> Result<usize, isize> {
    let cmd = [LoomGfxCmd {
        op: GFX_OP_COMPOSITE_FLUSH,
        x: cursor_x,
        y: cursor_y,
        w: full_damage as u32,
        h: 0,
        radius: 0,
        color0: 0,
        color1: 0,
    }];
    submit_flags(&cmd, GFX_SUBMIT_PRESENT)
}

pub fn draw_text(x: u32, y: u32, rgba: u32, text: &str) -> Result<usize, isize> {
    draw_text_sized(x, y, rgba, 14, false, text)
}

pub fn draw_text_sized(
    x: u32,
    y: u32,
    rgba: u32,
    size_px: u32,
    bold: bool,
    text: &str,
) -> Result<usize, isize> {
    let style = (size_px & 0xFFFF) | if bold { 1 << 16 } else { 0 };
    let r = unsafe {
        syscall6(
            SyscallNr::GfxDrawText,
            x as u64,
            y as u64,
            rgba as u64,
            text.as_ptr() as u64,
            text.len() as u64,
            style as u64,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

pub mod input {
    use super::{InputEventAbi, SyscallNr, syscall6};

    pub fn poll() -> Option<InputEventAbi> {
        let mut ev = InputEventAbi {
            kind: 0,
            a: 0,
            b: 0,
            _pad: 0,
        };
        let r = unsafe {
            syscall6(
                SyscallNr::InputPoll,
                &mut ev as *mut InputEventAbi as u64,
                0,
                0,
                0,
                0,
                0,
            )
        };
        if r > 0 && ev.kind != 0 { Some(ev) } else { None }
    }
}
