use runtime_abi::syscall::{
    GFX_OP_COMPOSITE_FLUSH, GFX_OP_CURSOR_MOVE, GFX_OP_LAYER_BEGIN, GFX_OP_LAYER_END,
    GFX_OP_LAYER_PLACE, GFX_OP_PRESENT, GFX_SUBMIT_DEFER_PRESENT, GFX_SUBMIT_PRESENT,
    GfxSurfaceInfo, InputEventAbi, LoomGfxCmd, SyscallNr,
};

use crate::raw::syscall6;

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
