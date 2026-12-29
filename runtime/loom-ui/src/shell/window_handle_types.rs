//! External window compositor wire protocol types and slot definitions.

use crate::elements::primitives::copy_str;
use crate::layout::Rect;
use runtime_abi::syscall::{CapId, DeviceId, WindowEventMsg, WindowHandleAbi, WindowPresentMsg};

/// Canonical `AF_UNIX` WindowServer socket path bound by `/services/sessiond`.
pub const COMPOSITOR_SOCKET_PATH: &str = "/run/loom-compositor.sock";

/// Magic header (`"DFWN"`) identifying [`WindowCreateReq`] messages on `/run/loom-compositor.sock`.
pub const COMPOSITOR_PROTO_MAGIC: u32 = 0x4446_574E;

/// Client request opcodes sent over `/run/loom-compositor.sock`.
pub const WIN_REQ_CREATE: u32 = 1;
pub const WIN_REQ_CLOSE: u32 = 2;
pub const WIN_REQ_RESIZE: u32 = 3;
pub const WIN_REQ_SET_TITLE: u32 = 4;

/// Maximum simultaneous external client windows hosted by `DinoShell`.
pub const MAX_EXTERNAL_WINDOWS: usize = 8;

/// Fixed per-window input/lifecycle event ring buffer capacity.
pub const EXTERNAL_EVENT_QUEUE_CAP: usize = 32;

/// Maximum UTF-8 byte length stored for an external window title.
pub const EXTERNAL_TITLE_MAX: usize = 48;

/// Fixed-size 80-byte window creation / control request sent by external apps over
/// `/run/loom-compositor.sock`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowCreateReq {
    pub magic: u32,
    pub op: u32,
    pub width: u32,
    pub height: u32,
    pub flags: u32,
    pub window_id: u32,
    pub title_len: u32,
    pub title: [u8; EXTERNAL_TITLE_MAX],
    pub _pad: u32,
}

impl WindowCreateReq {
    pub const fn empty() -> Self {
        Self {
            magic: COMPOSITOR_PROTO_MAGIC,
            op: WIN_REQ_CREATE,
            width: 0,
            height: 0,
            flags: 0,
            window_id: 0,
            title_len: 0,
            title: [0; EXTERNAL_TITLE_MAX],
            _pad: 0,
        }
    }

    pub fn new_create(title: &str, width: u32, height: u32, flags: u32) -> Self {
        let mut req = Self::empty();
        req.width = width;
        req.height = height;
        req.flags = flags;
        req.title_len = copy_str(title, &mut req.title) as u32;
        req
    }

    pub const fn new_close(window_id: u32) -> Self {
        let mut req = Self::empty();
        req.op = WIN_REQ_CLOSE;
        req.window_id = window_id;
        req
    }

    pub fn title_str(&self) -> &str {
        let n = (self.title_len as usize).min(self.title.len());
        core::str::from_utf8(&self.title[..n]).unwrap_or("")
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe {
            core::slice::from_raw_parts(
                (self as *const Self) as *const u8,
                core::mem::size_of::<Self>(),
            )
        }
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < core::mem::size_of::<Self>() {
            return None;
        }
        let req = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const Self) };
        if req.magic != COMPOSITOR_PROTO_MAGIC {
            return None;
        }
        Some(req)
    }
}

/// Per-window retained surface & event queue slot managed by [`super::window_handle::ExternalWindowHost`].
#[derive(Debug, Clone, Copy)]
pub struct ExternalWindowSlot {
    pub active: bool,
    pub closing: bool,
    pub handle: WindowHandleAbi,
    pub backing_w: u32,
    pub backing_h: u32,
    pub backing_stride: u32,
    pub chrome_layer_id: u32,
    pub rect: Rect,
    pub restore_rect: Rect,
    pub minimized: bool,
    pub maximized: bool,
    pub focused: bool,
    pub title: [u8; EXTERNAL_TITLE_MAX],
    pub title_len: usize,
    pub events: [WindowEventMsg; EXTERNAL_EVENT_QUEUE_CAP],
    pub ev_head: usize,
    pub ev_tail: usize,
    pub ev_count: usize,
    pub dropped_events: u32,
    pub last_damage: Option<(u32, u32, u32, u32)>,
    pub frame_count: u64,
    pub last_frame_seq: u32,
    pub last_loom_gpu_submitted: bool,
    pub dirty: bool,
}

impl ExternalWindowSlot {
    pub const fn empty() -> Self {
        let zero_rect = Rect {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        };
        Self {
            active: false,
            closing: false,
            handle: WindowHandleAbi {
                window_id: 0,
                layer_id: 0,
                surface_vmo: CapId(0),
                event_channel: CapId(0),
                present_channel: CapId(0),
                gpu_device_id: DeviceId::INVALID,
                width: 0,
                height: 0,
                stride_pixels: 0,
                scale_milli: 1000,
                flags: 0,
                form_factor: 0,
            },
            backing_w: 0,
            backing_h: 0,
            backing_stride: 0,
            chrome_layer_id: 0,
            rect: zero_rect,
            restore_rect: zero_rect,
            minimized: false,
            maximized: false,
            focused: false,
            title: [0; EXTERNAL_TITLE_MAX],
            title_len: 0,
            events: [WindowEventMsg::empty(); EXTERNAL_EVENT_QUEUE_CAP],
            ev_head: 0,
            ev_tail: 0,
            ev_count: 0,
            dropped_events: 0,
            last_damage: None,
            frame_count: 0,
            last_frame_seq: 0,
            last_loom_gpu_submitted: false,
            dirty: false,
        }
    }

    pub fn title_str(&self) -> &str {
        core::str::from_utf8(&self.title[..self.title_len]).unwrap_or("")
    }

    #[inline]
    pub const fn pending_events(&self) -> usize {
        self.ev_count
    }

    pub fn push_event(&mut self, ev: WindowEventMsg) -> bool {
        if self.ev_count >= EXTERNAL_EVENT_QUEUE_CAP {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return false;
        }
        self.events[self.ev_tail] = ev;
        self.ev_tail = (self.ev_tail + 1) % EXTERNAL_EVENT_QUEUE_CAP;
        self.ev_count += 1;
        true
    }

    pub fn pop_event(&mut self) -> Option<WindowEventMsg> {
        if self.ev_count == 0 {
            return None;
        }
        let ev = self.events[self.ev_head];
        self.ev_head = (self.ev_head + 1) % EXTERNAL_EVENT_QUEUE_CAP;
        self.ev_count -= 1;
        Some(ev)
    }

    /// Computes `(layer_id, src_stride, dst_x, dst_y, width, height)` clamped to actual backing capacity.
    #[must_use]
    pub fn clamped_present_blit(&self, pres: WindowPresentMsg) -> Option<(u32, u32, u32, u32, u32, u32)> {
        let bw = if self.backing_w > 0 { self.backing_w } else { self.handle.width };
        let bh = if self.backing_h > 0 { self.backing_h } else { self.handle.height };
        let bstride = if self.backing_stride > 0 {
            self.backing_stride
        } else {
            self.handle.stride_pixels
        };
        if bw == 0 || bh == 0 || pres.dmg_x >= bw || pres.dmg_y >= bh {
            return None;
        }
        let cw = pres.dmg_w.min(bw.saturating_sub(pres.dmg_x));
        let ch = pres.dmg_h.min(bh.saturating_sub(pres.dmg_y));
        if cw == 0 || ch == 0 {
            return None;
        }
        Some((self.handle.layer_id, bstride.max(cw), pres.dmg_x, pres.dmg_y, cw, ch))
    }
}
