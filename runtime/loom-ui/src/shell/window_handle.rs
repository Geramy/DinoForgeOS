//! Native OS Window Handle Host (`ExternalWindowHost`) for external applications (e.g. Firefox).
//!
//! Bridges `DinoShell`'s 2D Liquid Glass retained-layer compositor to external processes via
//! zero-heap, `#![no_std]` fixed-capacity slots (`MAX_EXTERNAL_WINDOWS = 8`) with per-window
//! event ring buffers and dirty-rect present tracking.

use crate::elements::primitives::copy_str;
use crate::shell::{MAX_TOTAL_LAYERS, ShellMode, layer_dirty_bit};
use runtime_abi::syscall::{
    CapId, DeviceId, WIN_EV_CLOSE, WIN_EV_KEY_CHAR, WIN_EV_OSK_HEIGHT, WIN_EV_RESIZE,
    WIN_FLAG_BGR8, WIN_FLAG_GLASS_CHROME, WIN_FLAG_LOOM_GPU, WIN_MOD_SWYPE, WindowEventMsg,
    WindowHandleAbi, WindowPresentMsg,
};

/// Maximum simultaneous external client windows hosted by `DinoShell`.
pub const MAX_EXTERNAL_WINDOWS: usize = 8;

/// Fixed per-window input/lifecycle event ring buffer capacity.
pub const EXTERNAL_EVENT_QUEUE_CAP: usize = 32;

/// Maximum UTF-8 byte length stored for an external window title.
pub const EXTERNAL_TITLE_MAX: usize = 48;

/// Per-window retained surface & event queue slot managed by [`ExternalWindowHost`].
#[derive(Debug, Clone, Copy)]
pub struct ExternalWindowSlot {
    pub active: bool,
    pub closing: bool,
    pub handle: WindowHandleAbi,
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
}

/// Fixed-size `#![no_std]` host table managing up to 8 external client window handles.
pub struct ExternalWindowHost {
    pub slots: [ExternalWindowSlot; MAX_EXTERNAL_WINDOWS],
    next_window_id: u32,
    next_cap_id: u32,
    /// Bitmask of retained compositor layers dirtied by external window commits or lifecycle ops.
    pub dirty_layer_mask: u16,
}

impl Default for ExternalWindowHost {
    fn default() -> Self {
        Self::new()
    }
}

impl ExternalWindowHost {
    pub const fn new() -> Self {
        Self {
            slots: [ExternalWindowSlot::empty(); MAX_EXTERNAL_WINDOWS],
            next_window_id: 1,
            next_cap_id: 0x100,
            dirty_layer_mask: 0,
        }
    }

    #[inline]
    fn alloc_cap(&mut self) -> CapId {
        let id = self.next_cap_id;
        self.next_cap_id = self.next_cap_id.wrapping_add(1);
        if self.next_cap_id == 0 {
            self.next_cap_id = 1;
        }
        CapId(id)
    }

    #[inline]
    pub const fn form_factor_code(mode: ShellMode) -> u32 {
        match mode {
            ShellMode::Desktop => 0,
            ShellMode::Tablet => 1,
            ShellMode::Phone => 2,
        }
    }

    #[inline]
    pub const fn default_scale_milli(mode: ShellMode) -> u32 {
        match mode {
            ShellMode::Desktop => 1000,
            ShellMode::Tablet => 1500,
            ShellMode::Phone => 2000,
        }
    }

    /// Allocates a new native [`WindowHandleAbi`] bound to `layer_id` and `gpu_device_id`.
    pub fn create_window_handle(
        &mut self,
        title: &str,
        width: u32,
        height: u32,
        layer_id: u32,
        form_factor: ShellMode,
        gpu_device_id: DeviceId,
    ) -> Option<WindowHandleAbi> {
        if width == 0 || height == 0 || layer_id == 0 || layer_id > MAX_TOTAL_LAYERS {
            return None;
        }
        let slot_idx = self.slots.iter().position(|s| !s.active)?;

        let window_id = self.next_window_id;
        self.next_window_id = self.next_window_id.wrapping_add(1);
        if self.next_window_id == 0 {
            self.next_window_id = 1;
        }

        let surface_vmo = self.alloc_cap();
        let event_channel = self.alloc_cap();
        let present_channel = self.alloc_cap();

        let mut flags = WIN_FLAG_BGR8 | WIN_FLAG_GLASS_CHROME;
        if gpu_device_id != DeviceId::INVALID {
            flags |= WIN_FLAG_LOOM_GPU;
        }

        let handle = WindowHandleAbi {
            window_id,
            layer_id,
            surface_vmo,
            event_channel,
            present_channel,
            gpu_device_id,
            width,
            height,
            stride_pixels: width,
            scale_milli: Self::default_scale_milli(form_factor),
            flags,
            form_factor: Self::form_factor_code(form_factor),
        };

        let mut slot = ExternalWindowSlot::empty();
        slot.active = true;
        slot.handle = handle;
        slot.title_len = copy_str(title, &mut slot.title);
        slot.dirty = true;
        self.slots[slot_idx] = slot;
        self.dirty_layer_mask |= layer_dirty_bit(layer_id);

        Some(handle)
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    pub fn find(&self, window_id: u32) -> Option<&ExternalWindowSlot> {
        self.slots
            .iter()
            .find(|s| s.active && s.handle.window_id == window_id)
    }

    pub fn find_mut(&mut self, window_id: u32) -> Option<&mut ExternalWindowSlot> {
        self.slots
            .iter_mut()
            .find(|s| s.active && s.handle.window_id == window_id)
    }

    pub fn find_by_layer(&self, layer_id: u32) -> Option<&ExternalWindowSlot> {
        self.slots
            .iter()
            .find(|s| s.active && s.handle.layer_id == layer_id)
    }

    /// Routes an input, Swype, resize, OSK-height, or close event into the window's ring buffer.
    pub fn push_shell_input(&mut self, window_id: u32, mut ev: WindowEventMsg) -> bool {
        let Some(slot) = self.find_mut(window_id) else {
            return false;
        };
        if ev.window_id == 0 {
            ev.window_id = window_id;
        }
        slot.push_event(ev)
    }

    /// Streams a Swype/glide-committed word as `WIN_EV_KEY_CHAR` events tagged with `WIN_MOD_SWYPE`.
    pub fn push_swype_word(&mut self, window_id: u32, word: &str, timestamp_ns: u64) -> usize {
        let Some(slot) = self.find_mut(window_id) else {
            return 0;
        };
        let mut pushed = 0usize;
        for ch in word.chars() {
            let ok = slot.push_event(WindowEventMsg {
                kind: WIN_EV_KEY_CHAR,
                window_id,
                a: ch as u32,
                b: 0,
                mods: WIN_MOD_SWYPE,
                _pad: 0,
                timestamp_ns,
            });
            if !ok {
                break;
            }
            pushed += 1;
        }
        pushed
    }

    /// Pops the next queued event for `window_id` (also allows draining a final `WIN_EV_CLOSE`
    /// right after [`Self::close_window`] before the slot is reused).
    pub fn pop_event(&mut self, window_id: u32) -> Option<WindowEventMsg> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.handle.window_id == window_id && (s.active || s.ev_count > 0))?;
        slot.pop_event()
    }

    /// Commits a client dirty-rect present, accumulating damage, incrementing `frame_count`,
    /// and setting the corresponding retained compositor layer dirty bit.
    pub fn commit_present(&mut self, present: WindowPresentMsg) -> bool {
        let Some(slot) = self.slots.iter_mut().find(|s| {
            s.active && s.handle.window_id == present.window_id && s.handle.layer_id == present.layer_id
        }) else {
            return false;
        };

        let w = slot.handle.width;
        let h = slot.handle.height;
        if present.dmg_w > 0 && present.dmg_h > 0 {
            let rx0 = present.dmg_x.min(w);
            let ry0 = present.dmg_y.min(h);
            let rx1 = present.dmg_x.saturating_add(present.dmg_w).min(w);
            let ry1 = present.dmg_y.saturating_add(present.dmg_h).min(h);
            if rx1 > rx0 && ry1 > ry0 {
                slot.last_damage = match slot.last_damage {
                    None => Some((rx0, ry0, rx1 - rx0, ry1 - ry0)),
                    Some((ax, ay, aw, ah)) => {
                        let ax1 = ax.saturating_add(aw);
                        let ay1 = ay.saturating_add(ah);
                        let ux0 = ax.min(rx0);
                        let uy0 = ay.min(ry0);
                        let ux1 = ax1.max(rx1);
                        let uy1 = ay1.max(ry1);
                        Some((ux0, uy0, ux1 - ux0, uy1 - uy0))
                    }
                };
            }
        }

        slot.frame_count = slot.frame_count.saturating_add(1);
        slot.last_frame_seq = present.frame_seq;
        slot.last_loom_gpu_submitted = present.loom_gpu_submitted != 0;
        slot.dirty = true;
        self.dirty_layer_mask |= layer_dirty_bit(present.layer_id);
        true
    }

    /// Updates the window's surface dimensions and queues a [`WIN_EV_RESIZE`] event.
    pub fn resize_window(&mut self, window_id: u32, new_w: u32, new_h: u32) -> bool {
        if new_w == 0 || new_h == 0 {
            return false;
        }
        let Some(slot) = self.find_mut(window_id) else {
            return false;
        };
        slot.handle.width = new_w;
        slot.handle.height = new_h;
        slot.handle.stride_pixels = new_w;
        slot.dirty = true;
        let lid = slot.handle.layer_id;
        let _ = slot.push_event(WindowEventMsg {
            kind: WIN_EV_RESIZE,
            window_id,
            a: new_w,
            b: new_h,
            mods: 0,
            _pad: 0,
            timestamp_ns: 0,
        });
        self.dirty_layer_mask |= layer_dirty_bit(lid);
        true
    }

    /// Broadcasts OSK keyboard-avoidance height changes (`WIN_EV_OSK_HEIGHT`) to all active windows.
    pub fn notify_osk_height(&mut self, osk_height_px: u32, visible: bool) {
        for slot in self.slots.iter_mut() {
            if slot.active {
                let wid = slot.handle.window_id;
                let _ = slot.push_event(WindowEventMsg {
                    kind: WIN_EV_OSK_HEIGHT,
                    window_id: wid,
                    a: osk_height_px,
                    b: visible as u32,
                    mods: 0,
                    _pad: 0,
                    timestamp_ns: 0,
                });
            }
        }
    }

    /// Closes an active external window, enqueuing a final [`WIN_EV_CLOSE`] notification,
    /// marking its retained layer dirty, and freeing its slot for reuse.
    pub fn close_window(&mut self, window_id: u32) -> bool {
        let Some(slot) = self.find_mut(window_id) else {
            return false;
        };
        let lid = slot.handle.layer_id;
        let _ = slot.push_event(WindowEventMsg {
            kind: WIN_EV_CLOSE,
            window_id,
            a: 0,
            b: 0,
            mods: 0,
            _pad: 0,
            timestamp_ns: 0,
        });
        slot.closing = true;
        slot.active = false;
        slot.dirty = false;
        self.dirty_layer_mask |= layer_dirty_bit(lid);
        true
    }

    /// Returns and clears the accumulated dirty-layer bitmask.
    pub fn take_dirty_layer_mask(&mut self) -> u16 {
        let mask = self.dirty_layer_mask;
        self.dirty_layer_mask = 0;
        mask
    }
}
