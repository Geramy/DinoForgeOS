use core::fmt::Write;
use runtime_abi::syscall::{
    CapId, DeviceId, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLLIN, EpollEvent, GfxSurfaceBlitAbi,
    SocketMsgDesc, WIN_FLAG_BGR8, WIN_FLAG_GLASS_CHROME, WIN_FLAG_LOOM_GPU, WindowEventMsg,
    WindowHandleAbi, WindowPresentMsg,
};
use runtime_loom_ui::shell::WindowCreateReq;
use runtime_loom_ui::{DinoShell, MAX_EXTERNAL_WINDOWS};
use runtime_syslib::{Console, IoVec, Vmo, accel, gfx, net};

use crate::util::{channel_create_pair, channel_recv_bytes, channel_send_bytes, close_cap};
use crate::window_server::{TAG_PRESENT_BASE, WindowServer, WsHostedWindow};

impl WindowServer {
    pub fn teardown_window_by_id(&mut self, window_id: u32, shell: &mut DinoShell, out: &mut Console) {
        if let Some(widx) = self.windows.iter().position(|w| w.active && w.window_id == window_id) {
            self.flush_window_events_idx(widx, shell);
            self.teardown_window_idx(widx, out);
        }
    }

    pub fn teardown_window_idx(&mut self, widx: usize, out: &mut Console) {
        if widx >= MAX_EXTERNAL_WINDOWS || !self.windows[widx].active {
            return;
        }
        let wid = self.windows[widx].window_id;
        let pres_cap = self.windows[widx].pres_srv_cap;
        let ev_cap = self.windows[widx].ev_srv_cap;
        let gfx_lid = self.windows[widx].gfx_layer_id;
        if let Some(ref ep) = self.epoll {
            let _ = ep.ctl(EPOLL_CTL_DEL, pres_cap, None);
        }
        let _ = gfx::destroy_layer(gfx_lid);
        close_cap(pres_cap);
        close_cap(ev_cap);
        self.windows[widx].surface_vmo = None;
        self.windows[widx].active = false;
        self.windows[widx].window_id = 0;
        self.windows[widx].gfx_layer_id = 0;
        self.windows[widx].alloc_w = 0;
        self.windows[widx].alloc_h = 0;
        self.windows[widx].vmo_bytes = 0;
        self.windows[widx].ev_srv_cap = CapId(0);
        self.windows[widx].pres_srv_cap = CapId(0);
        let _ = writeln!(
            out,
            "[window-server] Closed WindowHandle wid={} layer={} (vmo_released=true)",
            wid, gfx_lid
        );
    }

    pub fn create_client_window(
        &mut self,
        cidx: usize,
        req: &WindowCreateReq,
        shell: &mut DinoShell,
        out: &mut Console,
        dirty_scene: &mut bool,
    ) {
        let Some(widx) = self.windows.iter().position(|w| !w.active) else { return; };
        let req_w = req.width.clamp(64, 3840);
        let req_h = req.height.clamp(64, 2160);
        let (cw, ch) = shell.clamp_external_content_size(req_w, req_h);
        let raw_bytes = (cw as u64).saturating_mul(ch as u64).saturating_mul(4);
        let vmo_bytes = (raw_bytes.saturating_add(4095)) & !4095;
        let Ok(vmo) = Vmo::create(vmo_bytes) else {
            let _ = writeln!(out, "[window-server] create_client_window: Vmo::create({}) failed", vmo_bytes);
            return;
        };
        let _ = vmo.pin_dma();
        let Ok((ev_srv_cap, ev_cli_cap)) = channel_create_pair() else {
            let _ = writeln!(out, "[window-server] create_client_window: ev channel_create_pair failed");
            return;
        };
        let Ok((pres_srv_cap, pres_cli_cap)) = channel_create_pair() else {
            let _ = writeln!(out, "[window-server] create_client_window: pres channel_create_pair failed");
            close_cap(ev_srv_cap);
            close_cap(ev_cli_cap);
            return;
        };
        let gfx_lid = match gfx::create_layer(cw, ch, vmo.cap(), 0) {
            Ok(id) => id,
            Err(e) => {
                let _ = writeln!(out, "[window-server] create_client_window: gfx::create_layer err={}", e);
                close_cap(ev_srv_cap);
                close_cap(ev_cli_cap);
                close_cap(pres_srv_cap);
                close_cap(pres_cli_cap);
                return;
            }
        };
        let gpu_dev_id = match accel::query() {
            Ok(d) if d.compute_units > 0 => DeviceId(1),
            _ => DeviceId::INVALID,
        };
        let Some(mut handle) = shell.open_external_window_with_content_layer(
            req.title_str(),
            cw,
            ch,
            gpu_dev_id,
            gfx_lid,
        ) else {
            let _ = writeln!(out, "[window-server] create_client_window: open_external_window failed lid={}", gfx_lid);
            let _ = gfx::destroy_layer(gfx_lid);
            close_cap(ev_srv_cap);
            close_cap(ev_cli_cap);
            close_cap(pres_srv_cap);
            close_cap(pres_cli_cap);
            return;
        };

        handle.surface_vmo = vmo.cap();
        handle.event_channel = ev_cli_cap;
        handle.present_channel = pres_cli_cap;
        handle.flags |= req.flags & (WIN_FLAG_BGR8 | WIN_FLAG_LOOM_GPU | WIN_FLAG_GLASS_CHROME);

        let reply_bytes = unsafe {
            core::slice::from_raw_parts(
                (&handle as *const WindowHandleAbi) as *const u8,
                core::mem::size_of::<WindowHandleAbi>(),
            )
        };
        let iov = IoVec { base: reply_bytes.as_ptr() as u64, len: reply_bytes.len() };
        let rights_caps = [vmo.cap().0, ev_cli_cap.0, pres_cli_cap.0];
        let desc = SocketMsgDesc {
            iov_ptr: &iov as *const IoVec as u64,
            iov_count: 1,
            rights_caps_ptr: rights_caps.as_ptr() as u64,
            rights_count: rights_caps.len(),
            flags: 0,
            _pad: 0,
        };
        let send_res = net::sendmsg(self.clients[cidx].sock_cap, &desc, 0);
        close_cap(ev_cli_cap);
        close_cap(pres_cli_cap);

        if let Err(e) = send_res {
            let _ = writeln!(out, "[window-server] create_client_window: sendmsg err={}", e);
            let _ = gfx::destroy_layer(gfx_lid);
            close_cap(ev_srv_cap);
            close_cap(pres_srv_cap);
            let _ = shell.close_external_window_by_id(handle.window_id);
            return;
        }

        if let Some(ref ep) = self.epoll {
            let ev = EpollEvent { events: EPOLLIN, _pad: 0, data: TAG_PRESENT_BASE + widx as u64 };
            let _ = ep.ctl(EPOLL_CTL_ADD, pres_srv_cap, Some(&ev));
        }

        if let Some((bx, by, _, _, vis, z)) = shell.external_content_layer_placement(gfx_lid) {
            let _ = gfx::set_layer_props(gfx_lid, bx as i32, by as i32, z * 2 + 1, vis);
        }

        self.windows[widx] = WsHostedWindow {
            active: true,
            window_id: handle.window_id,
            gfx_layer_id: gfx_lid,
            alloc_w: cw,
            alloc_h: ch,
            vmo_bytes,
            client_idx: cidx,
            surface_vmo: Some(vmo),
            ev_srv_cap,
            pres_srv_cap,
        };
        *dirty_scene = true;
        let _ = writeln!(
            out,
            "[window-server] Created WindowHandle wid={} layer={} title={:?} {}x{} (SCM_RIGHTS vmo/ev/pres)",
            handle.window_id, gfx_lid, req.title_str(), handle.width, handle.height
        );
    }

    pub fn resize_window_by_id(
        &mut self,
        window_id: u32,
        req_w: u32,
        req_h: u32,
        shell: &mut DinoShell,
        out: &mut Console,
        dirty_scene: &mut bool,
    ) {
        let Some(widx) = self.windows.iter().position(|w| w.active && w.window_id == window_id) else {
            return;
        };
        let (cw, ch) = shell.clamp_external_content_size(req_w.clamp(64, 3840), req_h.clamp(64, 2160));
        let _ = shell.external_windows.resize_window(window_id, cw, ch);
        for i in 0..shell.win_count {
            if shell.window_ext_id[i] == window_id && !shell.windows[i].maximized {
                shell.windows[i].rect.w = cw.saturating_add(28);
                shell.windows[i].rect.h = ch.saturating_add(56);
                if let Some(slot) = shell.external_windows.find_mut(window_id) {
                    slot.rect = shell.windows[i].rect;
                }
                break;
            }
        }

        let need_bytes = ((cw as u64).saturating_mul(ch as u64).saturating_mul(4) + 4095) & !4095;
        let old_lid = self.windows[widx].gfx_layer_id;
        let cur_bw = shell.external_windows.find(window_id).map_or(self.windows[widx].alloc_w, |s| s.backing_w);
        let cur_bh = shell.external_windows.find(window_id).map_or(self.windows[widx].alloc_h, |s| s.backing_h);
        if cw > self.windows[widx].alloc_w
            || ch > self.windows[widx].alloc_h
            || need_bytes > self.windows[widx].vmo_bytes
        {
            if let Ok(new_vmo) = Vmo::create(need_bytes) {
                let _ = new_vmo.pin_dma();
                let new_cap = new_vmo.cap();
                let _ = gfx::destroy_layer(old_lid);
                if let Ok(new_lid) = gfx::create_layer(cw, ch, new_cap, 0) {
                    self.windows[widx].gfx_layer_id = new_lid;
                    self.windows[widx].surface_vmo = Some(new_vmo);
                    self.windows[widx].alloc_w = cw;
                    self.windows[widx].alloc_h = ch;
                    self.windows[widx].vmo_bytes = need_bytes;
                    let _ = shell.external_windows.update_window_backing(window_id, new_lid, new_cap, cw, ch);
                } else {
                    let _ = writeln!(out, "[window-server] resize create_layer({}x{}) failed", cw, ch);
                }
            }
        } else if (cw != cur_bw || ch != cur_bh)
            && let Some(vmo_cap) = self.windows[widx].surface_vmo.as_ref().map(|v| v.cap())
        {
            let _ = gfx::destroy_layer(old_lid);
            if let Ok(new_lid) = gfx::create_layer(cw, ch, vmo_cap, 0) {
                self.windows[widx].gfx_layer_id = new_lid;
                let _ = shell.external_windows.update_window_backing(window_id, new_lid, vmo_cap, cw, ch);
            }
        }
        let lid = self.windows[widx].gfx_layer_id;
        if let Some((bx, by, _, _, vis, z)) = shell.external_content_layer_placement(lid) {
            let _ = gfx::set_layer_props(lid, bx as i32, by as i32, z * 2 + 1, vis);
        }
        *dirty_scene = true;
    }

    pub fn drain_presents(&mut self, widx: usize, shell: &mut DinoShell, dirty_present: &mut bool) {
        if widx >= MAX_EXTERNAL_WINDOWS || !self.windows[widx].active {
            return;
        }
        let pres_cap = self.windows[widx].pres_srv_cap;
        let wid = self.windows[widx].window_id;
        let gfx_lid = self.windows[widx].gfx_layer_id;
        let mut buf = [0u8; core::mem::size_of::<WindowPresentMsg>()];
        while let Ok(n) = channel_recv_bytes(pres_cap, &mut buf) {
            if n < core::mem::size_of::<WindowPresentMsg>() {
                continue;
            }
            let pres = unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const WindowPresentMsg) };
            if pres.window_id != wid || !shell.dispatch_external_present(pres) {
                continue;
            }
            let Some((lid, stride, dx, dy, cw, ch)) = shell.external_windows.clamped_present_blit(pres) else {
                continue;
            };
            let blit = GfxSurfaceBlitAbi {
                layer_id: if lid != 0 { lid } else { gfx_lid },
                src_stride: stride,
                dst_x: dx,
                dst_y: dy,
                width: cw,
                height: ch,
                is_bgr: 1,
                flags: if pres.loom_gpu_submitted != 0 { WIN_FLAG_LOOM_GPU } else { 0 },
                src_pixels_va: 0,
            };
            let _ = gfx::blit_layer(&blit);
            *dirty_present = true;
        }
    }

    pub fn drain_all_presents(&mut self, shell: &mut DinoShell, dirty_present: &mut bool) {
        for widx in 0..MAX_EXTERNAL_WINDOWS {
            if self.windows[widx].active {
                self.drain_presents(widx, shell, dirty_present);
            }
        }
    }

    pub fn flush_window_events_idx(&self, widx: usize, shell: &mut DinoShell) {
        if widx >= MAX_EXTERNAL_WINDOWS || !self.windows[widx].active {
            return;
        }
        let wid = self.windows[widx].window_id;
        let ev_cap = self.windows[widx].ev_srv_cap;
        while let Some(ev) = shell.external_windows.pop_event(wid) {
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (&ev as *const WindowEventMsg) as *const u8,
                    core::mem::size_of::<WindowEventMsg>(),
                )
            };
            if channel_send_bytes(ev_cap, bytes).is_err() {
                break;
            }
        }
    }

    pub fn flush_all_events(&self, shell: &mut DinoShell) {
        for widx in 0..MAX_EXTERNAL_WINDOWS {
            if self.windows[widx].active {
                self.flush_window_events_idx(widx, shell);
            }
        }
    }
}
