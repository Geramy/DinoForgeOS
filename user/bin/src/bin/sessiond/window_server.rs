use core::fmt::Write;
use runtime_abi::syscall::{
    CapId, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLLERR, EPOLLHUP, EPOLLIN, EpollEvent,
    SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_STREAM, SocketMsgDesc,
};
use runtime_loom_ui::shell::{
    COMPOSITOR_SOCKET_PATH, WIN_REQ_CLOSE, WIN_REQ_CREATE, WIN_REQ_RESIZE, WIN_REQ_SET_TITLE,
    WindowCreateReq,
};
use runtime_loom_ui::{DinoShell, MAX_EXTERNAL_WINDOWS};
use runtime_syslib::{Console, Epoll, IoVec, Vmo, net};

use crate::util::{close_cap, unix_socket_create};

pub const MAX_WS_CLIENTS: usize = 8;
pub const TAG_LISTENER: u64 = 1;
pub const TAG_CLIENT_BASE: u64 = 0x1000;
pub const TAG_PRESENT_BASE: u64 = 0x2000;

pub struct WsClientConn {
    pub active: bool,
    pub sock_cap: CapId,
    pub rx_buf: [u8; 80],
    pub rx_len: usize,
}

impl WsClientConn {
    pub const fn empty() -> Self {
        Self { active: false, sock_cap: CapId(0), rx_buf: [0; 80], rx_len: 0 }
    }
}

pub struct WsHostedWindow {
    pub active: bool,
    pub window_id: u32,
    pub gfx_layer_id: u32,
    pub alloc_w: u32,
    pub alloc_h: u32,
    pub vmo_bytes: u64,
    pub client_idx: usize,
    pub surface_vmo: Option<Vmo>,
    pub ev_srv_cap: CapId,
    pub pres_srv_cap: CapId,
}

impl WsHostedWindow {
    pub const fn empty() -> Self {
        Self {
            active: false,
            window_id: 0,
            gfx_layer_id: 0,
            alloc_w: 0,
            alloc_h: 0,
            vmo_bytes: 0,
            client_idx: 0,
            surface_vmo: None,
            ev_srv_cap: CapId(0),
            pres_srv_cap: CapId(0),
        }
    }
}

pub struct WindowServer {
    pub listener_cap: Option<CapId>,
    pub epoll: Option<Epoll>,
    pub clients: [WsClientConn; MAX_WS_CLIENTS],
    pub windows: [WsHostedWindow; MAX_EXTERNAL_WINDOWS],
}

impl WindowServer {
    pub const fn new() -> Self {
        Self {
            listener_cap: None,
            epoll: None,
            clients: [const { WsClientConn::empty() }; MAX_WS_CLIENTS],
            windows: [const { WsHostedWindow::empty() }; MAX_EXTERNAL_WINDOWS],
        }
    }

    pub fn init(&mut self, out: &mut Console) {
        let Ok(ep) = Epoll::create(EPOLL_CLOEXEC) else { return; };
        let Ok(srv) = unix_socket_create(SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC) else { return; };
        if net::bind(srv, COMPOSITOR_SOCKET_PATH.as_bytes()).is_err()
            || net::listen(srv, 16).is_err()
        {
            close_cap(srv);
            return;
        }
        let ev = EpollEvent { events: EPOLLIN, _pad: 0, data: TAG_LISTENER };
        if ep.ctl(EPOLL_CTL_ADD, srv, Some(&ev)).is_err() {
            close_cap(srv);
            return;
        }
        self.listener_cap = Some(srv);
        self.epoll = Some(ep);
        let _ = writeln!(out, "[window-server] Listening on {}", COMPOSITOR_SOCKET_PATH);
    }

    pub fn accept_pending(&mut self, _out: &mut Console) {
        let Some(srv) = self.listener_cap else { return; };
        while let Ok(cli_cap) = net::accept(srv, None, None, SOCK_NONBLOCK | SOCK_CLOEXEC) {
            let Some(cidx) = self.clients.iter().position(|c| !c.active) else {
                close_cap(cli_cap);
                break;
            };
            if let Some(ref ep) = self.epoll {
                let ev = EpollEvent {
                    events: EPOLLIN | EPOLLHUP | EPOLLERR,
                    _pad: 0,
                    data: TAG_CLIENT_BASE + cidx as u64,
                };
                if ep.ctl(EPOLL_CTL_ADD, cli_cap, Some(&ev)).is_err() {
                    close_cap(cli_cap);
                    continue;
                }
            }
            self.clients[cidx].active = true;
            self.clients[cidx].sock_cap = cli_cap;
            self.clients[cidx].rx_len = 0;
        }
    }

    pub fn disconnect_client(
        &mut self,
        cidx: usize,
        shell: &mut DinoShell,
        out: &mut Console,
        dirty_scene: &mut bool,
    ) {
        if cidx >= MAX_WS_CLIENTS || !self.clients[cidx].active {
            return;
        }
        let sock = self.clients[cidx].sock_cap;
        if let Some(ref ep) = self.epoll {
            let _ = ep.ctl(EPOLL_CTL_DEL, sock, None);
        }
        close_cap(sock);
        self.clients[cidx].active = false;
        self.clients[cidx].sock_cap = CapId(0);
        self.clients[cidx].rx_len = 0;

        for widx in 0..MAX_EXTERNAL_WINDOWS {
            if self.windows[widx].active && self.windows[widx].client_idx == cidx {
                let wid = self.windows[widx].window_id;
                self.teardown_window_idx(widx, out);
                let _ = shell.close_external_window_by_id(wid);
                *dirty_scene = true;
            }
        }
    }

    fn handle_client_readable(
        &mut self,
        cidx: usize,
        shell: &mut DinoShell,
        out: &mut Console,
        dirty_scene: &mut bool,
    ) {
        if cidx >= MAX_WS_CLIENTS || !self.clients[cidx].active {
            return;
        }
        let req_size = core::mem::size_of::<WindowCreateReq>();
        for _ in 0..8 {
            if !self.clients[cidx].active {
                return;
            }
            let sock = self.clients[cidx].sock_cap;
            loop {
                let off = self.clients[cidx].rx_len;
                if off >= req_size {
                    break;
                }
                let mut iov = IoVec {
                    base: unsafe { self.clients[cidx].rx_buf.as_mut_ptr().add(off) as u64 },
                    len: req_size - off,
                };
                let mut msg = SocketMsgDesc {
                    iov_ptr: &mut iov as *mut IoVec as u64,
                    iov_count: 1,
                    rights_caps_ptr: 0,
                    rights_count: 0,
                    flags: 0,
                    _pad: 0,
                };
                match net::recvmsg(sock, &mut msg, 0) {
                    Ok(0) => {
                        self.disconnect_client(cidx, shell, out, dirty_scene);
                        return;
                    }
                    Ok(n) => self.clients[cidx].rx_len += n,
                    Err(-11) => break,
                    Err(_) => {
                        self.disconnect_client(cidx, shell, out, dirty_scene);
                        return;
                    }
                }
            }
            if self.clients[cidx].rx_len < req_size {
                return;
            }
            let mut raw = [0u8; 80];
            raw[..req_size].copy_from_slice(&self.clients[cidx].rx_buf[..req_size]);
            self.clients[cidx].rx_len = 0;

            let Some(req) = WindowCreateReq::from_bytes(&raw[..req_size]) else {
                continue;
            };
            match req.op {
                WIN_REQ_CREATE => self.create_client_window(cidx, &req, shell, out, dirty_scene),
                WIN_REQ_CLOSE => {
                    let wid = req.window_id;
                    self.teardown_window_by_id(wid, shell, out);
                    let _ = shell.close_external_window_by_id(wid);
                    *dirty_scene = true;
                }
                WIN_REQ_RESIZE => {
                    self.resize_window_by_id(
                        req.window_id,
                        req.width,
                        req.height,
                        shell,
                        out,
                        dirty_scene,
                    );
                }
                WIN_REQ_SET_TITLE => {
                    if shell.external_windows.set_title(req.window_id, req.title_str()) {
                        shell.dirty_layers |= shell.external_windows.take_dirty_layer_mask();
                        *dirty_scene = true;
                    }
                }
                _ => {}
            }
        }
    }

    pub fn poll_ipc(
        &mut self,
        shell: &mut DinoShell,
        out: &mut Console,
        dirty_scene: &mut bool,
        dirty_present: &mut bool,
        timeout_ms: i32,
    ) {
        let mut events = [EpollEvent { events: 0, _pad: 0, data: 0 }; 16];
        let ready = match self.epoll {
            Some(ref ep) => ep.wait(&mut events, timeout_ms).unwrap_or(0),
            None => 0,
        };
        for ev in &events[..ready] {
            if ev.data == TAG_LISTENER {
                self.accept_pending(out);
            } else if ev.data >= TAG_PRESENT_BASE {
                let widx = (ev.data - TAG_PRESENT_BASE) as usize;
                self.drain_presents(widx, shell, dirty_present);
            } else if ev.data >= TAG_CLIENT_BASE {
                let cidx = (ev.data - TAG_CLIENT_BASE) as usize;
                if (ev.events & (EPOLLHUP | EPOLLERR)) != 0 && (ev.events & EPOLLIN) == 0 {
                    self.disconnect_client(cidx, shell, out, dirty_scene);
                } else {
                    self.handle_client_readable(cidx, shell, out, dirty_scene);
                }
            }
        }
        self.drain_all_presents(shell, dirty_present);
    }
}
