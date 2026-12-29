/*
 * window_client.c — Native DinoForgeOS Window Handle Client C11 Runtime.
 *
 * Compiles cleanly for:
 *  - Bare-metal freestanding DinoForgeOS (`x86_64`, `aarch64`, `riscv64`) via
 *    `VMO_CREATE` / `VMO_MAP` / `VMO_UNMAP` / `CHANNEL_CREATE` / `CHANNEL_SEND` /
 *    `CHANNEL_RECV` / `GFX_BLIT_SURFACE` syscalls.
 *  - Host verification (`-DDF_HOST_TEST`) via in-process event/present ring buffers
 *    and host `mmap`/`munmap` pixel backing stores.
 */
#ifdef DF_HOST_TEST
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include <sys/mman.h>
#include <time.h>
#include <string.h>
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif
#else
#include <dinoforge/abi.h>
#ifndef DF_SYS_GFX_BLIT_LAYER
#define DF_SYS_GFX_BLIT_LAYER 76u
#endif
#endif

#include <dinoforge/window.h>

enum {
    WIN_ERR_EBADF  = -9,
    WIN_ERR_EAGAIN = -11,
    WIN_ERR_ENOMEM = -12,
    WIN_ERR_EINVAL = -22,
    WIN_ERR_ENOSYS = -38,
};

static uint32_t default_scale_milli(uint32_t form_factor) {
    if (form_factor == DF_FORM_PHONE) return 2000u;
    if (form_factor == DF_FORM_TABLET) return 1500u;
    return 1000u;
}

static size_t surface_vmo_bytes(uint32_t stride_pixels, uint32_t height) {
    uint64_t raw = (uint64_t)stride_pixels * (uint64_t)height * 4ull;
    if (raw == 0ull || raw > 0x40000000ull) return 0u; /* cap at 1 GiB surface */
    return (size_t)((raw + 4095ull) & ~4095ull);
}

static void zero_bytes(void* dst, size_t n) {
    uint8_t* p = (uint8_t*)dst;
    for (size_t i = 0; i < n; ++i) p[i] = 0u;
}

#ifndef DF_HOST_TEST
static size_t copy_cstr_trunc(const char* src, uint8_t* dst, size_t max_len) {
    if (!src || !dst || max_len == 0u) return 0u;
    size_t i = 0u;
    while (i < max_len && src[i] != '\0') {
        dst[i] = (uint8_t)src[i];
        i++;
    }
    return i;
}

static size_t cstr_len(const char* s) {
    if (!s) return 0u;
    size_t n = 0u;
    while (s[n] != '\0') n++;
    return n;
}
#endif

static int validate_damage_rect(
    const DfWindowHandle* handle,
    uint32_t x,
    uint32_t y,
    uint32_t w,
    uint32_t h,
    uint32_t* out_w,
    uint32_t* out_h
) {
    if (!handle || handle->width == 0u || handle->height == 0u) return WIN_ERR_EINVAL;
    if (w == 0u || h == 0u) return WIN_ERR_EINVAL;
    if (x >= handle->width || y >= handle->height) return WIN_ERR_EINVAL;
    uint32_t max_w = handle->width - x;
    uint32_t max_h = handle->height - y;
    *out_w = (w > max_w) ? max_w : w;
    *out_h = (h > max_h) ? max_h : h;
    return 0;
}

#ifdef DF_HOST_TEST

#define DF_HOST_MAX_WINDOWS 32
#define DF_HOST_RING_CAP    64

typedef struct host_window_slot {
    int                 in_use;
    DfWindowHandle      handle;
    size_t              vmo_bytes;
    uint32_t*           mapped_pixels;
    uint32_t            map_refcount;
    DfGfxSurfaceBlitAbi last_blit;

    DfWindowEvent       ev_ring[DF_HOST_RING_CAP];
    uint32_t            ev_head;
    uint32_t            ev_tail;
    uint32_t            ev_count;

    DfWindowPresent     pres_ring[DF_HOST_RING_CAP];
    uint32_t            pres_head;
    uint32_t            pres_tail;
    uint32_t            pres_count;
} host_window_slot_t;

static host_window_slot_t g_host_wins[DF_HOST_MAX_WINDOWS];
static volatile uint32_t  g_host_win_lock = 0u;
static uint32_t           g_host_next_win_id = 1u;
static uint32_t           g_host_next_vmo_id = 10u;
static uint32_t           g_host_next_chan_id = 100u;

static inline void host_lock(void) {
    while (__atomic_exchange_n(&g_host_win_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        /* short critical sections only */
    }
}

static inline void host_unlock(void) {
    __atomic_store_n(&g_host_win_lock, 0u, __ATOMIC_RELEASE);
}

static uint64_t host_monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ull;
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static host_window_slot_t* find_slot_locked(const DfWindowHandle* handle) {
    if (!handle || handle->window_id == 0u) return (host_window_slot_t*)0;
    for (int i = 0; i < DF_HOST_MAX_WINDOWS; ++i) {
        if (g_host_wins[i].in_use &&
            g_host_wins[i].handle.window_id == handle->window_id &&
            g_host_wins[i].handle.surface_vmo == handle->surface_vmo) {
            return &g_host_wins[i];
        }
    }
    return (host_window_slot_t*)0;
}

int df_window_create_handle(
    uint32_t width,
    uint32_t height,
    uint32_t layer_id,
    uint32_t form_factor,
    DfWindowHandle* out_handle
) {
    if (!out_handle || width == 0u || height == 0u || form_factor > DF_FORM_PHONE) {
        return WIN_ERR_EINVAL;
    }
    size_t vmo_bytes = surface_vmo_bytes(width, height);
    if (vmo_bytes == 0u) return WIN_ERR_EINVAL;

    host_lock();
    host_window_slot_t* slot = (host_window_slot_t*)0;
    for (int i = 0; i < DF_HOST_MAX_WINDOWS; ++i) {
        if (!g_host_wins[i].in_use) {
            slot = &g_host_wins[i];
            break;
        }
    }
    if (!slot) {
        host_unlock();
        return WIN_ERR_ENOMEM;
    }

    zero_bytes(slot, sizeof(*slot));
    slot->in_use = 1;
    slot->vmo_bytes = vmo_bytes;

    DfWindowHandle h;
    zero_bytes(&h, sizeof(h));
    h.window_id = g_host_next_win_id++;
    h.layer_id = (layer_id == 0u) ? 1u : layer_id;
    h.surface_vmo = g_host_next_vmo_id++;
    h.event_channel = g_host_next_chan_id++;
    h.present_channel = g_host_next_chan_id++;
    h.gpu_device_id = 0u;
    h.width = width;
    h.height = height;
    h.stride_pixels = width;
    h.scale_milli = default_scale_milli(form_factor);
    h.flags = DF_WIN_FLAG_BGR8 | DF_WIN_FLAG_GLASS_CHROME;
    h.form_factor = form_factor;

    slot->handle = h;
    *out_handle = h;
    host_unlock();
    return 0;
}

int df_window_open(
    const char* title,
    uint32_t width,
    uint32_t height,
    uint32_t form_factor,
    DfWindowHandle* out_handle
) {
    (void)title;
    return df_window_create_handle(width, height, 1u, form_factor, out_handle);
}

int df_window_set_title(const DfWindowHandle* handle, const char* title) {
    (void)title;
    if (!handle) return WIN_ERR_EINVAL;
    host_lock();
    host_window_slot_t* slot = find_slot_locked(handle);
    host_unlock();
    return slot ? 0 : WIN_ERR_EBADF;
}

uint32_t* df_window_map_pixels(const DfWindowHandle* handle) {
    if (!handle) return (uint32_t*)0;
    host_lock();
    host_window_slot_t* slot = find_slot_locked(handle);
    if (!slot || slot->vmo_bytes == 0u) {
        host_unlock();
        return (uint32_t*)0;
    }
    if (!slot->mapped_pixels) {
        void* mem = mmap(
            (void*)0,
            slot->vmo_bytes,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0
        );
        if (mem == MAP_FAILED) {
            host_unlock();
            return (uint32_t*)0;
        }
        slot->mapped_pixels = (uint32_t*)mem;
    }
    slot->map_refcount++;
    uint32_t* ret = slot->mapped_pixels;
    host_unlock();
    return ret;
}

int df_window_unmap_pixels(const DfWindowHandle* handle, uint32_t* pixels) {
    if (!handle || !pixels) return WIN_ERR_EINVAL;
    host_lock();
    host_window_slot_t* slot = find_slot_locked(handle);
    if (!slot) {
        host_unlock();
        return WIN_ERR_EBADF;
    }
    if (!slot->mapped_pixels || slot->mapped_pixels != pixels || slot->map_refcount == 0u) {
        host_unlock();
        return WIN_ERR_EINVAL;
    }
    slot->map_refcount--;
    void* to_unmap = (void*)0;
    size_t unmap_bytes = 0u;
    if (slot->map_refcount == 0u) {
        to_unmap = slot->mapped_pixels;
        unmap_bytes = slot->vmo_bytes;
        slot->mapped_pixels = (uint32_t*)0;
    }
    host_unlock();

    if (to_unmap) {
        if (munmap(to_unmap, unmap_bytes) != 0) return WIN_ERR_EINVAL;
    }
    return 0;
}

int df_window_present_damage(
    const DfWindowHandle* handle,
    const uint32_t* pixels,
    uint32_t x,
    uint32_t y,
    uint32_t w,
    uint32_t h,
    uint32_t frame_seq,
    uint32_t loom_gpu_submitted
) {
    uint32_t cw = 0u;
    uint32_t ch = 0u;
    int vr = validate_damage_rect(handle, x, y, w, h, &cw, &ch);
    if (vr < 0) return vr;
    if (!loom_gpu_submitted && !pixels) return WIN_ERR_EINVAL;

    host_lock();
    host_window_slot_t* slot = find_slot_locked(handle);
    if (!slot) {
        host_unlock();
        return WIN_ERR_EBADF;
    }
    if (slot->pres_count >= DF_HOST_RING_CAP) {
        host_unlock();
        return WIN_ERR_EAGAIN;
    }

    DfGfxSurfaceBlitAbi blit;
    blit.layer_id = handle->layer_id;
    blit.src_stride = handle->stride_pixels;
    blit.dst_x = x;
    blit.dst_y = y;
    blit.width = cw;
    blit.height = ch;
    blit.is_bgr = (handle->flags & DF_WIN_FLAG_BGR8) ? 1u : 0u;
    blit.flags = loom_gpu_submitted ? DF_WIN_FLAG_LOOM_GPU : 0u;
    blit.src_pixels_va = (uint64_t)(uintptr_t)pixels;
    slot->last_blit = blit;

    DfWindowPresent pres;
    pres.window_id = handle->window_id;
    pres.layer_id = handle->layer_id;
    pres.dmg_x = x;
    pres.dmg_y = y;
    pres.dmg_w = cw;
    pres.dmg_h = ch;
    pres.loom_gpu_submitted = loom_gpu_submitted;
    pres.frame_seq = frame_seq;

    slot->pres_ring[slot->pres_tail] = pres;
    slot->pres_tail = (slot->pres_tail + 1u) % DF_HOST_RING_CAP;
    slot->pres_count++;
    host_unlock();
    return 0;
}

int df_window_push_event(const DfWindowHandle* handle, const DfWindowEvent* ev) {
    if (!handle || !ev) return WIN_ERR_EINVAL;
    host_lock();
    host_window_slot_t* slot = find_slot_locked(handle);
    if (!slot) {
        host_unlock();
        return WIN_ERR_EBADF;
    }
    if (slot->ev_count >= DF_HOST_RING_CAP) {
        host_unlock();
        return WIN_ERR_EAGAIN;
    }

    DfWindowEvent copy = *ev;
    if (copy.window_id == 0u) copy.window_id = handle->window_id;
    if (copy.timestamp_ns == 0ull) copy.timestamp_ns = host_monotonic_ns();
    copy._pad = 0u;

    slot->ev_ring[slot->ev_tail] = copy;
    slot->ev_tail = (slot->ev_tail + 1u) % DF_HOST_RING_CAP;
    slot->ev_count++;
    host_unlock();
    return 0;
}

int df_window_poll_event(const DfWindowHandle* handle, DfWindowEvent* out_ev) {
    if (!handle || !out_ev) return WIN_ERR_EINVAL;
    host_lock();
    host_window_slot_t* slot = find_slot_locked(handle);
    if (!slot) {
        host_unlock();
        return WIN_ERR_EBADF;
    }
    if (slot->ev_count == 0u) {
        host_unlock();
        return 0;
    }
    *out_ev = slot->ev_ring[slot->ev_head];
    slot->ev_head = (slot->ev_head + 1u) % DF_HOST_RING_CAP;
    slot->ev_count--;
    host_unlock();
    return 1;
}

int df_window_poll_present(const DfWindowHandle* handle, DfWindowPresent* out_present) {
    if (!handle || !out_present) return WIN_ERR_EINVAL;
    host_lock();
    host_window_slot_t* slot = find_slot_locked(handle);
    if (!slot) {
        host_unlock();
        return WIN_ERR_EBADF;
    }
    if (slot->pres_count == 0u) {
        host_unlock();
        return 0;
    }
    *out_present = slot->pres_ring[slot->pres_head];
    slot->pres_head = (slot->pres_head + 1u) % DF_HOST_RING_CAP;
    slot->pres_count--;
    host_unlock();
    return 1;
}

int df_window_close(DfWindowHandle* handle) {
    if (!handle) return WIN_ERR_EINVAL;
    host_lock();
    host_window_slot_t* slot = find_slot_locked(handle);
    if (!slot) {
        host_unlock();
        return WIN_ERR_EBADF;
    }
    void* to_unmap = slot->mapped_pixels;
    size_t unmap_bytes = slot->vmo_bytes;
    zero_bytes(slot, sizeof(*slot));
    zero_bytes(handle, sizeof(*handle));
    host_unlock();

    if (to_unmap && unmap_bytes > 0u) {
        (void)munmap(to_unmap, unmap_bytes);
    }
    return 0;
}

#else /* Bare-metal freestanding DinoForgeOS */

#define DF_CLIENT_MAX_WINDOWS 16

typedef struct df_client_sock_entry {
    uint32_t in_use;
    uint32_t window_id;
    uint32_t sock_cap;
} df_client_sock_entry_t;

static df_client_sock_entry_t g_client_socks[DF_CLIENT_MAX_WINDOWS];
static volatile uint32_t      g_client_sock_lock = 0u;

static inline void client_lock(void) {
    while (__atomic_exchange_n(&g_client_sock_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        (void)df_syscall6(DF_SYS_TASK_YIELD, 0, 0, 0, 0, 0, 0);
    }
}

static inline void client_unlock(void) {
    __atomic_store_n(&g_client_sock_lock, 0u, __ATOMIC_RELEASE);
}

static void register_client_sock(uint32_t window_id, uint32_t sock_cap) {
    if (window_id == 0u || sock_cap == 0u) return;
    client_lock();
    for (int i = 0; i < DF_CLIENT_MAX_WINDOWS; ++i) {
        if (!g_client_socks[i].in_use) {
            g_client_socks[i].in_use = 1u;
            g_client_socks[i].window_id = window_id;
            g_client_socks[i].sock_cap = sock_cap;
            break;
        }
    }
    client_unlock();
}

static uint32_t lookup_client_sock(uint32_t window_id) {
    if (window_id == 0u) return 0u;
    uint32_t found = 0u;
    client_lock();
    for (int i = 0; i < DF_CLIENT_MAX_WINDOWS; ++i) {
        if (g_client_socks[i].in_use && g_client_socks[i].window_id == window_id) {
            found = g_client_socks[i].sock_cap;
            break;
        }
    }
    client_unlock();
    return found;
}

static uint32_t take_client_sock(uint32_t window_id) {
    if (window_id == 0u) return 0u;
    uint32_t found = 0u;
    client_lock();
    for (int i = 0; i < DF_CLIENT_MAX_WINDOWS; ++i) {
        if (g_client_socks[i].in_use && g_client_socks[i].window_id == window_id) {
            found = g_client_socks[i].sock_cap;
            g_client_socks[i].in_use = 0u;
            g_client_socks[i].window_id = 0u;
            g_client_socks[i].sock_cap = 0u;
            break;
        }
    }
    client_unlock();
    return found;
}

static void close_cap_raw(uint32_t cap) {
    if (cap != 0u) {
        (void)df_syscall6(DF_SYS_FS_CLOSE, (uint64_t)cap, 0, 0, 0, 0, 0);
    }
}

static int send_sock_req(uint32_t sock_cap, const DfWindowCreateReq* req) {
    struct {
        uint64_t base;
        size_t   len;
    } iov;
    iov.base = (uint64_t)(uintptr_t)req;
    iov.len = sizeof(*req);

    df_socket_msg_desc_t desc;
    zero_bytes(&desc, sizeof(desc));
    desc.iov_ptr = (uint64_t)(uintptr_t)&iov;
    desc.iov_count = 1u;

    for (int attempt = 0; attempt < 200; ++attempt) {
        df_ssize_t r = df_syscall6(
            DF_SYS_SOCKET_SENDMSG,
            (uint64_t)sock_cap,
            (uint64_t)(uintptr_t)&desc,
            0x40ull /* MSG_DONTWAIT */, 0, 0, 0
        );
        if (r == (df_ssize_t)sizeof(*req)) return 0;
        if (r == WIN_ERR_EAGAIN) {
            (void)df_syscall6(DF_SYS_SLEEP_NS, 2000000ull, 0, 0, 0, 0, 0);
            continue;
        }
        return (r < 0) ? (int)r : WIN_ERR_EINVAL;
    }
    return WIN_ERR_EAGAIN;
}

int df_window_open(
    const char* title,
    uint32_t width,
    uint32_t height,
    uint32_t form_factor,
    DfWindowHandle* out_handle
) {
    if (!out_handle || width == 0u || height == 0u || form_factor > DF_FORM_PHONE) {
        return WIN_ERR_EINVAL;
    }
    if (surface_vmo_bytes(width, height) == 0u) return WIN_ERR_EINVAL;

    df_ssize_t sock_r = df_syscall6(
        DF_SYS_NET_SOCKET,
        (uint64_t)DF_AF_UNIX,
        (uint64_t)DF_SOCK_STREAM,
        0, 0, 0, 0
    );
    if (sock_r < 0) return (int)sock_r;
    uint32_t sock_cap = (uint32_t)sock_r;

    const char* sock_path = DF_COMPOSITOR_SOCKET_PATH;
    size_t sock_path_len = cstr_len(sock_path);
    int connected = 0;
    int last_err = WIN_ERR_EAGAIN;
    for (int attempt = 0; attempt < 500; ++attempt) {
        df_ssize_t cr = df_syscall6(
            DF_SYS_NET_CONNECT,
            (uint64_t)sock_cap,
            (uint64_t)(uintptr_t)sock_path,
            (uint64_t)sock_path_len,
            0, 0, 0
        );
        if (cr == 0) {
            connected = 1;
            break;
        }
        last_err = (int)cr;
        if (cr == DF_ABI_ERR_NOENT || cr == WIN_ERR_EAGAIN || cr == DF_ABI_ERR_BUSY) {
            (void)df_syscall6(DF_SYS_SLEEP_NS, 10000000ull, 0, 0, 0, 0, 0);
            continue;
        }
        break;
    }
    if (!connected) {
        close_cap_raw(sock_cap);
        return last_err;
    }

    DfWindowCreateReq req;
    zero_bytes(&req, sizeof(req));
    req.magic = DF_COMPOSITOR_PROTO_MAGIC;
    req.op = DF_WIN_REQ_CREATE;
    req.width = width;
    req.height = height;
    req.flags = DF_WIN_FLAG_BGR8 | DF_WIN_FLAG_GLASS_CHROME;
    req.title_len = (uint32_t)copy_cstr_trunc(
        title ? title : "DinoForge App",
        req.title,
        DF_EXTERNAL_TITLE_MAX
    );

    int sr = send_sock_req(sock_cap, &req);
    if (sr < 0) {
        close_cap_raw(sock_cap);
        return sr;
    }

    DfWindowHandle reply;
    zero_bytes(&reply, sizeof(reply));
    uint32_t caps_out[4] = {0u, 0u, 0u, 0u};
    struct {
        uint64_t base;
        size_t   len;
    } rx_iov;
    rx_iov.base = (uint64_t)(uintptr_t)&reply;
    rx_iov.len = sizeof(reply);

    int got_reply = 0;
    last_err = WIN_ERR_EAGAIN;
    for (int attempt = 0; attempt < 2500; ++attempt) {
        df_socket_msg_desc_t rdesc;
        zero_bytes(&rdesc, sizeof(rdesc));
        rdesc.iov_ptr = (uint64_t)(uintptr_t)&rx_iov;
        rdesc.iov_count = 1u;
        rdesc.rights_caps_ptr = (uint64_t)(uintptr_t)caps_out;
        rdesc.rights_count = 4u;

        df_ssize_t rr = df_syscall6(
            DF_SYS_SOCKET_RECVMSG,
            (uint64_t)sock_cap,
            (uint64_t)(uintptr_t)&rdesc,
            0x40ull /* MSG_DONTWAIT */, 0, 0, 0
        );
        if (rr == (df_ssize_t)sizeof(reply) && rdesc.rights_count >= 3u) {
            for (size_t k = 3u; k < rdesc.rights_count && k < 4u; ++k) {
                close_cap_raw(caps_out[k]);
            }
            got_reply = 1;
            break;
        }
        if (rr >= 0) {
            for (size_t k = 0u; k < rdesc.rights_count && k < 4u; ++k) {
                close_cap_raw(caps_out[k]);
            }
            last_err = WIN_ERR_EINVAL;
            break;
        }
        if (rr == WIN_ERR_EAGAIN) {
            (void)df_syscall6(DF_SYS_SLEEP_NS, 2000000ull, 0, 0, 0, 0, 0);
            continue;
        }
        last_err = (int)rr;
        break;
    }

    if (!got_reply) {
        close_cap_raw(sock_cap);
        return last_err;
    }

    reply.surface_vmo = caps_out[0];
    reply.event_channel = caps_out[1];
    reply.present_channel = caps_out[2];
    if (reply.scale_milli == 0u) {
        reply.scale_milli = default_scale_milli(form_factor);
    }
    *out_handle = reply;
    register_client_sock(reply.window_id, sock_cap);
    return 0;
}

int df_window_create_handle(
    uint32_t width,
    uint32_t height,
    uint32_t layer_id,
    uint32_t form_factor,
    DfWindowHandle* out_handle
) {
    (void)layer_id;
    return df_window_open("DinoForge Window", width, height, form_factor, out_handle);
}

int df_window_set_title(const DfWindowHandle* handle, const char* title) {
    if (!handle || handle->window_id == 0u) return WIN_ERR_EINVAL;
    uint32_t sock_cap = lookup_client_sock(handle->window_id);
    if (sock_cap == 0u) return WIN_ERR_EBADF;
    DfWindowCreateReq req;
    zero_bytes(&req, sizeof(req));
    req.magic = DF_COMPOSITOR_PROTO_MAGIC;
    req.op = DF_WIN_REQ_SET_TITLE;
    req.window_id = handle->window_id;
    req.title_len = (uint32_t)copy_cstr_trunc(
        title ? title : "",
        req.title,
        DF_EXTERNAL_TITLE_MAX
    );
    return send_sock_req(sock_cap, &req);
}

uint32_t* df_window_map_pixels(const DfWindowHandle* handle) {
    if (!handle || handle->surface_vmo == 0u) return (uint32_t*)0;
    df_ssize_t va = df_syscall6(
        DF_SYS_VMO_MAP,
        (uint64_t)handle->surface_vmo,
        (uint64_t)(DF_PROT_R | DF_PROT_W),
        0, 0, 0, 0
    );
    if (va < 0) return (uint32_t*)0;
    return (uint32_t*)(uintptr_t)va;
}

int df_window_unmap_pixels(const DfWindowHandle* handle, uint32_t* pixels) {
    if (!handle || !pixels) return WIN_ERR_EINVAL;
    size_t vmo_bytes = surface_vmo_bytes(handle->stride_pixels, handle->height);
    if (vmo_bytes == 0u) return WIN_ERR_EINVAL;
    df_ssize_t r = df_syscall6(
        DF_SYS_VMO_UNMAP,
        (uint64_t)(uintptr_t)pixels,
        (uint64_t)vmo_bytes,
        0, 0, 0, 0
    );
    return (int)r;
}

int df_window_present_damage(
    const DfWindowHandle* handle,
    const uint32_t* pixels,
    uint32_t x,
    uint32_t y,
    uint32_t w,
    uint32_t h,
    uint32_t frame_seq,
    uint32_t loom_gpu_submitted
) {
    uint32_t cw = 0u;
    uint32_t ch = 0u;
    int vr = validate_damage_rect(handle, x, y, w, h, &cw, &ch);
    if (vr < 0) return vr;
    if (!loom_gpu_submitted && !pixels) return WIN_ERR_EINVAL;

    DfWindowPresent pres;
    pres.window_id = handle->window_id;
    pres.layer_id = handle->layer_id;
    pres.dmg_x = x;
    pres.dmg_y = y;
    pres.dmg_w = cw;
    pres.dmg_h = ch;
    pres.loom_gpu_submitted = loom_gpu_submitted;
    pres.frame_seq = frame_seq;

    for (int attempt = 0; attempt < 8; ++attempt) {
        df_ssize_t sr = df_syscall6(
            DF_SYS_CHANNEL_SEND,
            (uint64_t)handle->present_channel,
            (uint64_t)(uintptr_t)&pres,
            (uint64_t)sizeof(pres),
            0, 0, 0
        );
        if (sr >= 0) return 0;
        if (sr != WIN_ERR_EAGAIN) return (int)sr;
        (void)df_syscall6(DF_SYS_SLEEP_NS, 1000000ull, 0, 0, 0, 0, 0);
    }
    return WIN_ERR_EAGAIN;
}

int df_window_push_event(const DfWindowHandle* handle, const DfWindowEvent* ev) {
    if (!handle || !ev) return WIN_ERR_EINVAL;
    DfWindowEvent copy = *ev;
    if (copy.window_id == 0u) copy.window_id = handle->window_id;
    if (copy.timestamp_ns == 0ull) {
        df_ssize_t now = df_syscall6(DF_SYS_CLOCK_NOW_NS, 0, 0, 0, 0, 0, 0);
        copy.timestamp_ns = (now > 0) ? (uint64_t)now : 0ull;
    }
    copy._pad = 0u;

    df_ssize_t sr = df_syscall6(
        DF_SYS_CHANNEL_SEND,
        (uint64_t)handle->event_channel,
        (uint64_t)(uintptr_t)&copy,
        (uint64_t)sizeof(copy),
        0, 0, 0
    );
    return (sr < 0) ? (int)sr : 0;
}

int df_window_poll_event(const DfWindowHandle* handle, DfWindowEvent* out_ev) {
    if (!handle || !out_ev) return WIN_ERR_EINVAL;
    df_ssize_t r = df_syscall6(
        DF_SYS_CHANNEL_RECV,
        (uint64_t)handle->event_channel,
        (uint64_t)(uintptr_t)out_ev,
        (uint64_t)sizeof(*out_ev),
        0, 0, 0
    );
    if (r == (df_ssize_t)sizeof(*out_ev)) return 1;
    if (r == 0 || r == WIN_ERR_EAGAIN) return 0;
    return (int)r;
}

int df_window_poll_present(const DfWindowHandle* handle, DfWindowPresent* out_present) {
    if (!handle || !out_present) return WIN_ERR_EINVAL;
    df_ssize_t r = df_syscall6(
        DF_SYS_CHANNEL_RECV,
        (uint64_t)handle->present_channel,
        (uint64_t)(uintptr_t)out_present,
        (uint64_t)sizeof(*out_present),
        0, 0, 0
    );
    if (r == (df_ssize_t)sizeof(*out_present)) return 1;
    if (r == 0 || r == WIN_ERR_EAGAIN) return 0;
    return (int)r;
}

int df_window_close(DfWindowHandle* handle) {
    if (!handle) return WIN_ERR_EINVAL;
    if (handle->window_id == 0u) return WIN_ERR_EBADF;

    uint32_t sock_cap = take_client_sock(handle->window_id);
    if (sock_cap != 0u) {
        DfWindowCreateReq req;
        zero_bytes(&req, sizeof(req));
        req.magic = DF_COMPOSITOR_PROTO_MAGIC;
        req.op = DF_WIN_REQ_CLOSE;
        req.window_id = handle->window_id;
        (void)send_sock_req(sock_cap, &req);
        close_cap_raw(sock_cap);
    }

    close_cap_raw(handle->surface_vmo);
    close_cap_raw(handle->event_channel);
    close_cap_raw(handle->present_channel);
    zero_bytes(handle, sizeof(*handle));
    return 0;
}

#endif
