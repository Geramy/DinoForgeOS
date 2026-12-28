/*
 * Host verification suite for DinoForgeOS Firefox Native Runtime:
 *  - Native Window Handle C11 Client API (`dinoforge/window.h`, `window_client.c`):
 *      handle creation, pixel VMO mmap/unmap, input/lifecycle event ring, dirty-rect present
 *  - Event loop & IPC (`dinoforge/firefox_posix.h`, `firefox_posix.c`):
 *      `df_epoll_*` (level + edge triggered, cross-thread wakeup),
 *      `df_eventfd_*` (counter + semaphore + nonblock),
 *      `df_socketpair` / `df_sp_*` (bidirectional IPDL IPC + HUP/EOF/EPIPE + epoll),
 *      `df_dl_register_builtin` / `df_dlopen` / `df_dlsym` / `df_dlclose` / `df_dlerror`
 */
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>

#include <dinoforge/window.h>
#include <dinoforge/firefox_posix.h>

namespace {

/* ABI Layout & Constant Verification */
static_assert(sizeof(DfGfxSurfaceBlitAbi) == 40, "DfGfxSurfaceBlitAbi ABI size mismatch");
static_assert(sizeof(DfWindowHandle) == 48,      "DfWindowHandle ABI size mismatch");
static_assert(sizeof(DfWindowEvent) == 32,       "DfWindowEvent ABI size mismatch");
static_assert(sizeof(DfWindowPresent) == 32,     "DfWindowPresent ABI size mismatch");
static_assert(offsetof(DfGfxSurfaceBlitAbi, src_pixels_va) == 32, "src_pixels_va offset mismatch");
static_assert(offsetof(DfWindowEvent, timestamp_ns) == 24,        "timestamp_ns offset mismatch");
static_assert(DF_WIN_FLAG_BGR8 == 1u && DF_WIN_FLAG_LOOM_GPU == 2u && DF_WIN_FLAG_GLASS_CHROME == 4u);
static_assert(DF_FORM_DESKTOP == 0u && DF_FORM_TABLET == 1u && DF_FORM_PHONE == 2u);
static_assert(DF_WIN_EV_NONE == 0u && DF_WIN_EV_OSK_HEIGHT == 13u);

int g_passed = 0;

int fake_xre_main(int argc) { return argc + 100; }
int fake_nss_init(void) { return 42; }
int fake_nspr_tick(void) { return 7; }
int fake_wr_loom_submit(void) { return 999; }

void test_window_handle_lifecycle_and_pixels() {
    DfWindowHandle win{};
    assert(df_window_create_handle(0, 800, 2, DF_FORM_DESKTOP, &win) < 0);
    assert(df_window_create_handle(1280, 0, 2, DF_FORM_DESKTOP, &win) < 0);
    assert(df_window_create_handle(1280, 800, 2, 99, &win) < 0);

    assert(df_window_create_handle(1280, 800, 3, DF_FORM_DESKTOP, &win) == 0);
    assert(win.window_id > 0u);
    assert(win.layer_id == 3u);
    assert(win.surface_vmo > 0u);
    assert(win.event_channel > 0u);
    assert(win.present_channel > 0u);
    assert(win.width == 1280u && win.height == 800u && win.stride_pixels == 1280u);
    assert(win.scale_milli == 1000u);
    assert((win.flags & DF_WIN_FLAG_BGR8) != 0u);
    assert((win.flags & DF_WIN_FLAG_GLASS_CHROME) != 0u);
    assert(win.form_factor == DF_FORM_DESKTOP);

    /* Tablet and phone handles verify form-factor scale defaults */
    DfWindowHandle tablet{};
    DfWindowHandle phone{};
    assert(df_window_create_handle(1024, 768, 4, DF_FORM_TABLET, &tablet) == 0);
    assert(tablet.scale_milli == 1500u && tablet.form_factor == DF_FORM_TABLET);
    assert(df_window_create_handle(412, 915, 5, DF_FORM_PHONE, &phone) == 0);
    assert(phone.scale_milli == 2000u && phone.form_factor == DF_FORM_PHONE);
    assert(df_window_close(&tablet) == 0);
    assert(df_window_close(&phone) == 0);

    /* Map surface VMO pixels, paint BGRA pattern, verify readback */
    uint32_t* pixels = df_window_map_pixels(&win);
    assert(pixels != nullptr);
    pixels[0] = 0xFF112233u;
    pixels[1280u * 799u + 1279u] = 0xFF445566u;
    assert(pixels[0] == 0xFF112233u);
    assert(pixels[1280u * 799u + 1279u] == 0xFF445566u);

    /* Dirty-rect presentation + clamping + Loom GPU submitted path */
    DfWindowPresent pres{};
    assert(df_window_poll_present(&win, &pres) == 0);

    /* Partial damage rect extending past right/bottom edge gets clamped cleanly */
    assert(df_window_present_damage(&win, pixels, 1200, 750, 200, 200, 1, 0) == 0);
    assert(df_window_present_damage(&win, nullptr, 0, 0, 640, 480, 2, 1) == 0);
    assert(df_window_present_damage(&win, nullptr, 0, 0, 640, 480, 3, 0) < 0); /* CPU blit needs pixels */
    assert(df_window_present_damage(&win, pixels, 1280, 0, 10, 10, 4, 0) < 0); /* out of bounds */

    assert(df_window_poll_present(&win, &pres) == 1);
    assert(pres.window_id == win.window_id && pres.layer_id == 3u);
    assert(pres.dmg_x == 1200u && pres.dmg_y == 750u);
    assert(pres.dmg_w == 80u && pres.dmg_h == 50u);
    assert(pres.frame_seq == 1u && pres.loom_gpu_submitted == 0u);

    assert(df_window_poll_present(&win, &pres) == 1);
    assert(pres.dmg_x == 0u && pres.dmg_y == 0u && pres.dmg_w == 640u && pres.dmg_h == 480u);
    assert(pres.frame_seq == 2u && pres.loom_gpu_submitted == 1u);
    assert(df_window_poll_present(&win, &pres) == 0);

    /* Event push & poll (FIFO ordering across keyboard, touch, OSK height, close) */
    DfWindowEvent ev{};
    assert(df_window_poll_event(&win, &ev) == 0);

    DfWindowEvent ev_key{DF_WIN_EV_KEY_CHAR, 0, static_cast<uint32_t>('F'), 0, 0x1u, 0, 0};
    DfWindowEvent ev_touch{DF_WIN_EV_TOUCH_DOWN, win.window_id, 320, 440, 0, 0, 123456789ull};
    DfWindowEvent ev_osk{DF_WIN_EV_OSK_HEIGHT, 0, 310, 0, 0, 0, 0};
    assert(df_window_push_event(&win, &ev_key) == 0);
    assert(df_window_push_event(&win, &ev_touch) == 0);
    assert(df_window_push_event(&win, &ev_osk) == 0);

    assert(df_window_poll_event(&win, &ev) == 1);
    assert(ev.kind == DF_WIN_EV_KEY_CHAR && ev.window_id == win.window_id && ev.a == 'F' && ev.mods == 1u);
    assert(ev.timestamp_ns > 0ull);

    assert(df_window_poll_event(&win, &ev) == 1);
    assert(ev.kind == DF_WIN_EV_TOUCH_DOWN && ev.a == 320u && ev.b == 440u && ev.timestamp_ns == 123456789ull);

    assert(df_window_poll_event(&win, &ev) == 1);
    assert(ev.kind == DF_WIN_EV_OSK_HEIGHT && ev.a == 310u);
    assert(df_window_poll_event(&win, &ev) == 0);

    /* Unmap & close */
    assert(df_window_unmap_pixels(&win, pixels) == 0);
    DfWindowHandle stale = win;
    assert(df_window_close(&win) == 0);
    assert(win.window_id == 0u && win.surface_vmo == 0u);
    assert(df_window_poll_event(&stale, &ev) < 0);
    assert(df_window_map_pixels(&stale) == nullptr);
    g_passed++;
}

void test_epoll_and_eventfd_wakeup() {
    int epfd = df_epoll_create1(DF_EPOLL_CLOEXEC);
    assert(epfd >= 0);

    int efd = df_eventfd(0, DF_EFD_NONBLOCK | DF_EFD_CLOEXEC);
    assert(efd >= 0);

    /* Empty non-blocking read returns -EAGAIN (-11) */
    uint64_t val = 0;
    assert(df_eventfd_read(efd, &val) == -11);

    df_epoll_event_t reg{};
    reg.events = DF_EPOLLIN;
    reg.data.u64 = 0xCAFEBABE12345678ull;
    assert(df_epoll_ctl(epfd, DF_EPOLL_CTL_ADD, efd, &reg) == 0);
    /* Duplicate ADD must fail with -EEXIST (-17) */
    assert(df_epoll_ctl(epfd, DF_EPOLL_CTL_ADD, efd, &reg) == -17);

    df_epoll_event_t out[4]{};
    assert(df_epoll_wait(epfd, out, 4, 0) == 0);

    /* Write accumulates counter and wakes epoll */
    assert(df_eventfd_write(efd, 3) == 0);
    assert(df_eventfd_write(efd, 5) == 0);
    assert(df_epoll_wait(epfd, out, 4, 0) == 1);
    assert((out[0].events & DF_EPOLLIN) != 0u);
    assert(out[0].data.u64 == 0xCAFEBABE12345678ull);

    assert(df_eventfd_read(efd, &val) == 0);
    assert(val == 8ull);
    assert(df_epoll_wait(epfd, out, 4, 0) == 0);

    /* Edge-triggered mode (DF_EPOLLET): fires once per new signal */
    reg.events = DF_EPOLLIN | DF_EPOLLET;
    reg.data.fd = efd;
    assert(df_epoll_ctl(epfd, DF_EPOLL_CTL_MOD, efd, &reg) == 0);
    assert(df_eventfd_write(efd, 1) == 0);
    assert(df_epoll_wait(epfd, out, 4, 0) == 1);
    assert(out[0].data.fd == efd);
    assert(df_epoll_wait(epfd, out, 4, 0) == 0); /* ET does not re-fire without new event */
    assert(df_eventfd_write(efd, 2) == 0);
    assert(df_epoll_wait(epfd, out, 4, 0) == 1);
    assert(df_eventfd_read(efd, &val) == 0 && val == 3ull);

    /* Cross-thread blocking df_epoll_wait wakeup (Gecko nsAppShell / MessagePump pattern) */
    std::atomic<bool> signaled{false};
    std::thread waker([efd, &signaled]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        signaled.store(true, std::memory_order_release);
        assert(df_eventfd_write(efd, 1) == 0);
    });
    int nready = df_epoll_wait(epfd, out, 4, 500);
    waker.join();
    assert(nready == 1);
    assert(signaled.load(std::memory_order_acquire));
    assert(df_eventfd_read(efd, &val) == 0 && val == 1ull);

    /* Semaphore mode decrements by 1 per read */
    int sem_efd = df_eventfd(2, DF_EFD_SEMAPHORE | DF_EFD_NONBLOCK);
    assert(sem_efd >= 0);
    assert(df_eventfd_read(sem_efd, &val) == 0 && val == 1ull);
    assert(df_eventfd_read(sem_efd, &val) == 0 && val == 1ull);
    assert(df_eventfd_read(sem_efd, &val) == -11);
    assert(df_eventfd_close(sem_efd) == 0);

    assert(df_epoll_ctl(epfd, DF_EPOLL_CTL_DEL, efd, nullptr) == 0);
    assert(df_epoll_ctl(epfd, DF_EPOLL_CTL_DEL, efd, nullptr) == -2); /* ENOENT */
    assert(df_eventfd_close(efd) == 0);
    assert(df_epoll_close(epfd) == 0);
    g_passed++;
}

void test_socketpair_roundtrip_and_epoll() {
    int sv[2] = {-1, -1};
    assert(df_socketpair(DF_AF_UNIX, DF_SOCK_STREAM | DF_SOCK_NONBLOCK, 0, sv) == 0);
    assert(sv[0] >= 0 && sv[1] >= 0 && sv[0] != sv[1]);

    int epfd = df_epoll_create1(0);
    assert(epfd >= 0);

    df_epoll_event_t ev0{};
    ev0.events = DF_EPOLLIN;
    ev0.data.fd = sv[0];
    df_epoll_event_t ev1{};
    ev1.events = DF_EPOLLIN;
    ev1.data.fd = sv[1];
    assert(df_epoll_ctl(epfd, DF_EPOLL_CTL_ADD, sv[0], &ev0) == 0);
    assert(df_epoll_ctl(epfd, DF_EPOLL_CTL_ADD, sv[1], &ev1) == 0);

    df_epoll_event_t ready[4]{};
    assert(df_epoll_wait(epfd, ready, 4, 0) == 0);

    /* Non-blocking empty recv returns -EAGAIN (-11) */
    char buf[64]{};
    assert(df_sp_recv(sv[1], buf, sizeof(buf)) == -11);

    /* Direction 0 -> 1 (parent -> content process IPDL message) */
    const char req[] = "IPDL:PContent:LoadURI";
    assert(df_sp_send(sv[0], req, sizeof(req)) == static_cast<int64_t>(sizeof(req)));
    assert(df_epoll_wait(epfd, ready, 4, 0) == 1);
    assert(ready[0].data.fd == sv[1] && (ready[0].events & DF_EPOLLIN) != 0u);
    assert(df_sp_recv(sv[1], buf, sizeof(buf)) == static_cast<int64_t>(sizeof(req)));
    assert(std::strcmp(buf, req) == 0);

    /* Direction 1 -> 0 (content -> parent IPDL reply) */
    const char rep[] = "IPDL:PBrowser:FirstContentfulPaint";
    assert(df_sp_send(sv[1], rep, sizeof(rep)) == static_cast<int64_t>(sizeof(rep)));
    assert(df_epoll_wait(epfd, ready, 4, 0) == 1);
    assert(ready[0].data.fd == sv[0] && (ready[0].events & DF_EPOLLIN) != 0u);
    std::memset(buf, 0, sizeof(buf));
    assert(df_sp_recv(sv[0], buf, sizeof(buf)) == static_cast<int64_t>(sizeof(rep)));
    assert(std::strcmp(buf, rep) == 0);

    /* Closing sv[0] signals EPOLLHUP|EPOLLIN on sv[1], EOF on recv, -EPIPE on send */
    assert(df_sp_close(sv[0]) == 0);
    assert(df_epoll_wait(epfd, ready, 4, 0) == 1);
    assert(ready[0].data.fd == sv[1]);
    assert((ready[0].events & DF_EPOLLHUP) != 0u);
    assert(df_sp_recv(sv[1], buf, sizeof(buf)) == 0);
    assert(df_sp_send(sv[1], "x", 1) == -32); /* -EPIPE */

    assert(df_sp_close(sv[1]) == 0);
    assert(df_epoll_close(epfd) == 0);
    g_passed++;
}

void test_dlopen_dlsym_builtins_and_errors() {
    /* Register built-in Gecko module symbols */
    assert(df_dl_register_builtin("libxul", "XRE_main", reinterpret_cast<void*>(&fake_xre_main)) == 0);
    assert(df_dl_register_builtin("libnss3.so", "NSS_Init", reinterpret_cast<void*>(&fake_nss_init)) == 0);
    assert(df_dl_register_builtin("libnspr4", "PR_IntervalNow", reinterpret_cast<void*>(&fake_nspr_tick)) == 0);
    assert(df_dl_register_builtin("libwebrender_loom", "wr_loom_submit",
                                  reinterpret_cast<void*>(&fake_wr_loom_submit)) == 0);

    /* Open all 4 pre-registered built-in Gecko modules (with/without path and .so suffix) */
    void* h_xul = df_dlopen("/usr/lib/libxul.so", DF_RTLD_NOW | DF_RTLD_GLOBAL);
    void* h_nss = df_dlopen("libnss3", DF_RTLD_LAZY);
    void* h_nspr = df_dlopen("libnspr4.so", DF_RTLD_NOW);
    void* h_wr = df_dlopen("libwebrender_loom", DF_RTLD_NOW);
    assert(h_xul != nullptr && h_nss != nullptr && h_nspr != nullptr && h_wr != nullptr);
    assert(df_dlerror() == nullptr);

    using XreFn = int (*)(int);
    using VoidIntFn = int (*)();
    auto xre = reinterpret_cast<XreFn>(df_dlsym(h_xul, "XRE_main"));
    auto nss = reinterpret_cast<VoidIntFn>(df_dlsym(h_nss, "NSS_Init"));
    auto nspr = reinterpret_cast<VoidIntFn>(df_dlsym(h_nspr, "PR_IntervalNow"));
    auto wr = reinterpret_cast<VoidIntFn>(df_dlsym(h_wr, "wr_loom_submit"));
    assert(xre != nullptr && xre(5) == 105);
    assert(nss != nullptr && nss() == 42);
    assert(nspr != nullptr && nspr() == 7);
    assert(wr != nullptr && wr() == 999);

    /* Module isolation: symbol in libxul must NOT resolve through libnss3 handle */
    assert(df_dlsym(h_nss, "XRE_main") == nullptr);
    const char* err = df_dlerror();
    assert(err != nullptr && std::strstr(err, "not found") != nullptr);
    assert(df_dlerror() == nullptr); /* POSIX one-shot dlerror reset */

    /* Global handle (dlopen(NULL, ...)) and DF_RTLD_DEFAULT resolve across modules */
    void* h_global = df_dlopen(nullptr, DF_RTLD_LAZY);
    assert(h_global != nullptr);
    assert(df_dlsym(h_global, "wr_loom_submit") == reinterpret_cast<void*>(&fake_wr_loom_submit));
    assert(df_dlsym(DF_RTLD_DEFAULT, "NSS_Init") == reinterpret_cast<void*>(&fake_nss_init));
    assert(df_dlclose(h_global) == 0);

    /* Unknown library sets dlerror */
    assert(df_dlopen("libgtk-3.so", DF_RTLD_NOW) == nullptr);
    err = df_dlerror();
    assert(err != nullptr && std::strstr(err, "not found") != nullptr);
    assert(df_dlerror() == nullptr);

    /* Closing handles invalidates further lookups and double-close */
    assert(df_dlclose(h_xul) == 0);
    assert(df_dlsym(h_xul, "XRE_main") == nullptr);
    assert(df_dlerror() != nullptr);
    assert(df_dlclose(h_xul) == -1);
    assert(df_dlerror() != nullptr);

    assert(df_dlclose(h_nss) == 0);
    assert(df_dlclose(h_nspr) == 0);
    assert(df_dlclose(h_wr) == 0);
    g_passed++;
}

} // namespace

int main() {
    test_window_handle_lifecycle_and_pixels();
    test_epoll_and_eventfd_wakeup();
    test_socketpair_roundtrip_and_epoll();
    test_dlopen_dlsym_builtins_and_errors();
    std::printf("[firefox-runtime] ALL %d test groups PASSED!\n", g_passed);
    return 0;
}
