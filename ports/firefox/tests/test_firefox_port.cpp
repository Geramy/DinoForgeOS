/*
 * Host verification suite for DinoForgeOS Firefox Port Layer:
 *  - `df_mmap` / `df_mprotect` (enforcing SpiderMonkey W^X JIT discipline)
 *  - Futex-backed `df_pthread_mutex`, `df_pthread_cond`, `df_pthread_once`, TLS keys
 *  - `df_clock_gettime`, `df_getrandom`, `df_resolve_ipv4`, IPC channels
 *  - `DinoforgeWindow` + `WebRenderLoomSurface` dirty-rect presentation & input dispatch
 */
#include <cassert>
#include <cstdio>
#include <cstring>
#include <dinoforge/firefox_posix.h>
#include "nsDinoforgeWidget.h"

static int g_once_counter = 0;
static void test_once_init() { g_once_counter++; }

int main() {
    // 1. SpiderMonkey JIT W^X memory protection check
    void* bad = df_mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(bad == MAP_FAILED);

    void* jit_page = df_mmap(nullptr, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(jit_page != MAP_FAILED);
    std::memset(jit_page, 0x90, 8192);
    assert(df_mprotect(jit_page, 8192, PROT_READ | PROT_WRITE | PROT_EXEC) < 0); // W^X rejects RWX
    assert(df_mprotect(jit_page, 8192, PROT_READ | PROT_EXEC) == 0);            // Flip RW -> RX cleanly
    assert(df_munmap(jit_page, 8192) == 0);
    assert(df_sysconf(_SC_PAGESIZE) == 4096);

    // 2. Futex-backed Pthreads mutex, condvar, once, and TLS keys
    df_pthread_mutex_t mtx = DF_PTHREAD_MUTEX_INITIALIZER;
    assert(df_pthread_mutex_lock(&mtx) == 0);
    assert(df_pthread_mutex_trylock(&mtx) < 0);
    assert(df_pthread_mutex_unlock(&mtx) == 0);
    assert(df_pthread_mutex_destroy(&mtx) == 0);

    df_pthread_cond_t cv = DF_PTHREAD_COND_INITIALIZER;
    assert(df_pthread_cond_signal(&cv) == 0);
    assert(df_pthread_cond_broadcast(&cv) == 0);

    df_pthread_once_t once = DF_PTHREAD_ONCE_INIT;
    assert(df_pthread_once(&once, test_once_init) == 0);
    assert(df_pthread_once(&once, test_once_init) == 0);
    assert(g_once_counter == 1);

    df_pthread_key_t key = 0;
    int sentinel = 42;
    assert(df_pthread_key_create(&key, nullptr) == 0);
    assert(df_pthread_setspecific(key, &sentinel) == 0);
    assert(df_pthread_getspecific(key) == &sentinel);
    assert(df_pthread_key_delete(key) == 0);

    // 3. Monotonic clock, NSS/TLS entropy, Necko DNS, and IPDL IPC channel
    df_timespec_t t0{}, t1{};
    assert(df_clock_gettime(DF_CLOCK_MONOTONIC, &t0) == 0);
    uint8_t rnd[32] = {};
    assert(df_getrandom(rnd, sizeof(rnd), 0) == 32);
    uint32_t sum = 0;
    for (uint8_t b : rnd) sum += b;
    assert(sum > 0);
    assert(df_clock_gettime(DF_CLOCK_MONOTONIC, &t1) == 0);

    df_addrinfo_t ai{};
    assert(df_resolve_ipv4("start.dinoforge.os", 443, &ai) == 0);
    assert(ai.ipv4[0] == 10 && ai.ipv4[1] == 0 && ai.ipv4[2] == 2 && ai.ipv4[3] == 100);
    assert(ai.port == 443);

    uint32_t ch_cap = 0;
    assert(df_ipc_channel_create(&ch_cap) == 0 && ch_cap > 0);
    const char msg[] = "IPDL_HELLO";
    assert(df_ipc_channel_send(ch_cap, msg, sizeof(msg)) == static_cast<int64_t>(sizeof(msg)));

    // 4. Gecko DinoforgeWindow & WebRenderLoomSurface
    using namespace mozilla::widget::dinoforge;
    DinoforgeWindow win(1280, 800, 2);
    assert(win.Create());
    assert(win.Surface().Pixels() != nullptr);
    assert(win.FlushToCompositor());
    assert(win.Surface().FramesPresented() == 1);
    assert(!win.FlushToCompositor()); // zero redraw when clean!
    win.Surface().MarkDamage(10, 20, 300, 200);
    assert(win.FlushToCompositor());
    assert(win.Surface().FramesPresented() == 2);

    assert(win.DispatchInput({InputKind::TouchDown, 412, 600, true}));
    assert(win.CursorX() == 412 && win.CursorY() == 600);
    assert(win.EventsDispatched() == 1);

    std::puts("[firefox-port] ALL C/C++20 POSIX/NSPR/SpiderMonkey/WebRender widget checks PASSED!");
    return 0;
}
