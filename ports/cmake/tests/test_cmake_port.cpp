/*
 * test_cmake_port.cpp — C++20 Verification Suite for DinoForgeOS CMake + Ninja Port.
 *
 * Verifies:
 *  1. uv_dinoforge event loop lifecycle, monotonic timers, and df_epoll integration
 *  2. Cross-thread uv_async_send waking blocking df_epoll_wait (zero lost wakeups)
 *  3. Zero-copy 64 KiB circular ring uv_pipe_t (direct acquire/commit, wrap-around, EOF)
 *  4. Zero-fork uv_spawn (TaskSpawnEx / posix_spawn) + stdout pipe capture + wait status
 *  5. Integrity of Platform/DinoForge.cmake, DinoForgeLoom.cmake, toolchains, patch, and script
 */
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "../libuv_dinoforge/uv_dinoforge.h"

namespace {

int g_tests_passed = 0;

std::string read_file_text(const std::string& path) {
    std::ifstream in(path, std::ios::in | std::ios::binary);
    assert(in.good() && "expected port file to exist and be readable");
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string port_root_dir() {
    std::string self = __FILE__;
    const std::string suffix = "/tests/test_cmake_port.cpp";
    auto pos = self.rfind(suffix);
    if (pos != std::string::npos) {
        return self.substr(0, pos);
    }
    return "ports/cmake";
}

void assert_contains(const std::string& haystack, const char* needle, const char* file_label) {
    if (haystack.find(needle) == std::string::npos) {
        std::fprintf(stderr, "FAIL: %s missing expected token: %s\n", file_label, needle);
        assert(false);
    }
}

/* =========================================================================
 * Test 1: Event Loop Lifecycle & Monotonic Timers (`df_epoll_wait` timeout)
 * ========================================================================= */
struct TimerState {
    int oneshot_hits = 0;
    int repeat_hits  = 0;
};

void on_oneshot_timer(uv_timer_t* t) {
    auto* st = static_cast<TimerState*>(t->base.data);
    st->oneshot_hits++;
}

void on_repeat_timer(uv_timer_t* t) {
    auto* st = static_cast<TimerState*>(t->base.data);
    st->repeat_hits++;
    if (st->repeat_hits >= 2) {
        assert(uv_timer_stop(t) == UV_OK);
    }
}

void test_loop_and_timers() {
    uv_loop_t loop{};
    assert(uv_loop_init(&loop) == UV_OK);
    assert(uv_backend_fd(&loop) >= 0);
    assert(uv_now(&loop) > 0u);
    assert(uv_loop_alive(&loop) == 0);
    assert(std::strcmp(uv_strerror(UV_OK), "success") == 0);
    assert(std::strcmp(uv_strerror(UV_EOF), "end of file") == 0);

    TimerState state{};
    uv_timer_t t1{};
    uv_timer_t t2{};
    assert(uv_timer_init(&loop, &t1) == UV_OK);
    assert(uv_timer_init(&loop, &t2) == UV_OK);
    t1.base.data = &state;
    t2.base.data = &state;

    assert(uv_timer_start(&t1, on_oneshot_timer, 5u, 0u) == UV_OK);
    assert(uv_timer_start(&t2, on_repeat_timer, 5u, 5u) == UV_OK);
    assert(uv_loop_alive(&loop) == 1);
    assert(uv_loop_close(&loop) == UV_EBUSY);

    assert(uv_run(&loop, UV_RUN_DEFAULT) == 0);
    assert(state.oneshot_hits == 1);
    assert(state.repeat_hits == 2);

    assert(uv_timer_close(&t1, nullptr) == UV_OK);
    assert(uv_timer_close(&t2, nullptr) == UV_OK);
    assert(uv_loop_close(&loop) == UV_OK);

    std::printf("[PASS] test_loop_and_timers (df_epoll timeout scheduling)\n");
    g_tests_passed++;
}

/* =========================================================================
 * Test 2: Cross-Thread `uv_async_send` Waking Blocking `df_epoll_wait`
 * ========================================================================= */
struct AsyncState {
    std::atomic<int> wakes{0};
    int target_wakes = 3;
};

void on_async_wake(uv_async_t* handle) {
    auto* st = static_cast<AsyncState*>(handle->base.data);
    int n = st->wakes.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (n >= st->target_wakes) {
        uv_stop(handle->base.loop);
    }
}

void test_async_wakes_df_epoll() {
    uv_loop_t loop{};
    assert(uv_loop_init(&loop) == UV_OK);

    AsyncState st{};
    uv_async_t async{};
    assert(uv_async_init(&loop, &async, on_async_wake) == UV_OK);
    async.base.data = &st;

    std::thread sender([&]() {
        for (int i = 0; i < 3; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            assert(uv_async_send(&async) == UV_OK);
        }
    });

    /* Blocks in df_epoll_wait(-1) until worker thread wakes via df_eventfd */
    (void)uv_run(&loop, UV_RUN_DEFAULT);
    sender.join();

    assert(st.wakes.load(std::memory_order_acquire) >= 1);
    assert(uv_async_close(&async, nullptr) == UV_OK);
    assert(uv_loop_close(&loop) == UV_OK);

    std::printf("[PASS] test_async_wakes_df_epoll (cross-thread df_eventfd wakeup)\n");
    g_tests_passed++;
}

/* =========================================================================
 * Test 3: Zero-Copy 64 KiB Ring `uv_pipe_t` + Wrap-Around + EOF over `df_epoll`
 * ========================================================================= */
struct PipeCapture {
    std::vector<uint8_t> received;
    bool got_eof = false;
};

void on_pipe_zero_copy_read(uv_pipe_t* stream, intptr_t nread, const uv_buf_t* buf) {
    auto* cap = static_cast<PipeCapture*>(stream->base.data);
    if (nread == UV_EOF) {
        cap->got_eof = true;
        return;
    }
    assert(nread > 0);
    assert(buf != nullptr && buf->base != nullptr);
    const auto* ptr = reinterpret_cast<const uint8_t*>(buf->base);
    cap->received.insert(cap->received.end(), ptr, ptr + static_cast<size_t>(nread));
}

void test_pipe_zero_copy_ring() {
    uv_loop_t loop{};
    assert(uv_loop_init(&loop) == UV_OK);

    uv_pipe_t reader{};
    uv_pipe_t writer{};
    assert(uv_pipe_pair(&loop, &reader, &writer) == UV_OK);

    /* 3a. Direct zero-copy acquire/commit + peek/consume without any intermediate buffer */
    void* wptr = nullptr;
    size_t wavail = 0;
    assert(uv_pipe_zero_copy_acquire_write(&writer, &wptr, &wavail) == UV_OK);
    assert(wptr != nullptr && wavail == UV_DF_PIPE_RING_CAP);
    const char* msg = "DinoForge-ZeroCopy-Ring";
    const size_t msg_len = std::strlen(msg);
    std::memcpy(wptr, msg, msg_len);
    assert(uv_pipe_zero_copy_commit_write(&writer, msg_len) == UV_OK);

    const void* rptr = nullptr;
    size_t ravail = 0;
    assert(uv_pipe_zero_copy_peek_read(&reader, &rptr, &ravail) == UV_OK);
    assert(rptr == wptr && ravail == msg_len);
    assert(std::memcmp(rptr, msg, msg_len) == 0);
    assert(uv_pipe_zero_copy_consume_read(&reader, msg_len) == UV_OK);

    /* 3b. Streaming > 96 KiB across the 64 KiB circular wrap-around via df_epoll + zero-copy read_cb */
    PipeCapture cap{};
    reader.base.data = &cap;
    /* Passing nullptr alloc_cb activates direct zero-copy slice delivery into read_cb */
    assert(uv_pipe_read_start(&reader, nullptr, on_pipe_zero_copy_read) == UV_OK);

    std::vector<uint8_t> expected(96u * 1024u);
    for (size_t i = 0; i < expected.size(); ++i) {
        expected[i] = static_cast<uint8_t>((i * 131u + 17u) & 0xFFu);
    }

    size_t offset = 0;
    constexpr size_t kChunk = 12288u; /* 12 KiB chunks force wrap-around across 64 KiB ring */
    while (offset < expected.size()) {
        size_t n = (expected.size() - offset < kChunk) ? (expected.size() - offset) : kChunk;
        intptr_t w = uv_pipe_write(&writer, expected.data() + offset, n, nullptr, nullptr);
        assert(w == static_cast<intptr_t>(n));
        offset += n;
        (void)uv_run(&loop, UV_RUN_NOWAIT);
    }

    assert(uv_pipe_close(&writer, nullptr) == UV_OK);
    assert(uv_run(&loop, UV_RUN_DEFAULT) == 0);

    assert(cap.got_eof);
    assert(cap.received == expected);
    assert(reader.zero_copy_bytes >= expected.size() + msg_len);

    assert(uv_pipe_close(&reader, nullptr) == UV_OK);
    assert(uv_loop_close(&loop) == UV_OK);

    std::printf("[PASS] test_pipe_zero_copy_ring (96 KiB wrap-around + zero-copy read + EOF)\n");
    g_tests_passed++;
}

/* =========================================================================
 * Test 4: Zero-Fork `uv_spawn` (`TaskSpawnEx` / `posix_spawn`) + Stdout Pipe + Wait
 * ========================================================================= */
struct SpawnCapture {
    bool exited = false;
    int64_t exit_status = -1;
    int term_signal = -1;
    std::string stdout_text;
    bool stdout_eof = false;
};

void on_child_stdout(uv_pipe_t* stream, intptr_t nread, const uv_buf_t* buf) {
    auto* cap = static_cast<SpawnCapture*>(stream->base.data);
    if (nread == UV_EOF) {
        cap->stdout_eof = true;
        return;
    }
    assert(nread > 0 && buf && buf->base);
    cap->stdout_text.append(buf->base, static_cast<size_t>(nread));
}

void on_child_exit(uv_process_t* proc, int64_t exit_status, int term_signal) {
    auto* cap = static_cast<SpawnCapture*>(proc->base.data);
    cap->exited = true;
    cap->exit_status = exit_status;
    cap->term_signal = term_signal;
}

void test_spawn_zero_fork_and_wait() {
    uv_loop_t loop{};
    assert(uv_loop_init(&loop) == UV_OK);

    /* 4a. Launch `/bin/echo` without fork(), capture stdout over zero-copy uv_pipe_t */
    SpawnCapture cap1{};
    uv_pipe_t child_out{};
    assert(uv_pipe_init(&loop, &child_out, 0) == UV_OK);
    child_out.base.data = &cap1;

    uv_stdio_container_t stdio[3]{};
    stdio[0].flags = UV_IGNORE;
    stdio[1].flags = UV_CREATE_PIPE | UV_WRITABLE_PIPE;
    stdio[1].data.stream = &child_out;
    stdio[2].flags = UV_IGNORE;

    char arg0[] = "/bin/echo";
    char arg1[] = "dinoforge-zero-fork-ninja";
    char* argv1[] = { arg0, arg1, nullptr };

    uv_process_options_t opts1{};
    opts1.file = "/bin/echo";
    opts1.args = argv1;
    opts1.exit_cb = on_child_exit;
    opts1.stdio_count = 3;
    opts1.stdio = stdio;

    uv_process_t proc1{};
    assert(uv_spawn(&loop, &proc1, &opts1) == UV_OK);
    assert(uv_process_get_pid(&proc1) > 0);
    proc1.base.data = &cap1;
    assert(uv_pipe_read_start(&child_out, nullptr, on_child_stdout) == UV_OK);

    assert(uv_run(&loop, UV_RUN_DEFAULT) == 0);
    assert(cap1.exited);
    assert(cap1.exit_status == 0);
    assert(cap1.term_signal == 0);
    assert(cap1.stdout_eof);
    assert(cap1.stdout_text == "dinoforge-zero-fork-ninja\n");

    assert(uv_process_close(&proc1, nullptr) == UV_OK);
    assert(uv_pipe_close(&child_out, nullptr) == UV_OK);

    /* 4b. Verify non-zero exit code propagation */
    SpawnCapture cap2{};
    char sh0[] = "/bin/sh";
    char sh1[] = "-c";
    char sh2[] = "exit 42";
    char* argv2[] = { sh0, sh1, sh2, nullptr };

    uv_process_options_t opts2{};
    opts2.file = "/bin/sh";
    opts2.args = argv2;
    opts2.exit_cb = on_child_exit;

    uv_process_t proc2{};
    assert(uv_spawn(&loop, &proc2, &opts2) == UV_OK);
    proc2.base.data = &cap2;

    assert(uv_run(&loop, UV_RUN_DEFAULT) == 0);
    assert(cap2.exited);
    assert(cap2.exit_status == 42);
    assert(cap2.term_signal == 0);
    assert(uv_process_close(&proc2, nullptr) == UV_OK);

    /* 4c. Verify missing executable returns UV_ENOENT cleanly */
    uv_process_options_t opts3{};
    opts3.file = "/nonexistent/dinoforge/binary";
    uv_process_t proc3{};
    assert(uv_spawn(&loop, &proc3, &opts3) == UV_ENOENT);

    assert(uv_loop_close(&loop) == UV_OK);

    std::printf("[PASS] test_spawn_zero_fork_and_wait (zero-fork spawn + pipe capture + exit status)\n");
    g_tests_passed++;
}

/* =========================================================================
 * Test 5: Validate `.cmake` Modules, Toolchains, Patch & Apply Script
 * ========================================================================= */
void test_cmake_modules_and_toolchains() {
    const std::string root = port_root_dir();

    const std::string platform = read_file_text(root + "/Modules/Platform/DinoForge.cmake");
    assert_contains(platform, "CMAKE_SYSTEM_NAME", "DinoForge.cmake");
    assert_contains(platform, "CMAKE_EXPORT_COMPILE_COMMANDS ON", "DinoForge.cmake");
    assert_contains(platform, "-fPIC", "DinoForge.cmake");
    assert_contains(platform, "-Wl,--pack-dyn-relocs=relr", "DinoForge.cmake");
    assert_contains(platform, "-Wl,-z,relro,-z,now", "DinoForge.cmake");
    assert_contains(platform, "clang++", "DinoForge.cmake");
    assert_contains(platform, "ld.lld", "DinoForge.cmake");
    assert_contains(platform, ".so", "DinoForge.cmake");
    assert_contains(platform, ".a", "DinoForge.cmake");
    assert_contains(platform, "/sdk/sysroot/include", "DinoForge.cmake");
    assert_contains(platform, "-ldino", "DinoForge.cmake");

    const std::string loom = read_file_text(root + "/Modules/DinoForgeLoom.cmake");
    assert_contains(loom, "function(add_loom_shader)", "DinoForgeLoom.cmake");
    assert_contains(loom, "function(dinoforge_add_app)", "DinoForgeLoom.cmake");
    assert_contains(loom, "/bin/loomc", "DinoForgeLoom.cmake");
    assert_contains(loom, "gfx1151", "DinoForgeLoom.cmake");
    assert_contains(loom, "apple-m5-max-gpu", "DinoForgeLoom.cmake");
    assert_contains(loom, "adreno_810", "DinoForgeLoom.cmake");
    assert_contains(loom, "adreno_830", "DinoForgeLoom.cmake");
    assert_contains(loom, "gm20b", "DinoForgeLoom.cmake");
    assert_contains(loom, ".lbin", "DinoForgeLoom.cmake");
    assert_contains(loom, ".dinoforge.app", "DinoForgeLoom.cmake");
    assert_contains(loom, "'D', 'F', 'A', 'P'", "DinoForgeLoom.cmake");
    assert_contains(loom, "manifest.toml", "DinoForgeLoom.cmake");

    const std::string tc_arm64 = read_file_text(root + "/toolchains/dinoforge-aarch64.cmake");
    assert_contains(tc_arm64, "aarch64-unknown-dinoforge", "dinoforge-aarch64.cmake");
    assert_contains(tc_arm64, "/sdk/sysroot", "dinoforge-aarch64.cmake");
    assert_contains(tc_arm64, "Ninja", "dinoforge-aarch64.cmake");
    assert_contains(tc_arm64, "ld.lld", "dinoforge-aarch64.cmake");

    const std::string tc_x64 = read_file_text(root + "/toolchains/dinoforge-x86_64.cmake");
    assert_contains(tc_x64, "x86_64-unknown-dinoforge", "dinoforge-x86_64.cmake");
    assert_contains(tc_x64, "/sdk/sysroot", "dinoforge-x86_64.cmake");
    assert_contains(tc_x64, "Ninja", "dinoforge-x86_64.cmake");
    assert_contains(tc_x64, "ld.lld", "dinoforge-x86_64.cmake");

    const std::string patch = read_file_text(root + "/patches/0001-platform-dinoforge.patch");
    assert_contains(patch, "Source/kwsys/SystemInformation.cxx", "0001-platform-dinoforge.patch");
    assert_contains(patch, "Utilities/cmlibuv/CMakeLists.txt", "0001-platform-dinoforge.patch");
    assert_contains(patch, "uv_dinoforge.c", "0001-platform-dinoforge.patch");

    const std::string script = read_file_text(root + "/scripts/apply-to-cmake.sh");
    assert_contains(script, "Modules/Platform/DinoForge.cmake", "apply-to-cmake.sh");
    assert_contains(script, "Modules/DinoForgeLoom.cmake", "apply-to-cmake.sh");
    assert_contains(script, "uv_dinoforge.c", "apply-to-cmake.sh");

    std::printf("[PASS] test_cmake_modules_and_toolchains (all modules, toolchains, patch & script verified)\n");
    g_tests_passed++;
}

} // namespace

int main() {
    test_loop_and_timers();
    test_async_wakes_df_epoll();
    test_pipe_zero_copy_ring();
    test_spawn_zero_fork_and_wait();
    test_cmake_modules_and_toolchains();

    std::printf("\nAll %d DinoForgeOS CMake + libuv port verification tests passed!\n", g_tests_passed);
    return 0;
}
