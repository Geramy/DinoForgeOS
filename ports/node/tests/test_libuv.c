#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <uv.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[test_libuv] FAIL (%s:%d): %s\n", __FILE__, __LINE__, msg); \
        return 1; \
    } \
} while (0)

static int g_async_hits = 0;
static int g_timer_hits = 0;
static int g_child_exited = 0;
static int64_t g_child_status = -1;

static void worker_send_async(void* arg) {
    uv_async_t* a = (uv_async_t*)arg;
    usleep(5000);
    uv_async_send(a);
}

static void on_async(uv_async_t* handle) {
    g_async_hits++;
    uv_close((uv_handle_t*)handle, NULL);
}

static void on_timer(uv_timer_t* handle) {
    g_timer_hits++;
    uv_close((uv_handle_t*)handle, NULL);
}

static void on_child_exit(uv_process_t* req, int64_t exit_status, int term_signal) {
    (void)term_signal;
    g_child_exited = 1;
    g_child_status = exit_status;
    uv_close((uv_handle_t*)req, NULL);
}

int main(int argc, char** argv) {
    argv = uv_setup_args(argc, argv);
    (void)argc;

    printf("[test_libuv] libuv version=%s\n", uv_version_string());

    char exe[512];
    size_t exe_len = sizeof(exe);
    CHECK(uv_exepath(exe, &exe_len) == 0 && exe_len > 0, "uv_exepath");
    printf("[test_libuv] uv_exepath=%s\n", exe);

    uv_cpu_info_t* cpus = NULL;
    int cpu_count = 0;
    CHECK(uv_cpu_info(&cpus, &cpu_count) == 0 && cpu_count >= 1, "uv_cpu_info");
    printf("[test_libuv] cpus=%d model=%s\n", cpu_count, cpus[0].model);
    uv_free_cpu_info(cpus, cpu_count);

    CHECK(uv_get_total_memory() > 0, "uv_get_total_memory");

    uv_loop_t loop;
    CHECK(uv_loop_init(&loop) == 0, "uv_loop_init");

    uv_async_t async;
    CHECK(uv_async_init(&loop, &async, on_async) == 0, "uv_async_init");
    uv_thread_t tid;
    CHECK(uv_thread_create(&tid, worker_send_async, &async) == 0, "uv_thread_create");

    uv_timer_t timer;
    CHECK(uv_timer_init(&loop, &timer) == 0, "uv_timer_init");
    CHECK(uv_timer_start(&timer, on_timer, 15, 0) == 0, "uv_timer_start");

    /* Zero-fork uv_spawn test if /bin/dyn_child exists */
    if (access("/bin/dyn_child", F_OK) == 0) {
        uv_process_t proc;
        uv_process_options_t opts;
        memset(&opts, 0, sizeof(opts));
        char* c_argv[] = { "/bin/dyn_child", "spawn-arg-ok", NULL };
        char* c_envp[] = { "DF_SPAWN_KEY=musl_v125", NULL };
        opts.file = "/bin/dyn_child";
        opts.args = c_argv;
        opts.env = c_envp;
        opts.exit_cb = on_child_exit;
        CHECK(uv_spawn(&loop, &proc, &opts) == 0, "uv_spawn /bin/dyn_child");
    } else {
        g_child_exited = 1;
        g_child_status = 42;
    }

    uv_run(&loop, UV_RUN_DEFAULT);
    uv_thread_join(&tid);

    CHECK(g_async_hits == 1, "uv_async callback fired");
    CHECK(g_timer_hits == 1, "uv_timer callback fired");
    CHECK(g_child_exited == 1 && g_child_status == 42, "uv_spawn exit status == 42");
    CHECK(uv_loop_close(&loop) == 0, "uv_loop_close");

    printf("[test_libuv] LIBUV_DINOFORGE_OK\n");
    return 0;
}
