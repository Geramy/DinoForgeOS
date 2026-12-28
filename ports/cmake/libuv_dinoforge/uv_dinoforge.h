#pragma once
/*
 * uv_dinoforge.h — High-Performance DinoForgeOS Platform Backend for libuv (CMake + Ninja).
 *
 * Maps libuv primitives directly onto DinoForgeOS's zero-fork, capability-native kernel ABI:
 *  - uv_loop_t    -> df_epoll_create1 / df_epoll_ctl / df_epoll_wait / df_epoll_close
 *  - uv_async_t   -> df_eventfd (lock-free cross-thread wakeup of df_epoll_wait)
 *  - uv_pipe_t    -> PipeCreate (syscall 38) + 64 KiB page-aligned zero-copy ring buffer
 *  - uv_process_t -> TaskSpawnEx (syscall 27) / posix_spawn + TaskWait (syscall 14)
 *  - uv_timer_t   -> df_clock_gettime(DF_CLOCK_MONOTONIC) driving exact epoll timeouts
 *
 * Compiles cleanly in both:
 *  - Bare-metal DinoForgeOS ELF64 (strict C11, zero glibc)
 *  - Host verification mode (-DDF_HOST_TEST) linked with firefox_posix.c
 */
#include <stddef.h>
#include <stdint.h>
#include <dinoforge/firefox_posix.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- libuv-compatible Status & Error Codes --- */
enum uv_df_errno {
    UV_OK        = 0,
    UV_EPERM     = -1,
    UV_ENOENT    = -2,
    UV_ESRCH     = -3,
    UV_EINTR     = -4,
    UV_EIO       = -5,
    UV_EBADF     = -9,
    UV_ECHILD    = -10,
    UV_EAGAIN    = -11,
    UV_ENOMEM    = -12,
    UV_EACCES    = -13,
    UV_EBUSY     = -16,
    UV_EINVAL    = -22,
    UV_EMFILE    = -24,
    UV_EPIPE     = -32,
    UV_ENOSYS    = -38,
    UV_ECANCELED = -125,
    UV_EOF       = -4095
};

/* --- Loop Run Modes & Handle Capacities --- */
typedef enum {
    UV_RUN_DEFAULT = 0,
    UV_RUN_ONCE    = 1,
    UV_RUN_NOWAIT  = 2
} uv_run_mode;

typedef enum {
    UV_UNKNOWN_HANDLE = 0,
    UV_ASYNC          = 1,
    UV_PIPE           = 2,
    UV_PROCESS        = 3,
    UV_TIMER          = 4
} uv_handle_type;

#define UV_DF_MAX_ASYNCS    32
#define UV_DF_MAX_PIPES     64
#define UV_DF_MAX_PROCS     32
#define UV_DF_MAX_TIMERS    32
#define UV_DF_PIPE_RING_CAP 65536u

/* --- Forward Declarations --- */
typedef struct uv_loop_s    uv_loop_t;
typedef struct uv_handle_s  uv_handle_t;
typedef struct uv_async_s   uv_async_t;
typedef struct uv_pipe_s    uv_pipe_t;
typedef struct uv_process_s uv_process_t;
typedef struct uv_timer_s   uv_timer_t;
typedef struct uv_df_ring_s uv_df_pipe_ring_t;

/* --- I/O Buffer Descriptor --- */
typedef struct uv_buf_s {
    char*  base;
    size_t len;
} uv_buf_t;

static inline uv_buf_t uv_buf_init(char* base, unsigned int len) {
    uv_buf_t b;
    b.base = base;
    b.len  = (size_t)len;
    return b;
}

/* --- Callback Signatures --- */
typedef void (*uv_close_cb)(uv_handle_t* handle);
typedef void (*uv_async_cb)(uv_async_t* handle);
typedef void (*uv_timer_cb)(uv_timer_t* handle);
typedef void (*uv_alloc_cb)(uv_handle_t* handle, size_t suggested_size, uv_buf_t* buf);
typedef void (*uv_read_cb)(uv_pipe_t* stream, intptr_t nread, const uv_buf_t* buf);
typedef void (*uv_write_cb)(uv_pipe_t* stream, int status, void* req_data);
typedef void (*uv_exit_cb)(uv_process_t* process, int64_t exit_status, int term_signal);

/* --- Common Handle Header --- */
struct uv_handle_s {
    uv_loop_t*     loop;
    uv_handle_type type;
    void*          data;
    int            active;
    int            closing;
    int            closed;
    uv_close_cb    close_cb;
};

/* --- Async Handle (`df_eventfd` registered in `df_epoll`) --- */
struct uv_async_s {
    uv_handle_t       base;
    int               efd;
    volatile uint32_t pending;
    uv_async_cb       async_cb;
};

/* --- Zero-Copy Ring Pipe Handle (`PipeCreate` + 64 KiB page-aligned ring + `df_eventfd`) --- */
struct uv_pipe_s {
    uv_handle_t        base;
    int                ipc;
    int                is_writer;
    int                reading;
    int                os_fd;          /* Optional OS pipe fd or DinoForge capability handle */
    int                epoll_efd;      /* df_eventfd registered in loop->epoll_fd (reader side) */
    uv_df_pipe_ring_t* ring;           /* Shared 64 KiB page-aligned zero-copy ring buffer */
    uv_alloc_cb        alloc_cb;
    uv_read_cb         read_cb;
    uint64_t           zero_copy_bytes;
};

/* --- Process Stdio Configuration (`uv_spawn`) --- */
typedef enum {
    UV_IGNORE         = 0x00,
    UV_CREATE_PIPE    = 0x01,
    UV_INHERIT_FD     = 0x02,
    UV_READABLE_PIPE  = 0x10,
    UV_WRITABLE_PIPE  = 0x20
} uv_stdio_flags;

typedef struct uv_stdio_container_s {
    unsigned int flags;
    union {
        uv_pipe_t* stream;
        int        fd;
    } data;
} uv_stdio_container_t;

typedef struct uv_process_options_s {
    uv_exit_cb            exit_cb;
    const char*           file;
    char* const*          args;
    char* const*          env;
    const char*           cwd;
    unsigned int          flags;
    int                   stdio_count;
    uv_stdio_container_t* stdio;
} uv_process_options_t;

/* --- Zero-Fork Process Handle (`TaskSpawnEx` / `posix_spawn` + `TaskWait`) --- */
struct uv_process_s {
    uv_handle_t       base;
    int               pid;
    uv_exit_cb        exit_cb;
    volatile uint32_t exited;
    int64_t           exit_status;
    int               term_signal;
    int               reaped;
    int               stdout_os_fd;
    int               stderr_os_fd;
    uv_pipe_t*        stdout_pipe;
    uv_pipe_t*        stderr_pipe;
    void*             reaper_ctx;
};

/* --- Timer Handle (Monotonic Clock -> `df_epoll_wait` Timeout) --- */
struct uv_timer_s {
    uv_handle_t base;
    uint64_t    deadline_ms;
    uint64_t    repeat_ms;
    uv_timer_cb timer_cb;
};

/* --- Event Loop (`df_epoll_create1` / `df_epoll_ctl` / `df_epoll_wait`) --- */
struct uv_loop_s {
    int           epoll_fd;
    int           wake_efd;
    int           stop_flag;
    int           initialized;
    uint64_t      now_ms;
    void*         data;
    uv_async_t*   asyncs[UV_DF_MAX_ASYNCS];
    uv_pipe_t*    pipes[UV_DF_MAX_PIPES];
    uv_process_t* procs[UV_DF_MAX_PROCS];
    uv_timer_t*   timers[UV_DF_MAX_TIMERS];
};

/* --- Error Formatting --- */
const char* uv_strerror(int err);

/* --- Event Loop Lifecycle --- */
int      uv_loop_init(uv_loop_t* loop);
int      uv_loop_close(uv_loop_t* loop);
int      uv_run(uv_loop_t* loop, uv_run_mode mode);
void     uv_stop(uv_loop_t* loop);
int      uv_loop_alive(const uv_loop_t* loop);
int      uv_backend_fd(const uv_loop_t* loop);
uint64_t uv_now(const uv_loop_t* loop);
void     uv_update_time(uv_loop_t* loop);

/* --- Async Cross-Thread Wakeup (`df_eventfd` -> `df_epoll_wait`) --- */
int uv_async_init(uv_loop_t* loop, uv_async_t* async, uv_async_cb async_cb);
int uv_async_send(uv_async_t* async);
int uv_async_close(uv_async_t* async, uv_close_cb close_cb);

/* --- Monotonic Timers --- */
int uv_timer_init(uv_loop_t* loop, uv_timer_t* timer);
int uv_timer_start(uv_timer_t* timer, uv_timer_cb cb, uint64_t timeout_ms, uint64_t repeat_ms);
int uv_timer_stop(uv_timer_t* timer);
int uv_timer_close(uv_timer_t* timer, uv_close_cb close_cb);

/* --- Zero-Copy Ring Pipes (`PipeCreate` + `df_epoll`) --- */
int      uv_pipe_init(uv_loop_t* loop, uv_pipe_t* handle, int ipc);
int      uv_pipe_pair(uv_loop_t* loop, uv_pipe_t* reader, uv_pipe_t* writer);
int      uv_pipe_open(uv_pipe_t* handle, int fd);
int      uv_pipe_read_start(uv_pipe_t* handle, uv_alloc_cb alloc_cb, uv_read_cb read_cb);
int      uv_pipe_read_stop(uv_pipe_t* handle);
intptr_t uv_pipe_write(uv_pipe_t* handle, const void* data, size_t len, uv_write_cb cb, void* req_data);
int      uv_pipe_close(uv_pipe_t* handle, uv_close_cb close_cb);

/* Direct zero-copy ring buffer accessors (zero intermediate copies for Ninja/CMake IPC) */
int uv_pipe_zero_copy_acquire_write(uv_pipe_t* writer, void** out_ptr, size_t* out_avail);
int uv_pipe_zero_copy_commit_write(uv_pipe_t* writer, size_t written);
int uv_pipe_zero_copy_peek_read(uv_pipe_t* reader, const void** out_ptr, size_t* out_avail);
int uv_pipe_zero_copy_consume_read(uv_pipe_t* reader, size_t consumed);

/* --- Zero-Fork Process Launch & Wait (`TaskSpawnEx` / `posix_spawn` + `TaskWait`) --- */
int uv_spawn(uv_loop_t* loop, uv_process_t* handle, const uv_process_options_t* options);
int uv_process_kill(uv_process_t* handle, int signum);
int uv_process_close(uv_process_t* handle, uv_close_cb close_cb);
int uv_process_get_pid(const uv_process_t* handle);

#ifdef __cplusplus
}
#endif
