/*
 * uv_dinoforge.c — DinoForgeOS libuv Platform Backend for CMake + Ninja.
 *
 * Eliminates Linux fork() COW page-table storms and Windows CreateProcess overhead:
 *  - Event loop multiplexing: df_epoll_create1 / df_epoll_ctl / df_epoll_wait
 *  - Cross-thread async wakeups: df_eventfd
 *  - High-throughput IPC: 64 KiB page-aligned zero-copy ring buffer + PipeCreate (38)
 *  - Zero-fork process launch: TaskSpawnEx (27) / posix_spawn + TaskWait (14)
 */
#if defined(DF_HOST_TEST) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "uv_dinoforge.h"

#ifdef DF_HOST_TEST
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;
#else
#include <dinoforge/abi.h>

#ifndef DF_SPAWN_EX_DESC_DEFINED
#define DF_SPAWN_EX_DESC_DEFINED 1
typedef struct df_spawn_ex_desc {
    uint64_t path_ptr;
    uint64_t path_len;
    uint64_t argv_ptr;
    uint64_t argv_len;
    uint64_t envp_ptr;
    uint64_t envp_len;
    uint32_t stdin_h;
    uint32_t stdout_h;
    uint32_t stderr_h;
} df_spawn_ex_desc_t;
#endif
_Static_assert(sizeof(df_spawn_ex_desc_t) == 64, "df_spawn_ex_desc_t ABI size must be 64 bytes");
#endif

/* =========================================================================
 * Internal Epoll Tagging & Zero-Copy Ring Structure
 * ========================================================================= */
#define UV_EPOLL_TAG_WAKE  0x10000000ULL
#define UV_EPOLL_TAG_ASYNC 0x20000000ULL
#define UV_EPOLL_TAG_PIPE  0x30000000ULL
#define UV_EPOLL_TAG_MASK  0xF0000000ULL
#define UV_EPOLL_IDX_MASK  0x0FFFFFFFULL

struct uv_df_ring_s {
    df_pthread_mutex_t mtx;
    uint32_t           head;
    uint32_t           tail;
    uint32_t           count;
    uint32_t           capacity;
    int                writer_closed;
    int                reader_closed;
    int                refcount;
    int                read_efd;
    uint64_t           total_written;
    uint64_t           total_read;
    uint8_t            data[UV_DF_PIPE_RING_CAP];
};

static void uv_memzero(void* dst, size_t n) {
    uint8_t* p = (uint8_t*)dst;
    for (size_t i = 0; i < n; ++i) p[i] = 0u;
}

static void uv_memcpy(void* dst, const void* src, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

#ifndef DF_HOST_TEST
static size_t uv_strlen(const char* s) {
    size_t n = 0u;
    while (s && s[n] != '\0') ++n;
    return n;
}
#endif

static uint64_t uv_monotonic_ms(void) {
    df_timespec_t ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (df_clock_gettime(DF_CLOCK_MONOTONIC, &ts) != 0) {
        return 0ull;
    }
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000ll);
}

const char* uv_strerror(int err) {
    switch (err) {
        case UV_OK:        return "success";
        case UV_EPERM:     return "operation not permitted";
        case UV_ENOENT:    return "no such file or directory";
        case UV_ESRCH:     return "no such process";
        case UV_EINTR:     return "interrupted system call";
        case UV_EIO:       return "i/o error";
        case UV_EBADF:     return "bad file descriptor";
        case UV_ECHILD:    return "no child processes";
        case UV_EAGAIN:    return "resource temporarily unavailable";
        case UV_ENOMEM:    return "not enough memory";
        case UV_EACCES:    return "permission denied";
        case UV_EBUSY:     return "resource busy or locked";
        case UV_EINVAL:    return "invalid argument";
        case UV_EMFILE:    return "too many open files";
        case UV_EPIPE:     return "broken pipe";
        case UV_ENOSYS:    return "function not implemented";
        case UV_ECANCELED: return "operation canceled";
        case UV_EOF:       return "end of file";
        default:           return "unknown error";
    }
}

/* =========================================================================
 * Zero-Copy Ring Buffer Management (Page-Aligned VMO via `df_mmap`)
 * ========================================================================= */
static uv_df_pipe_ring_t* ring_alloc(int read_efd) {
    void* mem = df_mmap(
        (void*)0,
        sizeof(uv_df_pipe_ring_t),
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0
    );
    if (mem == MAP_FAILED || !mem) return (uv_df_pipe_ring_t*)0;
    uv_df_pipe_ring_t* r = (uv_df_pipe_ring_t*)mem;
    uv_memzero(r, sizeof(*r));
    (void)df_pthread_mutex_init(&r->mtx);
    r->capacity = UV_DF_PIPE_RING_CAP;
    r->refcount = 1;
    r->read_efd = read_efd;
    return r;
}

static void ring_retain(uv_df_pipe_ring_t* r) {
    if (!r) return;
    df_pthread_mutex_lock(&r->mtx);
    r->refcount++;
    df_pthread_mutex_unlock(&r->mtx);
}

static void ring_release(uv_df_pipe_ring_t* r) {
    if (!r) return;
    df_pthread_mutex_lock(&r->mtx);
    r->refcount--;
    int should_free = (r->refcount <= 0);
    df_pthread_mutex_unlock(&r->mtx);
    if (should_free) {
        (void)df_pthread_mutex_destroy(&r->mtx);
        (void)df_munmap(r, sizeof(uv_df_pipe_ring_t));
    }
}

static int ring_push_bytes(uv_df_pipe_ring_t* r, const uint8_t* src, size_t len) {
    if (!r || !src || len == 0u) return 0;
    df_pthread_mutex_lock(&r->mtx);
    if (r->reader_closed) {
        df_pthread_mutex_unlock(&r->mtx);
        return UV_EPIPE;
    }
    size_t free_space = (size_t)(r->capacity - r->count);
    if (free_space == 0u) {
        df_pthread_mutex_unlock(&r->mtx);
        return UV_EAGAIN;
    }
    size_t to_write = len < free_space ? len : free_space;
    size_t first = (size_t)(r->capacity - r->tail);
    if (first > to_write) first = to_write;
    uv_memcpy(&r->data[r->tail], src, first);
    size_t second = to_write - first;
    if (second > 0u) {
        uv_memcpy(&r->data[0], src + first, second);
    }
    r->tail = (r->tail + (uint32_t)to_write) % r->capacity;
    r->count += (uint32_t)to_write;
    r->total_written += (uint64_t)to_write;
    int efd = r->read_efd;
    df_pthread_mutex_unlock(&r->mtx);

    if (efd >= 0) {
        (void)df_eventfd_write(efd, 1ull);
    }
    return (int)to_write;
}

static void ring_mark_writer_closed(uv_df_pipe_ring_t* r) {
    if (!r) return;
    df_pthread_mutex_lock(&r->mtx);
    r->writer_closed = 1;
    int efd = r->read_efd;
    df_pthread_mutex_unlock(&r->mtx);
    if (efd >= 0) {
        (void)df_eventfd_write(efd, 1ull);
    }
}

/* =========================================================================
 * Event Loop Lifecycle (`df_epoll_create1` / `df_epoll_ctl` / `df_epoll_wait`)
 * ========================================================================= */
int uv_loop_init(uv_loop_t* loop) {
    if (!loop) return UV_EINVAL;
    uv_memzero(loop, sizeof(*loop));

    int epfd = df_epoll_create1(DF_EPOLL_CLOEXEC);
    if (epfd < 0) return epfd;

    int wake_efd = df_eventfd(0u, DF_EFD_NONBLOCK | DF_EFD_CLOEXEC);
    if (wake_efd < 0) {
        (void)df_epoll_close(epfd);
        return wake_efd;
    }

    df_epoll_event_t ev;
    uv_memzero(&ev, sizeof(ev));
    ev.events = DF_EPOLLIN;
    ev.data.u64 = UV_EPOLL_TAG_WAKE;
    int rc = df_epoll_ctl(epfd, DF_EPOLL_CTL_ADD, wake_efd, &ev);
    if (rc < 0) {
        (void)df_eventfd_close(wake_efd);
        (void)df_epoll_close(epfd);
        return rc;
    }

    loop->epoll_fd = epfd;
    loop->wake_efd = wake_efd;
    loop->stop_flag = 0;
    loop->initialized = 1;
    loop->now_ms = uv_monotonic_ms();
    return UV_OK;
}

int uv_loop_alive(const uv_loop_t* loop) {
    if (!loop || !loop->initialized) return 0;
    for (int i = 0; i < UV_DF_MAX_ASYNCS; ++i) {
        if (loop->asyncs[i] && loop->asyncs[i]->base.active && !loop->asyncs[i]->base.closed) {
            return 1;
        }
    }
    for (int i = 0; i < UV_DF_MAX_PIPES; ++i) {
        if (loop->pipes[i] && loop->pipes[i]->reading && !loop->pipes[i]->base.closed) {
            return 1;
        }
    }
    for (int i = 0; i < UV_DF_MAX_PROCS; ++i) {
        if (loop->procs[i] && loop->procs[i]->base.active && !loop->procs[i]->base.closed) {
            return 1;
        }
    }
    for (int i = 0; i < UV_DF_MAX_TIMERS; ++i) {
        if (loop->timers[i] && loop->timers[i]->base.active && !loop->timers[i]->base.closed) {
            return 1;
        }
    }
    return 0;
}

int uv_loop_close(uv_loop_t* loop) {
    if (!loop || !loop->initialized) return UV_EINVAL;
    if (uv_loop_alive(loop)) return UV_EBUSY;

    if (loop->wake_efd >= 0) {
        (void)df_epoll_ctl(loop->epoll_fd, DF_EPOLL_CTL_DEL, loop->wake_efd, (const df_epoll_event_t*)0);
        (void)df_eventfd_close(loop->wake_efd);
        loop->wake_efd = -1;
    }
    if (loop->epoll_fd >= 0) {
        (void)df_epoll_close(loop->epoll_fd);
        loop->epoll_fd = -1;
    }
    loop->initialized = 0;
    return UV_OK;
}

void uv_stop(uv_loop_t* loop) {
    if (!loop || !loop->initialized) return;
    __atomic_store_n(&loop->stop_flag, 1, __ATOMIC_RELEASE);
    if (loop->wake_efd >= 0) {
        (void)df_eventfd_write(loop->wake_efd, 1ull);
    }
}

int uv_backend_fd(const uv_loop_t* loop) {
    if (!loop || !loop->initialized) return UV_EINVAL;
    return loop->epoll_fd;
}

uint64_t uv_now(const uv_loop_t* loop) {
    if (!loop) return 0ull;
    return loop->now_ms;
}

void uv_update_time(uv_loop_t* loop) {
    if (!loop) return;
    loop->now_ms = uv_monotonic_ms();
}

/* =========================================================================
 * Async Handle (`df_eventfd` -> `df_epoll_wait`)
 * ========================================================================= */
int uv_async_init(uv_loop_t* loop, uv_async_t* async, uv_async_cb async_cb) {
    if (!loop || !loop->initialized || !async) return UV_EINVAL;
    uv_memzero(async, sizeof(*async));

    int slot = -1;
    for (int i = 0; i < UV_DF_MAX_ASYNCS; ++i) {
        if (!loop->asyncs[i]) {
            slot = i;
            break;
        }
    }
    if (slot < 0) return UV_ENOMEM;

    int efd = df_eventfd(0u, DF_EFD_NONBLOCK | DF_EFD_CLOEXEC);
    if (efd < 0) return efd;

    df_epoll_event_t ev;
    uv_memzero(&ev, sizeof(ev));
    ev.events = DF_EPOLLIN;
    ev.data.u64 = UV_EPOLL_TAG_ASYNC | (uint64_t)slot;
    int rc = df_epoll_ctl(loop->epoll_fd, DF_EPOLL_CTL_ADD, efd, &ev);
    if (rc < 0) {
        (void)df_eventfd_close(efd);
        return rc;
    }

    async->base.loop = loop;
    async->base.type = UV_ASYNC;
    async->base.active = 1;
    async->efd = efd;
    async->pending = 0u;
    async->async_cb = async_cb;
    loop->asyncs[slot] = async;
    return UV_OK;
}

int uv_async_send(uv_async_t* async) {
    if (!async || async->base.closed || async->efd < 0) return UV_EINVAL;
    if (__atomic_exchange_n(&async->pending, 1u, __ATOMIC_ACQ_REL) == 0u) {
        int rc = df_eventfd_write(async->efd, 1ull);
        if (rc < 0) return rc;
    }
    return UV_OK;
}

int uv_async_close(uv_async_t* async, uv_close_cb close_cb) {
    if (!async || !async->base.loop || async->base.closed) return UV_EINVAL;
    uv_loop_t* loop = async->base.loop;

    if (async->efd >= 0) {
        (void)df_epoll_ctl(loop->epoll_fd, DF_EPOLL_CTL_DEL, async->efd, (const df_epoll_event_t*)0);
        (void)df_eventfd_close(async->efd);
        async->efd = -1;
    }
    for (int i = 0; i < UV_DF_MAX_ASYNCS; ++i) {
        if (loop->asyncs[i] == async) {
            loop->asyncs[i] = (uv_async_t*)0;
            break;
        }
    }
    async->base.active = 0;
    async->base.closed = 1;
    async->base.close_cb = close_cb;
    if (close_cb) close_cb(&async->base);
    return UV_OK;
}

/* =========================================================================
 * Monotonic Timer Handle
 * ========================================================================= */
int uv_timer_init(uv_loop_t* loop, uv_timer_t* timer) {
    if (!loop || !loop->initialized || !timer) return UV_EINVAL;
    uv_memzero(timer, sizeof(*timer));

    int slot = -1;
    for (int i = 0; i < UV_DF_MAX_TIMERS; ++i) {
        if (!loop->timers[i]) {
            slot = i;
            break;
        }
    }
    if (slot < 0) return UV_ENOMEM;

    timer->base.loop = loop;
    timer->base.type = UV_TIMER;
    loop->timers[slot] = timer;
    return UV_OK;
}

int uv_timer_start(uv_timer_t* timer, uv_timer_cb cb, uint64_t timeout_ms, uint64_t repeat_ms) {
    if (!timer || !timer->base.loop || timer->base.closed || !cb) return UV_EINVAL;
    uv_update_time(timer->base.loop);
    timer->timer_cb = cb;
    timer->repeat_ms = repeat_ms;
    timer->deadline_ms = timer->base.loop->now_ms + timeout_ms;
    timer->base.active = 1;
    return UV_OK;
}

int uv_timer_stop(uv_timer_t* timer) {
    if (!timer || timer->base.closed) return UV_EINVAL;
    timer->base.active = 0;
    return UV_OK;
}

int uv_timer_close(uv_timer_t* timer, uv_close_cb close_cb) {
    if (!timer || !timer->base.loop || timer->base.closed) return UV_EINVAL;
    uv_loop_t* loop = timer->base.loop;
    timer->base.active = 0;
    timer->base.closed = 1;
    for (int i = 0; i < UV_DF_MAX_TIMERS; ++i) {
        if (loop->timers[i] == timer) {
            loop->timers[i] = (uv_timer_t*)0;
            break;
        }
    }
    if (close_cb) close_cb(&timer->base);
    return UV_OK;
}

/* =========================================================================
 * Zero-Copy Ring Pipe Handle (`PipeCreate` + 64 KiB Ring + `df_eventfd`)
 * ========================================================================= */
static int loop_register_pipe(uv_loop_t* loop, uv_pipe_t* pipe) {
    for (int i = 0; i < UV_DF_MAX_PIPES; ++i) {
        if (loop->pipes[i] == pipe) return i;
    }
    for (int i = 0; i < UV_DF_MAX_PIPES; ++i) {
        if (!loop->pipes[i]) {
            loop->pipes[i] = pipe;
            return i;
        }
    }
    return UV_ENOMEM;
}

static int pipe_ensure_epoll_efd(uv_pipe_t* pipe) {
    if (!pipe || !pipe->base.loop) return UV_EINVAL;
    if (pipe->epoll_efd >= 0) return UV_OK;

    int slot = loop_register_pipe(pipe->base.loop, pipe);
    if (slot < 0) return slot;

    int efd = df_eventfd(0u, DF_EFD_NONBLOCK | DF_EFD_CLOEXEC);
    if (efd < 0) return efd;

    df_epoll_event_t ev;
    uv_memzero(&ev, sizeof(ev));
    ev.events = DF_EPOLLIN;
    ev.data.u64 = UV_EPOLL_TAG_PIPE | (uint64_t)slot;
    int rc = df_epoll_ctl(pipe->base.loop->epoll_fd, DF_EPOLL_CTL_ADD, efd, &ev);
    if (rc < 0) {
        (void)df_eventfd_close(efd);
        return rc;
    }
    pipe->epoll_efd = efd;
    if (pipe->ring) {
        df_pthread_mutex_lock(&pipe->ring->mtx);
        pipe->ring->read_efd = efd;
        int has_pending = (pipe->ring->count > 0u || pipe->ring->writer_closed);
        df_pthread_mutex_unlock(&pipe->ring->mtx);
        if (has_pending) {
            (void)df_eventfd_write(efd, 1ull);
        }
    }
    return UV_OK;
}

int uv_pipe_init(uv_loop_t* loop, uv_pipe_t* handle, int ipc) {
    if (!loop || !loop->initialized || !handle) return UV_EINVAL;
    uv_memzero(handle, sizeof(*handle));
    handle->base.loop = loop;
    handle->base.type = UV_PIPE;
    handle->ipc = ipc ? 1 : 0;
    handle->os_fd = -1;
    handle->epoll_efd = -1;
    if (loop_register_pipe(loop, handle) < 0) return UV_ENOMEM;
    return UV_OK;
}

int uv_pipe_pair(uv_loop_t* loop, uv_pipe_t* reader, uv_pipe_t* writer) {
    if (!loop || !loop->initialized || !reader || !writer || reader == writer) {
        return UV_EINVAL;
    }
    int rc = uv_pipe_init(loop, reader, 0);
    if (rc < 0) return rc;
    rc = uv_pipe_init(loop, writer, 0);
    if (rc < 0) return rc;

    rc = pipe_ensure_epoll_efd(reader);
    if (rc < 0) return rc;

    uv_df_pipe_ring_t* ring = ring_alloc(reader->epoll_efd);
    if (!ring) return UV_ENOMEM;
    ring_retain(ring); /* refcount = 2 (reader + writer) */

    reader->ring = ring;
    reader->is_writer = 0;
    writer->ring = ring;
    writer->is_writer = 1;
    return UV_OK;
}

int uv_pipe_open(uv_pipe_t* handle, int fd) {
    if (!handle || !handle->base.loop || handle->base.closed || fd < 0) {
        return UV_EINVAL;
    }
    handle->os_fd = fd;
    if (!handle->ring) {
        int rc = pipe_ensure_epoll_efd(handle);
        if (rc < 0) return rc;
        handle->ring = ring_alloc(handle->epoll_efd);
        if (!handle->ring) return UV_ENOMEM;
    }
    return UV_OK;
}

int uv_pipe_read_start(uv_pipe_t* handle, uv_alloc_cb alloc_cb, uv_read_cb read_cb) {
    if (!handle || !handle->base.loop || handle->base.closed || !read_cb) {
        return UV_EINVAL;
    }
    int rc = pipe_ensure_epoll_efd(handle);
    if (rc < 0) return rc;

    if (!handle->ring) {
        handle->ring = ring_alloc(handle->epoll_efd);
        if (!handle->ring) return UV_ENOMEM;
    }
    handle->alloc_cb = alloc_cb;
    handle->read_cb = read_cb;
    handle->reading = 1;
    handle->base.active = 1;

    df_pthread_mutex_lock(&handle->ring->mtx);
    int ready = (handle->ring->count > 0u || handle->ring->writer_closed);
    df_pthread_mutex_unlock(&handle->ring->mtx);
    if (ready && handle->epoll_efd >= 0) {
        (void)df_eventfd_write(handle->epoll_efd, 1ull);
    }
    return UV_OK;
}

int uv_pipe_read_stop(uv_pipe_t* handle) {
    if (!handle || handle->base.closed) return UV_EINVAL;
    handle->reading = 0;
    handle->base.active = 0;
    return UV_OK;
}

intptr_t uv_pipe_write(
    uv_pipe_t* handle,
    const void* data,
    size_t len,
    uv_write_cb cb,
    void* req_data
) {
    if (!handle || handle->base.closed || (!data && len > 0u)) return UV_EINVAL;
    if (len == 0u) {
        if (cb) cb(handle, UV_OK, req_data);
        return 0;
    }
    if (!handle->ring) {
        if (cb) cb(handle, UV_EBADF, req_data);
        return UV_EBADF;
    }

    int written = ring_push_bytes(handle->ring, (const uint8_t*)data, len);
    if (written < 0) {
        if (cb) cb(handle, written, req_data);
        return (intptr_t)written;
    }
    handle->zero_copy_bytes += (uint64_t)written;
    if (cb) cb(handle, UV_OK, req_data);
    return (intptr_t)written;
}

int uv_pipe_zero_copy_acquire_write(uv_pipe_t* writer, void** out_ptr, size_t* out_avail) {
    if (!writer || !writer->ring || !out_ptr || !out_avail || writer->base.closed) {
        return UV_EINVAL;
    }
    uv_df_pipe_ring_t* r = writer->ring;
    df_pthread_mutex_lock(&r->mtx);
    if (r->reader_closed) {
        df_pthread_mutex_unlock(&r->mtx);
        return UV_EPIPE;
    }
    uint32_t free_total = r->capacity - r->count;
    uint32_t contig = r->capacity - r->tail;
    if (contig > free_total) contig = free_total;
    *out_ptr = (void*)&r->data[r->tail];
    *out_avail = (size_t)contig;
    df_pthread_mutex_unlock(&r->mtx);
    return UV_OK;
}

int uv_pipe_zero_copy_commit_write(uv_pipe_t* writer, size_t written) {
    if (!writer || !writer->ring || writer->base.closed) return UV_EINVAL;
    uv_df_pipe_ring_t* r = writer->ring;
    df_pthread_mutex_lock(&r->mtx);
    uint32_t free_total = r->capacity - r->count;
    uint32_t contig = r->capacity - r->tail;
    if (contig > free_total) contig = free_total;
    if (written > (size_t)contig) {
        df_pthread_mutex_unlock(&r->mtx);
        return UV_EINVAL;
    }
    r->tail = (r->tail + (uint32_t)written) % r->capacity;
    r->count += (uint32_t)written;
    r->total_written += (uint64_t)written;
    int efd = r->read_efd;
    df_pthread_mutex_unlock(&r->mtx);

    writer->zero_copy_bytes += (uint64_t)written;
    if (written > 0u && efd >= 0) {
        (void)df_eventfd_write(efd, 1ull);
    }
    return UV_OK;
}

int uv_pipe_zero_copy_peek_read(uv_pipe_t* reader, const void** out_ptr, size_t* out_avail) {
    if (!reader || !reader->ring || !out_ptr || !out_avail || reader->base.closed) {
        return UV_EINVAL;
    }
    uv_df_pipe_ring_t* r = reader->ring;
    df_pthread_mutex_lock(&r->mtx);
    uint32_t contig = r->capacity - r->head;
    if (contig > r->count) contig = r->count;
    *out_ptr = (const void*)&r->data[r->head];
    *out_avail = (size_t)contig;
    df_pthread_mutex_unlock(&r->mtx);
    return UV_OK;
}

int uv_pipe_zero_copy_consume_read(uv_pipe_t* reader, size_t consumed) {
    if (!reader || !reader->ring || reader->base.closed) return UV_EINVAL;
    uv_df_pipe_ring_t* r = reader->ring;
    df_pthread_mutex_lock(&r->mtx);
    if (consumed > (size_t)r->count) {
        df_pthread_mutex_unlock(&r->mtx);
        return UV_EINVAL;
    }
    r->head = (r->head + (uint32_t)consumed) % r->capacity;
    r->count -= (uint32_t)consumed;
    r->total_read += (uint64_t)consumed;
    df_pthread_mutex_unlock(&r->mtx);

    reader->zero_copy_bytes += (uint64_t)consumed;
    return UV_OK;
}

int uv_pipe_close(uv_pipe_t* handle, uv_close_cb close_cb) {
    if (!handle || !handle->base.loop || handle->base.closed) return UV_EINVAL;
    uv_loop_t* loop = handle->base.loop;

    if (handle->ring) {
        if (handle->is_writer) {
            ring_mark_writer_closed(handle->ring);
        } else {
            df_pthread_mutex_lock(&handle->ring->mtx);
            handle->ring->reader_closed = 1;
            if (handle->ring->read_efd == handle->epoll_efd) {
                handle->ring->read_efd = -1;
            }
            df_pthread_mutex_unlock(&handle->ring->mtx);
        }
        ring_release(handle->ring);
        handle->ring = (uv_df_pipe_ring_t*)0;
    }

    if (handle->epoll_efd >= 0) {
        (void)df_epoll_ctl(loop->epoll_fd, DF_EPOLL_CTL_DEL, handle->epoll_efd, (const df_epoll_event_t*)0);
        (void)df_eventfd_close(handle->epoll_efd);
        handle->epoll_efd = -1;
    }

#ifdef DF_HOST_TEST
    if (handle->os_fd >= 0) {
        (void)close(handle->os_fd);
        handle->os_fd = -1;
    }
#else
    if (handle->os_fd >= 0) {
        (void)df_syscall6(DF_SYS_FS_CLOSE, (uint64_t)(uint32_t)handle->os_fd, 0, 0, 0, 0, 0);
        handle->os_fd = -1;
    }
#endif

    for (int i = 0; i < UV_DF_MAX_PIPES; ++i) {
        if (loop->pipes[i] == handle) {
            loop->pipes[i] = (uv_pipe_t*)0;
            break;
        }
    }

    handle->reading = 0;
    handle->base.active = 0;
    handle->base.closed = 1;
    if (close_cb) close_cb(&handle->base);
    return UV_OK;
}

static void dispatch_pipe_read(uv_pipe_t* pipe) {
    if (!pipe || !pipe->reading || !pipe->read_cb || !pipe->ring || pipe->base.closed) {
        return;
    }
    uv_df_pipe_ring_t* r = pipe->ring;

    for (;;) {
        if (!pipe->reading || pipe->base.closed) break;

        df_pthread_mutex_lock(&r->mtx);
        uint32_t avail = r->count;
        uint32_t head = r->head;
        uint32_t contig = r->capacity - head;
        if (contig > avail) contig = avail;
        int eof = (avail == 0u && r->writer_closed);
        df_pthread_mutex_unlock(&r->mtx);

        if (contig > 0u) {
            if (pipe->alloc_cb) {
                uv_buf_t dst = uv_buf_init((char*)0, 0u);
                pipe->alloc_cb(&pipe->base, (size_t)contig, &dst);
                if (!dst.base || dst.len == 0u) {
                    pipe->read_cb(pipe, UV_ENOMEM, &dst);
                    break;
                }
                size_t to_copy = dst.len < (size_t)contig ? dst.len : (size_t)contig;
                df_pthread_mutex_lock(&r->mtx);
                uv_memcpy(dst.base, &r->data[r->head], to_copy);
                r->head = (r->head + (uint32_t)to_copy) % r->capacity;
                r->count -= (uint32_t)to_copy;
                r->total_read += (uint64_t)to_copy;
                df_pthread_mutex_unlock(&r->mtx);
                pipe->zero_copy_bytes += (uint64_t)to_copy;
                pipe->read_cb(pipe, (intptr_t)to_copy, &dst);
            } else {
                /* True zero-copy delivery: pass direct ring slice pointer to read_cb. */
                uv_buf_t slice = uv_buf_init((char*)&r->data[head], contig);
                pipe->read_cb(pipe, (intptr_t)contig, &slice);
                df_pthread_mutex_lock(&r->mtx);
                r->head = (r->head + contig) % r->capacity;
                r->count -= contig;
                r->total_read += (uint64_t)contig;
                df_pthread_mutex_unlock(&r->mtx);
                pipe->zero_copy_bytes += (uint64_t)contig;
            }
            continue;
        }

        if (eof) {
            uv_buf_t empty = uv_buf_init((char*)0, 0u);
            pipe->reading = 0;
            pipe->base.active = 0;
            pipe->read_cb(pipe, UV_EOF, &empty);
        }
        break;
    }
}

/* =========================================================================
 * Zero-Fork Process Spawning (`TaskSpawnEx` / `posix_spawn` + `TaskWait`)
 * ========================================================================= */
#ifdef DF_HOST_TEST
typedef struct uv_host_reaper_ctx {
    uv_process_t* proc;
    uv_loop_t*    loop;
    int           stdout_fd;
    int           stderr_fd;
    uv_df_pipe_ring_t* stdout_ring;
    uv_df_pipe_ring_t* stderr_ring;
    pthread_t     thread;
    int           started;
} uv_host_reaper_ctx_t;

static void pump_os_fd_to_ring(int fd, uv_df_pipe_ring_t* ring) {
    if (fd < 0) return;
    uint8_t chunk[4096];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n > 0) {
            size_t off = 0u;
            while (off < (size_t)n && ring) {
                int w = ring_push_bytes(ring, chunk + off, (size_t)n - off);
                if (w > 0) {
                    off += (size_t)w;
                } else if (w == UV_EAGAIN) {
                    df_timespec_t ts;
                    ts.tv_sec = 0;
                    ts.tv_nsec = 200000ll;
                    (void)df_nanosleep(&ts, (df_timespec_t*)0);
                } else {
                    break;
                }
            }
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    (void)close(fd);
    if (ring) {
        ring_mark_writer_closed(ring);
        ring_release(ring);
    }
}

static void* host_process_reaper_thread(void* arg) {
    uv_host_reaper_ctx_t* ctx = (uv_host_reaper_ctx_t*)arg;
    uv_process_t* proc = ctx->proc;

    if (ctx->stdout_fd >= 0) {
        pump_os_fd_to_ring(ctx->stdout_fd, ctx->stdout_ring);
        ctx->stdout_fd = -1;
        ctx->stdout_ring = (uv_df_pipe_ring_t*)0;
    }
    if (ctx->stderr_fd >= 0) {
        pump_os_fd_to_ring(ctx->stderr_fd, ctx->stderr_ring);
        ctx->stderr_fd = -1;
        ctx->stderr_ring = (uv_df_pipe_ring_t*)0;
    }

    int wstatus = 0;
    pid_t wr;
    do {
        wr = waitpid((pid_t)proc->pid, &wstatus, 0);
    } while (wr < 0 && errno == EINTR);

    int64_t code = 0;
    int sig = 0;
    if (wr > 0) {
        if (WIFEXITED(wstatus)) {
            code = (int64_t)WEXITSTATUS(wstatus);
        } else if (WIFSIGNALED(wstatus)) {
            sig = WTERMSIG(wstatus);
            code = 128 + sig;
        }
    } else {
        code = -1;
    }

    proc->exit_status = code;
    proc->term_signal = sig;
    __atomic_store_n(&proc->exited, 1u, __ATOMIC_RELEASE);

    if (ctx->loop && ctx->loop->wake_efd >= 0) {
        (void)df_eventfd_write(ctx->loop->wake_efd, 1ull);
    }
    return (void*)0;
}
#endif

static int attach_child_pipe_target(uv_loop_t* loop, uv_pipe_t* stream) {
    if (!stream) return UV_EINVAL;
    if (!stream->base.loop) {
        int rc = uv_pipe_init(loop, stream, 0);
        if (rc < 0) return rc;
    }
    int rc = pipe_ensure_epoll_efd(stream);
    if (rc < 0) return rc;
    if (!stream->ring) {
        stream->ring = ring_alloc(stream->epoll_efd);
        if (!stream->ring) return UV_ENOMEM;
    }
    stream->is_writer = 0;
    return UV_OK;
}

int uv_spawn(uv_loop_t* loop, uv_process_t* handle, const uv_process_options_t* options) {
    if (!loop || !loop->initialized || !handle || !options || !options->file || !options->file[0]) {
        return UV_EINVAL;
    }
    uv_memzero(handle, sizeof(*handle));

    int slot = -1;
    for (int i = 0; i < UV_DF_MAX_PROCS; ++i) {
        if (!loop->procs[i]) {
            slot = i;
            break;
        }
    }
    if (slot < 0) return UV_ENOMEM;

    handle->base.loop = loop;
    handle->base.type = UV_PROCESS;
    handle->exit_cb = options->exit_cb;
    handle->stdout_os_fd = -1;
    handle->stderr_os_fd = -1;

#ifdef DF_HOST_TEST
    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0) return UV_ENOMEM;

    int out_fds[2] = { -1, -1 };
    int err_fds[2] = { -1, -1 };

    if (options->stdio && options->stdio_count > 0) {
        for (int i = 0; i < options->stdio_count && i < 3; ++i) {
            const uv_stdio_container_t* sc = &options->stdio[i];
            if ((sc->flags & UV_CREATE_PIPE) && sc->data.stream && (i == 1 || i == 2)) {
                int rc = attach_child_pipe_target(loop, sc->data.stream);
                if (rc < 0) {
                    posix_spawn_file_actions_destroy(&fa);
                    if (out_fds[0] >= 0) { (void)close(out_fds[0]); (void)close(out_fds[1]); }
                    if (err_fds[0] >= 0) { (void)close(err_fds[0]); (void)close(err_fds[1]); }
                    return rc;
                }
                int* pair = (i == 1) ? out_fds : err_fds;
                if (pipe(pair) != 0) {
                    posix_spawn_file_actions_destroy(&fa);
                    if (out_fds[0] >= 0) { (void)close(out_fds[0]); (void)close(out_fds[1]); }
                    if (err_fds[0] >= 0) { (void)close(err_fds[0]); (void)close(err_fds[1]); }
                    return UV_EMFILE;
                }
                (void)posix_spawn_file_actions_addclose(&fa, pair[0]);
                (void)posix_spawn_file_actions_adddup2(&fa, pair[1], i);
                (void)posix_spawn_file_actions_addclose(&fa, pair[1]);
                if (i == 1) handle->stdout_pipe = sc->data.stream;
                if (i == 2) handle->stderr_pipe = sc->data.stream;
            } else if (sc->flags == UV_IGNORE) {
                (void)posix_spawn_file_actions_addopen(
                    &fa, i, "/dev/null", (i == 0) ? O_RDONLY : O_WRONLY, 0
                );
            }
        }
    }

    char* default_argv[2];
    default_argv[0] = (char*)options->file;
    default_argv[1] = (char*)0;
    char* const* spawn_argv = options->args ? options->args : default_argv;
    char* const* spawn_envp = options->env ? options->env : environ;

    pid_t child_pid = -1;
    int sp_rc = posix_spawn(&child_pid, options->file, &fa, (const posix_spawnattr_t*)0, spawn_argv, spawn_envp);
    posix_spawn_file_actions_destroy(&fa);

    if (out_fds[1] >= 0) (void)close(out_fds[1]);
    if (err_fds[1] >= 0) (void)close(err_fds[1]);

    if (sp_rc != 0) {
        if (out_fds[0] >= 0) (void)close(out_fds[0]);
        if (err_fds[0] >= 0) (void)close(err_fds[0]);
        return (sp_rc == ENOENT) ? UV_ENOENT : -sp_rc;
    }

    uv_host_reaper_ctx_t* rctx = (uv_host_reaper_ctx_t*)calloc(1u, sizeof(uv_host_reaper_ctx_t));
    if (!rctx) {
        if (out_fds[0] >= 0) (void)close(out_fds[0]);
        if (err_fds[0] >= 0) (void)close(err_fds[0]);
        (void)kill(child_pid, SIGKILL);
        (void)waitpid(child_pid, (int*)0, 0);
        return UV_ENOMEM;
    }

    handle->pid = (int)child_pid;
    handle->base.active = 1;
    handle->reaper_ctx = rctx;
    rctx->proc = handle;
    rctx->loop = loop;
    rctx->stdout_fd = out_fds[0];
    rctx->stderr_fd = err_fds[0];
    if (handle->stdout_pipe && handle->stdout_pipe->ring) {
        ring_retain(handle->stdout_pipe->ring);
        rctx->stdout_ring = handle->stdout_pipe->ring;
    }
    if (handle->stderr_pipe && handle->stderr_pipe->ring) {
        ring_retain(handle->stderr_pipe->ring);
        rctx->stderr_ring = handle->stderr_pipe->ring;
    }

    if (pthread_create(&rctx->thread, (const pthread_attr_t*)0, host_process_reaper_thread, rctx) != 0) {
        if (rctx->stdout_fd >= 0) (void)close(rctx->stdout_fd);
        if (rctx->stderr_fd >= 0) (void)close(rctx->stderr_fd);
        if (rctx->stdout_ring) ring_release(rctx->stdout_ring);
        if (rctx->stderr_ring) ring_release(rctx->stderr_ring);
        free(rctx);
        handle->reaper_ctx = (void*)0;
        (void)kill(child_pid, SIGKILL);
        (void)waitpid(child_pid, (int*)0, 0);
        return UV_ENOMEM;
    }
    rctx->started = 1;
    loop->procs[slot] = handle;
    return UV_OK;
#else
    /* Native DinoForgeOS zero-fork TaskSpawnEx (syscall 27) + PipeCreate (syscall 38). */
    uint32_t stdio_h[3] = { 0u, 0u, 0u };
    uint32_t created_write_caps[3] = { 0u, 0u, 0u };
    int created_count = 0;

    if (options->stdio && options->stdio_count > 0) {
        for (int i = 0; i < options->stdio_count && i < 3; ++i) {
            const uv_stdio_container_t* sc = &options->stdio[i];
            if ((sc->flags & UV_CREATE_PIPE) && sc->data.stream && (i == 1 || i == 2)) {
                int rc = attach_child_pipe_target(loop, sc->data.stream);
                if (rc < 0) return rc;
                uint32_t pair[2] = { 0u, 0u };
                df_ssize_t pr = df_syscall6(
                    DF_SYS_PIPE_CREATE, (uint64_t)(uintptr_t)pair, 0, 0, 0, 0, 0
                );
                if (pr < 0) return (int)pr;
                stdio_h[i] = pair[1];
                created_write_caps[created_count++] = pair[1];
                if (i == 1) {
                    handle->stdout_os_fd = (int)pair[0];
                    handle->stdout_pipe = sc->data.stream;
                } else {
                    handle->stderr_os_fd = (int)pair[0];
                    handle->stderr_pipe = sc->data.stream;
                }
            } else if (sc->flags == UV_IGNORE) {
                stdio_h[i] = 0xFFFFFFFFu;
            }
        }
    }

    char argv_buf[256];
    size_t argv_len = 0u;
    if (options->args) {
        for (size_t i = 0u; options->args[i] != (char*)0; ++i) {
            size_t alen = uv_strlen(options->args[i]);
            if (argv_len > 0u && argv_len < sizeof(argv_buf)) {
                argv_buf[argv_len++] = ' ';
            }
            if (argv_len + alen > sizeof(argv_buf)) {
                alen = sizeof(argv_buf) - argv_len;
            }
            if (alen > 0u) {
                uv_memcpy(&argv_buf[argv_len], options->args[i], alen);
                argv_len += alen;
            }
        }
    }

    char envp_buf[512];
    size_t envp_len = 0u;
    if (options->env) {
        for (size_t i = 0u; options->env[i] != (char*)0; ++i) {
            size_t elen = uv_strlen(options->env[i]);
            if (envp_len + elen + 1u > sizeof(envp_buf)) break;
            uv_memcpy(&envp_buf[envp_len], options->env[i], elen);
            envp_len += elen;
            envp_buf[envp_len++] = '\0';
        }
    }

    df_spawn_ex_desc_t desc;
    uv_memzero(&desc, sizeof(desc));
    desc.path_ptr = (uint64_t)(uintptr_t)options->file;
    desc.path_len = (uint64_t)uv_strlen(options->file);
    desc.argv_ptr = argv_len ? (uint64_t)(uintptr_t)argv_buf : 0ull;
    desc.argv_len = (uint64_t)argv_len;
    desc.envp_ptr = envp_len ? (uint64_t)(uintptr_t)envp_buf : 0ull;
    desc.envp_len = (uint64_t)envp_len;
    desc.stdin_h  = stdio_h[0];
    desc.stdout_h = stdio_h[1];
    desc.stderr_h = stdio_h[2];

    df_ssize_t pid = df_syscall6(
        DF_SYS_TASK_SPAWN_EX, (uint64_t)(uintptr_t)&desc, 0, 0, 0, 0, 0
    );

    for (int i = 0; i < created_count; ++i) {
        (void)df_syscall6(DF_SYS_FS_CLOSE, created_write_caps[i], 0, 0, 0, 0, 0);
    }

    if (pid < 0) {
        if (handle->stdout_os_fd >= 0) {
            (void)df_syscall6(DF_SYS_FS_CLOSE, (uint64_t)(uint32_t)handle->stdout_os_fd, 0, 0, 0, 0, 0);
            handle->stdout_os_fd = -1;
        }
        if (handle->stderr_os_fd >= 0) {
            (void)df_syscall6(DF_SYS_FS_CLOSE, (uint64_t)(uint32_t)handle->stderr_os_fd, 0, 0, 0, 0, 0);
            handle->stderr_os_fd = -1;
        }
        return (int)pid;
    }

    handle->pid = (int)pid;
    handle->base.active = 1;
    loop->procs[slot] = handle;
    return UV_OK;
#endif
}

int uv_process_kill(uv_process_t* handle, int signum) {
    if (!handle || handle->pid <= 0 || handle->base.closed) return UV_EINVAL;
#ifdef DF_HOST_TEST
    if (kill((pid_t)handle->pid, signum) != 0) {
        return (errno == ESRCH) ? UV_ESRCH : UV_EPERM;
    }
    return UV_OK;
#else
    (void)signum;
    return UV_ENOSYS;
#endif
}

int uv_process_get_pid(const uv_process_t* handle) {
    if (!handle) return 0;
    return handle->pid;
}

static void finish_reaped_process(uv_process_t* proc) {
#ifdef DF_HOST_TEST
    if (proc->reaper_ctx) {
        uv_host_reaper_ctx_t* rctx = (uv_host_reaper_ctx_t*)proc->reaper_ctx;
        if (rctx->started) {
            (void)pthread_join(rctx->thread, (void**)0);
            rctx->started = 0;
        }
        free(rctx);
        proc->reaper_ctx = (void*)0;
    }
#else
    if (proc->stdout_os_fd >= 0) {
        (void)df_syscall6(DF_SYS_FS_CLOSE, (uint64_t)(uint32_t)proc->stdout_os_fd, 0, 0, 0, 0, 0);
        proc->stdout_os_fd = -1;
    }
    if (proc->stderr_os_fd >= 0) {
        (void)df_syscall6(DF_SYS_FS_CLOSE, (uint64_t)(uint32_t)proc->stderr_os_fd, 0, 0, 0, 0, 0);
        proc->stderr_os_fd = -1;
    }
#endif
}

int uv_process_close(uv_process_t* handle, uv_close_cb close_cb) {
    if (!handle || !handle->base.loop || handle->base.closed) return UV_EINVAL;
    uv_loop_t* loop = handle->base.loop;

    finish_reaped_process(handle);
    for (int i = 0; i < UV_DF_MAX_PROCS; ++i) {
        if (loop->procs[i] == handle) {
            loop->procs[i] = (uv_process_t*)0;
            break;
        }
    }
    handle->base.active = 0;
    handle->base.closed = 1;
    if (close_cb) close_cb(&handle->base);
    return UV_OK;
}

static int reap_ready_processes(uv_loop_t* loop) {
    int reaped_any = 0;
    for (int i = 0; i < UV_DF_MAX_PROCS; ++i) {
        uv_process_t* proc = loop->procs[i];
        if (!proc || !proc->base.active || proc->reaped || proc->base.closed) continue;

#ifndef DF_HOST_TEST
        /* Pump native kernel pipe capabilities into uv_pipe_t zero-copy rings. */
        if (proc->stdout_os_fd >= 0 && proc->stdout_pipe && proc->stdout_pipe->ring) {
            uint8_t kbuf[1024];
            df_ssize_t n = df_syscall6(
                DF_SYS_FS_READ,
                (uint64_t)(uint32_t)proc->stdout_os_fd,
                (uint64_t)(uintptr_t)kbuf,
                sizeof(kbuf),
                0, 0, 0
            );
            if (n > 0) (void)ring_push_bytes(proc->stdout_pipe->ring, kbuf, (size_t)n);
        }
        if (proc->stderr_os_fd >= 0 && proc->stderr_pipe && proc->stderr_pipe->ring) {
            uint8_t kbuf[1024];
            df_ssize_t n = df_syscall6(
                DF_SYS_FS_READ,
                (uint64_t)(uint32_t)proc->stderr_os_fd,
                (uint64_t)(uintptr_t)kbuf,
                sizeof(kbuf),
                0, 0, 0
            );
            if (n > 0) (void)ring_push_bytes(proc->stderr_pipe->ring, kbuf, (size_t)n);
        }

        df_ssize_t wr = df_syscall6(
            DF_SYS_TASK_WAIT, (uint64_t)(uint32_t)proc->pid, 1ull /* WNOHANG */, 0, 0, 0, 0
        );
        if (wr >= 0) {
            proc->exit_status = (int64_t)wr;
            proc->term_signal = 0;
            __atomic_store_n(&proc->exited, 1u, __ATOMIC_RELEASE);
            if (proc->stdout_pipe && proc->stdout_pipe->ring) {
                ring_mark_writer_closed(proc->stdout_pipe->ring);
            }
            if (proc->stderr_pipe && proc->stderr_pipe->ring) {
                ring_mark_writer_closed(proc->stderr_pipe->ring);
            }
        }
#endif

        if (__atomic_load_n(&proc->exited, __ATOMIC_ACQUIRE) != 0u) {
            finish_reaped_process(proc);
            proc->reaped = 1;
            proc->base.active = 0;
            reaped_any = 1;
            if (proc->exit_cb) {
                proc->exit_cb(proc, proc->exit_status, proc->term_signal);
            }
        }
    }
    return reaped_any;
}

/* =========================================================================
 * Event Loop Pump (`uv_run` -> `df_epoll_wait`)
 * ========================================================================= */
static int run_due_timers(uv_loop_t* loop) {
    int ran = 0;
    for (int i = 0; i < UV_DF_MAX_TIMERS; ++i) {
        uv_timer_t* t = loop->timers[i];
        if (!t || !t->base.active || t->base.closed) continue;
        if (loop->now_ms >= t->deadline_ms) {
            if (t->repeat_ms > 0ull) {
                t->deadline_ms = loop->now_ms + t->repeat_ms;
            } else {
                t->base.active = 0;
            }
            ran = 1;
            if (t->timer_cb) t->timer_cb(t);
        }
    }
    return ran;
}

static int compute_poll_timeout_ms(const uv_loop_t* loop, uv_run_mode mode) {
    if (mode == UV_RUN_NOWAIT) return 0;
    if (__atomic_load_n(&loop->stop_flag, __ATOMIC_ACQUIRE)) return 0;

    int timeout_ms = -1;
    for (int i = 0; i < UV_DF_MAX_TIMERS; ++i) {
        const uv_timer_t* t = loop->timers[i];
        if (!t || !t->base.active || t->base.closed) continue;
        if (t->deadline_ms <= loop->now_ms) return 0;
        uint64_t diff = t->deadline_ms - loop->now_ms;
        int d_ms = (diff > 60000ull) ? 60000 : (int)diff;
        if (timeout_ms < 0 || d_ms < timeout_ms) timeout_ms = d_ms;
    }

#ifndef DF_HOST_TEST
    /* Bare-metal TaskWait polling cadence when waiting for child exit without wake_efd */
    for (int i = 0; i < UV_DF_MAX_PROCS; ++i) {
        const uv_process_t* p = loop->procs[i];
        if (p && p->base.active && !p->reaped && !p->base.closed) {
            if (timeout_ms < 0 || timeout_ms > 2) timeout_ms = 2;
        }
    }
#endif

    return timeout_ms;
}

int uv_run(uv_loop_t* loop, uv_run_mode mode) {
    if (!loop || !loop->initialized) return UV_EINVAL;

    int alive = uv_loop_alive(loop);
    if (!alive) uv_update_time(loop);

    while (alive && __atomic_load_n(&loop->stop_flag, __ATOMIC_ACQUIRE) == 0) {
        uv_update_time(loop);
        int ran_timer = run_due_timers(loop);
        int reaped = reap_ready_processes(loop);

        /* Drain any pending zero-copy pipe reads before blocking in df_epoll_wait. */
        int did_pipe = 0;
        for (int i = 0; i < UV_DF_MAX_PIPES; ++i) {
            uv_pipe_t* p = loop->pipes[i];
            if (p && p->reading && p->ring && !p->base.closed) {
                df_pthread_mutex_lock(&p->ring->mtx);
                int has_data = (p->ring->count > 0u || p->ring->writer_closed);
                df_pthread_mutex_unlock(&p->ring->mtx);
                if (has_data) {
                    dispatch_pipe_read(p);
                    did_pipe = 1;
                }
            }
        }

        if ((ran_timer || reaped || did_pipe) && mode == UV_RUN_ONCE) {
            alive = uv_loop_alive(loop);
            break;
        }

        alive = uv_loop_alive(loop);
        if (!alive || __atomic_load_n(&loop->stop_flag, __ATOMIC_ACQUIRE) != 0) {
            break;
        }

        int timeout_ms = compute_poll_timeout_ms(loop, mode);
        df_epoll_event_t events[32];
        int nready = df_epoll_wait(loop->epoll_fd, events, 32, timeout_ms);
        uv_update_time(loop);

        if (nready > 0) {
            for (int i = 0; i < nready; ++i) {
                uint64_t tag = events[i].data.u64 & UV_EPOLL_TAG_MASK;
                uint32_t idx = (uint32_t)(events[i].data.u64 & UV_EPOLL_IDX_MASK);

                if (tag == UV_EPOLL_TAG_WAKE) {
                    uint64_t val = 0ull;
                    (void)df_eventfd_read(loop->wake_efd, &val);
                } else if (tag == UV_EPOLL_TAG_ASYNC && idx < UV_DF_MAX_ASYNCS) {
                    uv_async_t* a = loop->asyncs[idx];
                    if (a && !a->base.closed) {
                        uint64_t val = 0ull;
                        (void)df_eventfd_read(a->efd, &val);
                        if (__atomic_exchange_n(&a->pending, 0u, __ATOMIC_ACQ_REL) != 0u) {
                            if (a->async_cb) a->async_cb(a);
                        }
                    }
                } else if (tag == UV_EPOLL_TAG_PIPE && idx < UV_DF_MAX_PIPES) {
                    uv_pipe_t* p = loop->pipes[idx];
                    if (p && !p->base.closed) {
                        uint64_t val = 0ull;
                        if (p->epoll_efd >= 0) {
                            (void)df_eventfd_read(p->epoll_efd, &val);
                        }
                        dispatch_pipe_read(p);
                    }
                }
            }
        }

        (void)run_due_timers(loop);
        (void)reap_ready_processes(loop);

        /* Flush any final pipe bytes produced right before child exit. */
        for (int i = 0; i < UV_DF_MAX_PIPES; ++i) {
            uv_pipe_t* p = loop->pipes[i];
            if (p && p->reading && p->ring && !p->base.closed) {
                df_pthread_mutex_lock(&p->ring->mtx);
                int has_data = (p->ring->count > 0u || p->ring->writer_closed);
                df_pthread_mutex_unlock(&p->ring->mtx);
                if (has_data) dispatch_pipe_read(p);
            }
        }

        alive = uv_loop_alive(loop);
        if (mode == UV_RUN_ONCE || mode == UV_RUN_NOWAIT) {
            break;
        }
    }

    if (__atomic_load_n(&loop->stop_flag, __ATOMIC_ACQUIRE) != 0) {
        __atomic_store_n(&loop->stop_flag, 0, __ATOMIC_RELEASE);
    }
    return alive;
}
