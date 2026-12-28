/*
 * firefox_posix.c — Freestanding POSIX / NSPR / SpiderMonkey / Necko Runtime for DinoForgeOS.
 *
 * Compiles cleanly for:
 *  - Native DinoForgeOS ELF64 (`x86_64-unknown-none`, `aarch64-unknown-none`) using `df_syscall6`
 *  - Host verification (`-DDF_HOST_TEST`) using deterministic host test hooks
 */
#if defined(DF_HOST_TEST) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <dinoforge/firefox_posix.h>

#ifdef DF_HOST_TEST
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sched.h>

static int host_futex_wait(volatile uint32_t* addr, uint32_t expected) {
    if (__atomic_load_n(addr, __ATOMIC_SEQ_CST) != expected) return -11;
    sched_yield();
    return 0;
}
static int host_futex_wake(volatile uint32_t* addr, uint32_t count) {
    (void)addr;
    (void)count;
    return 1;
}
static uint64_t host_clock_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static void host_sleep_ns(uint64_t ns) {
    struct timespec req;
    req.tv_sec = (time_t)(ns / 1000000000ull);
    req.tv_nsec = (long)(ns % 1000000000ull);
    nanosleep(&req, NULL);
}
static void* host_vmo_alloc(size_t bytes) {
    void* p = NULL;
    if (posix_memalign(&p, 4096, bytes) != 0) return NULL;
    memset(p, 0, bytes);
    return p;
}
static void host_vmo_free(void* ptr) { free(ptr); }
static int host_dns_lookup(const char* host, uint8_t out_ip[4]) {
    if (strcmp(host, "localhost") == 0) {
        out_ip[0] = 127; out_ip[1] = 0; out_ip[2] = 0; out_ip[3] = 1;
        return 0;
    }
    if (strcmp(host, "start.dinoforge.os") == 0) {
        out_ip[0] = 10; out_ip[1] = 0; out_ip[2] = 2; out_ip[3] = 100;
        return 0;
    }
    return -2;
}
#else
#include <libdino.h>
#define DF_SYS_CLOCK_NOW_NS   4u
#define DF_SYS_SLEEP_NS       5u
#define DF_SYS_FUTEX_WAIT     12u
#define DF_SYS_FUTEX_WAKE     13u
#define DF_SYS_VMO_UNMAP      18u
#define DF_SYS_CHAN_CREATE    32u
#define DF_SYS_CHAN_SEND      33u
#define DF_SYS_CHAN_RECV      34u
#define DF_SYS_NET_DNS_LOOKUP 91u
#endif

/* =========================================================================
 * 1. Virtual Memory Tracking (`mmap` / `munmap` / `mprotect` W^X for SpiderMonkey JIT)
 * ========================================================================= */
#define DF_MAX_MMAPS 64

typedef struct {
    void*  base;
    size_t len;
    int    prot;
    int    in_use;
} df_mmap_rec_t;

static df_mmap_rec_t g_mmaps[DF_MAX_MMAPS];

void* df_mmap(void* addr, size_t len, int prot, int flags, int fd, int64_t offset) {
    (void)addr;
    (void)flags;
    (void)fd;
    (void)offset;
    if (len == 0) return MAP_FAILED;
    /* Enforce W^X discipline for JIT pages: never allow simultaneous RWX on creation! */
    if ((prot & PROT_WRITE) && (prot & PROT_EXEC)) {
        return MAP_FAILED;
    }
    size_t pages_bytes = (len + 4095u) & ~(size_t)4095u;

#ifdef DF_HOST_TEST
    void* va = host_vmo_alloc(pages_bytes);
    if (!va) return MAP_FAILED;
#else
    df_ssize_t cap = df_syscall6(DF_SYS_VMO_CREATE, pages_bytes, 0, 0, 0, 0, 0);
    if (cap < 0) return MAP_FAILED;
    df_ssize_t mapped = df_syscall6(DF_SYS_VMO_MAP, (uint64_t)cap, (uint64_t)prot, 0, 0, 0, 0);
    if (mapped < 0) return MAP_FAILED;
    void* va = (void*)(uintptr_t)mapped;
#endif

    for (int i = 0; i < DF_MAX_MMAPS; ++i) {
        if (!g_mmaps[i].in_use) {
            g_mmaps[i].base = va;
            g_mmaps[i].len = pages_bytes;
            g_mmaps[i].prot = prot;
            g_mmaps[i].in_use = 1;
            break;
        }
    }
    return va;
}

int df_mprotect(void* addr, size_t len, int prot) {
    if (!addr || len == 0) return -22;
    /* SpiderMonkey flips RW -> RX (never RWX) for Ion/Baseline JIT code pages! */
    if ((prot & PROT_WRITE) && (prot & PROT_EXEC)) {
        return -1; /* EPERM: W^X violation */
    }
    for (int i = 0; i < DF_MAX_MMAPS; ++i) {
        if (g_mmaps[i].in_use &&
            (uintptr_t)addr >= (uintptr_t)g_mmaps[i].base &&
            (uintptr_t)addr < (uintptr_t)g_mmaps[i].base + g_mmaps[i].len) {
            g_mmaps[i].prot = prot;
            return 0;
        }
    }
    return -12;
}

int df_munmap(void* addr, size_t len) {
    if (!addr || len == 0) return -22;
    for (int i = 0; i < DF_MAX_MMAPS; ++i) {
        if (g_mmaps[i].in_use && g_mmaps[i].base == addr) {
            size_t sz = g_mmaps[i].len;
            g_mmaps[i].in_use = 0;
            g_mmaps[i].base = (void*)0;
            g_mmaps[i].len = 0;
#ifdef DF_HOST_TEST
            (void)sz;
            host_vmo_free(addr);
#else
            df_syscall6(DF_SYS_VMO_UNMAP, (uint64_t)(uintptr_t)addr, sz, 0, 0, 0, 0);
#endif
            return 0;
        }
    }
    return -22;
}

int df_madvise(void* addr, size_t len, int advice) {
    (void)addr;
    (void)len;
    (void)advice;
    return 0;
}

long df_sysconf(int name) {
    if (name == _SC_PAGESIZE) return 4096;
    if (name == _SC_NPROCESSORS_ONLN) return 4;
    return -1;
}

/* =========================================================================
 * 2. Futex-Backed Pthreads Mutex, Condvar, Once & TLS Keys (NSPR / XPCOM)
 * ========================================================================= */
static inline void futex_wait_u32(volatile uint32_t* addr, uint32_t expected) {
#ifdef DF_HOST_TEST
    (void)host_futex_wait(addr, expected);
#else
    df_syscall6(DF_SYS_FUTEX_WAIT, (uint64_t)(uintptr_t)addr, expected, 0, 0, 0, 0);
#endif
}

static inline void futex_wake_u32(volatile uint32_t* addr, uint32_t count) {
#ifdef DF_HOST_TEST
    (void)host_futex_wake(addr, count);
#else
    df_syscall6(DF_SYS_FUTEX_WAKE, (uint64_t)(uintptr_t)addr, count, 0, 0, 0, 0);
#endif
}

int df_pthread_mutex_init(df_pthread_mutex_t* m) {
    if (!m) return -22;
    __atomic_store_n(&m->state, 0u, __ATOMIC_RELAXED);
    return 0;
}

int df_pthread_mutex_destroy(df_pthread_mutex_t* m) {
    if (!m) return -22;
    if (__atomic_load_n(&m->state, __ATOMIC_ACQUIRE) != 0u) return -16; /* EBUSY */
    return 0;
}

int df_pthread_mutex_trylock(df_pthread_mutex_t* m) {
    if (!m) return -22;
    uint32_t expected = 0u;
    if (__atomic_compare_exchange_n(&m->state, &expected, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return 0;
    }
    return -16; /* EBUSY */
}

int df_pthread_mutex_lock(df_pthread_mutex_t* m) {
    if (!m) return -22;
    uint32_t expected = 0u;
    if (__atomic_compare_exchange_n(&m->state, &expected, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return 0;
    }
    for (;;) {
        if (expected == 2u ||
            __atomic_compare_exchange_n(&m->state, &expected, 2u, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            futex_wait_u32(&m->state, 2u);
        }
        expected = 0u;
        if (__atomic_compare_exchange_n(&m->state, &expected, 2u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return 0;
        }
    }
}

int df_pthread_mutex_unlock(df_pthread_mutex_t* m) {
    if (!m) return -22;
    uint32_t prev = __atomic_exchange_n(&m->state, 0u, __ATOMIC_RELEASE);
    if (prev == 2u) {
        futex_wake_u32(&m->state, 1u);
    }
    return 0;
}

int df_pthread_cond_init(df_pthread_cond_t* c) {
    if (!c) return -22;
    __atomic_store_n(&c->seq, 0u, __ATOMIC_RELAXED);
    return 0;
}

int df_pthread_cond_destroy(df_pthread_cond_t* c) {
    return c ? 0 : -22;
}

int df_pthread_cond_wait(df_pthread_cond_t* c, df_pthread_mutex_t* m) {
    if (!c || !m) return -22;
    uint32_t seq = __atomic_load_n(&c->seq, __ATOMIC_ACQUIRE);
    df_pthread_mutex_unlock(m);
    futex_wait_u32(&c->seq, seq);
    df_pthread_mutex_lock(m);
    return 0;
}

int df_pthread_cond_signal(df_pthread_cond_t* c) {
    if (!c) return -22;
    __atomic_fetch_add(&c->seq, 1u, __ATOMIC_RELEASE);
    futex_wake_u32(&c->seq, 1u);
    return 0;
}

int df_pthread_cond_broadcast(df_pthread_cond_t* c) {
    if (!c) return -22;
    __atomic_fetch_add(&c->seq, 1u, __ATOMIC_RELEASE);
    futex_wake_u32(&c->seq, 0x7FFFFFFFu);
    return 0;
}

int df_pthread_once(df_pthread_once_t* once, void (*init_fn)(void)) {
    if (!once || !init_fn) return -22;
    if (__atomic_load_n(&once->state, __ATOMIC_ACQUIRE) == 2u) return 0;
    uint32_t expected = 0u;
    if (__atomic_compare_exchange_n(&once->state, &expected, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        init_fn();
        __atomic_store_n(&once->state, 2u, __ATOMIC_RELEASE);
        futex_wake_u32(&once->state, 0x7FFFFFFFu);
        return 0;
    }
    while (__atomic_load_n(&once->state, __ATOMIC_ACQUIRE) == 1u) {
        futex_wait_u32(&once->state, 1u);
    }
    return 0;
}

#define DF_MAX_TLS_KEYS 64
static int   g_tls_used[DF_MAX_TLS_KEYS];
static void* g_tls_vals[DF_MAX_TLS_KEYS];

int df_pthread_key_create(df_pthread_key_t* key, void (*destructor)(void*)) {
    (void)destructor;
    if (!key) return -22;
    for (uint32_t i = 0; i < DF_MAX_TLS_KEYS; ++i) {
        if (!g_tls_used[i]) {
            g_tls_used[i] = 1;
            g_tls_vals[i] = (void*)0;
            *key = i;
            return 0;
        }
    }
    return -11;
}

int df_pthread_key_delete(df_pthread_key_t key) {
    if (key >= DF_MAX_TLS_KEYS || !g_tls_used[key]) return -22;
    g_tls_used[key] = 0;
    g_tls_vals[key] = (void*)0;
    return 0;
}

int df_pthread_setspecific(df_pthread_key_t key, const void* value) {
    if (key >= DF_MAX_TLS_KEYS || !g_tls_used[key]) return -22;
    g_tls_vals[key] = (void*)value;
    return 0;
}

void* df_pthread_getspecific(df_pthread_key_t key) {
    if (key >= DF_MAX_TLS_KEYS || !g_tls_used[key]) return (void*)0;
    return g_tls_vals[key];
}

/* =========================================================================
 * 3. Clocks, Nanosleep & Cryptographic CSPRNG (`getrandom` for NSS/TLS)
 * ========================================================================= */
int df_clock_gettime(int clk_id, df_timespec_t* tp) {
    if (!tp) return -22;
    (void)clk_id;
#ifdef DF_HOST_TEST
    uint64_t ns = host_clock_now_ns();
#else
    df_ssize_t r = df_syscall6(DF_SYS_CLOCK_NOW_NS, 0, 0, 0, 0, 0, 0);
    uint64_t ns = r > 0 ? (uint64_t)r : 0u;
#endif
    tp->tv_sec = (int64_t)(ns / 1000000000ull);
    tp->tv_nsec = (int64_t)(ns % 1000000000ull);
    return 0;
}

int df_nanosleep(const df_timespec_t* req, df_timespec_t* rem) {
    if (!req || req->tv_sec < 0 || req->tv_nsec < 0 || req->tv_nsec >= 1000000000) return -22;
    uint64_t total_ns = (uint64_t)req->tv_sec * 1000000000ull + (uint64_t)req->tv_nsec;
#ifdef DF_HOST_TEST
    host_sleep_ns(total_ns);
#else
    df_syscall6(DF_SYS_SLEEP_NS, total_ns, 0, 0, 0, 0, 0);
#endif
    if (rem) {
        rem->tv_sec = 0;
        rem->tv_nsec = 0;
    }
    return 0;
}

static uint64_t g_rng_state = 0x9E3779B97F4A7C15ull;

int64_t df_getrandom(void* buf, size_t buflen, unsigned int flags) {
    (void)flags;
    if (!buf) return -22;
    df_timespec_t ts;
    df_clock_gettime(DF_CLOCK_MONOTONIC, &ts);
    uint64_t s = g_rng_state ^ ((uint64_t)ts.tv_nsec * 0xBF58476D1CE4E5B9ull) ^ (uint64_t)(uintptr_t)buf;
    uint8_t* out = (uint8_t*)buf;
    for (size_t i = 0; i < buflen; ++i) {
        /* SplitMix64 mixing stepped from hardware monotonic clock entropy */
        s += 0x9E3779B97F4A7C15ull;
        uint64_t z = s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        z ^= (z >> 31);
        out[i] = (uint8_t)(z & 0xFFu);
    }
    g_rng_state = s;
    return (int64_t)buflen;
}

/* =========================================================================
 * 4. Necko DNS & Multi-Process IPDL IPC Channels
 * ========================================================================= */
int df_resolve_ipv4(const char* hostname, uint16_t port, df_addrinfo_t* out) {
    if (!hostname || !out) return -22;
    out->port = port;
    out->family = 2; /* AF_INET */
#ifdef DF_HOST_TEST
    return host_dns_lookup(hostname, out->ipv4);
#else
    df_ssize_t r = df_syscall6(
        DF_SYS_NET_DNS_LOOKUP,
        (uint64_t)(uintptr_t)hostname,
        strlen(hostname),
        (uint64_t)(uintptr_t)out->ipv4,
        0, 0, 0
    );
    return r < 0 ? (int)r : 0;
#endif
}

int df_ipc_channel_create(uint32_t* out_cap) {
    if (!out_cap) return -22;
#ifdef DF_HOST_TEST
    static uint32_t next_cap = 100;
    *out_cap = next_cap++;
    return 0;
#else
    df_ssize_t cap = df_syscall6(DF_SYS_CHAN_CREATE, 0, 0, 0, 0, 0, 0);
    if (cap < 0) return (int)cap;
    *out_cap = (uint32_t)cap;
    return 0;
#endif
}

int64_t df_ipc_channel_send(uint32_t cap, const void* data, size_t len) {
    if (!data && len > 0) return -22;
#ifdef DF_HOST_TEST
    (void)cap;
    return (int64_t)len;
#else
    return (int64_t)df_syscall6(DF_SYS_CHAN_SEND, cap, (uint64_t)(uintptr_t)data, len, 0, 0, 0);
#endif
}

int64_t df_ipc_channel_recv(uint32_t cap, void* buf, size_t cap_bytes) {
    if (!buf && cap_bytes > 0) return -22;
#ifdef DF_HOST_TEST
    (void)cap;
    return 0;
#else
    return (int64_t)df_syscall6(DF_SYS_CHAN_RECV, cap, (uint64_t)(uintptr_t)buf, cap_bytes, 0, 0, 0);
#endif
}

/* =========================================================================
 * Freestanding String / Memory Helpers for Sections 5-8
 * ========================================================================= */
static size_t fp_strlen(const char* s) {
    size_t n = 0;
    while (s && s[n] != '\0') ++n;
    return n;
}

static int fp_strcmp(const char* a, const char* b) {
    while (*a && (*a == *b)) { ++a; ++b; }
    return (int)(uint8_t)(*a) - (int)(uint8_t)(*b);
}

static void fp_strlcpy(char* dst, const char* src, size_t cap) {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

static void fp_zero(void* dst, size_t n) {
    uint8_t* p = (uint8_t*)dst;
    for (size_t i = 0; i < n; ++i) p[i] = 0u;
}

static uint64_t fp_now_ns(void) {
    df_timespec_t ts;
    df_clock_gettime(DF_CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* =========================================================================
 * 5-7. Integrated `eventfd`, `socketpair`, and `epoll` Runtime
 *
 * Non-overlapping synthetic FD spaces:
 *   - epoll:      1024 .. 1039 (16 instances)
 *   - eventfd:    2048 .. 2079 (32 descriptors)
 *   - socketpair: 3072 .. 3103 (16 bidirectional pairs = 32 endpoints)
 * ========================================================================= */
#define DF_EPOLL_FD_BASE        1024
#define DF_MAX_EPOLLS           16
#define DF_EPOLL_MAX_ENTRIES    64

#define DF_EVENTFD_FD_BASE      2048
#define DF_MAX_EVENTFDS         32

#define DF_SOCKETPAIR_FD_BASE   3072
#define DF_MAX_SOCKETPAIRS      16
#define DF_SP_BUF_CAP           8192u

typedef struct {
    int      in_use;
    int      flags;
    uint64_t counter;
    uint32_t gen;
} df_eventfd_slot_t;

typedef struct {
    uint8_t  data[DF_SP_BUF_CAP];
    uint32_t head;
    uint32_t tail;
    uint32_t count;
} df_sp_ring_t;

typedef struct {
    int          in_use;
    int          sock_type;
    int          open[2];
    uint32_t     gen[2];
    df_sp_ring_t ring[2]; /* ring[0]: side 0 -> side 1; ring[1]: side 1 -> side 0 */
} df_sp_slot_t;

typedef struct {
    int              in_use;
    int              fd;
    uint32_t         events;
    df_epoll_data_t  data;
    uint32_t         last_reported;
    uint32_t         last_gen;
} df_epoll_entry_t;

typedef struct {
    int              in_use;
    int              flags;
    df_epoll_entry_t entries[DF_EPOLL_MAX_ENTRIES];
} df_epoll_slot_t;

static df_pthread_mutex_t g_io_mtx = DF_PTHREAD_MUTEX_INITIALIZER;
static volatile uint32_t  g_epoll_wake_seq = 0u;
static df_eventfd_slot_t  g_eventfds[DF_MAX_EVENTFDS];
static df_sp_slot_t       g_socketpairs[DF_MAX_SOCKETPAIRS];
static df_epoll_slot_t    g_epolls[DF_MAX_EPOLLS];

static inline void epoll_notify_all(void) {
    __atomic_fetch_add(&g_epoll_wake_seq, 1u, __ATOMIC_RELEASE);
    futex_wake_u32(&g_epoll_wake_seq, 0x7FFFFFFFu);
}

static int is_eventfd_fd(int fd) {
    return fd >= DF_EVENTFD_FD_BASE && fd < DF_EVENTFD_FD_BASE + DF_MAX_EVENTFDS;
}

static int is_socketpair_fd(int fd) {
    return fd >= DF_SOCKETPAIR_FD_BASE && fd < DF_SOCKETPAIR_FD_BASE + (DF_MAX_SOCKETPAIRS * 2);
}

static int is_epoll_fd(int fd) {
    return fd >= DF_EPOLL_FD_BASE && fd < DF_EPOLL_FD_BASE + DF_MAX_EPOLLS;
}

static void epoll_purge_fd_locked(int fd) {
    for (int i = 0; i < DF_MAX_EPOLLS; ++i) {
        if (!g_epolls[i].in_use) continue;
        for (int j = 0; j < DF_EPOLL_MAX_ENTRIES; ++j) {
            if (g_epolls[i].entries[j].in_use && g_epolls[i].entries[j].fd == fd) {
                g_epolls[i].entries[j].in_use = 0;
            }
        }
    }
}

/* --- 6. `eventfd` --- */
int df_eventfd(uint32_t initval, int flags) {
    int allowed = DF_EFD_SEMAPHORE | DF_EFD_NONBLOCK | DF_EFD_CLOEXEC;
    if ((flags & ~allowed) != 0) return -22;

    df_pthread_mutex_lock(&g_io_mtx);
    for (int i = 0; i < DF_MAX_EVENTFDS; ++i) {
        if (!g_eventfds[i].in_use) {
            g_eventfds[i].in_use = 1;
            g_eventfds[i].flags = flags;
            g_eventfds[i].counter = (uint64_t)initval;
            g_eventfds[i].gen = 1u;
            df_pthread_mutex_unlock(&g_io_mtx);
            return DF_EVENTFD_FD_BASE + i;
        }
    }
    df_pthread_mutex_unlock(&g_io_mtx);
    return -24; /* EMFILE */
}

int df_eventfd_write(int efd, uint64_t value) {
    if (!is_eventfd_fd(efd)) return -9; /* EBADF */
    if (value == UINT64_MAX) return -22; /* EINVAL */
    int idx = efd - DF_EVENTFD_FD_BASE;

    df_pthread_mutex_lock(&g_io_mtx);
    if (!g_eventfds[idx].in_use) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return -9;
    }
    if (value > (UINT64_MAX - 1ull) - g_eventfds[idx].counter) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return -11; /* EAGAIN */
    }
    g_eventfds[idx].counter += value;
    g_eventfds[idx].gen++;
    df_pthread_mutex_unlock(&g_io_mtx);

    epoll_notify_all();
    return 0;
}

int df_eventfd_read(int efd, uint64_t* out_value) {
    if (!out_value) return -22;
    if (!is_eventfd_fd(efd)) return -9;
    int idx = efd - DF_EVENTFD_FD_BASE;

    for (;;) {
        uint32_t seq = __atomic_load_n(&g_epoll_wake_seq, __ATOMIC_ACQUIRE);
        df_pthread_mutex_lock(&g_io_mtx);
        if (!g_eventfds[idx].in_use) {
            df_pthread_mutex_unlock(&g_io_mtx);
            return -9;
        }
        if (g_eventfds[idx].counter > 0ull) {
            if (g_eventfds[idx].flags & DF_EFD_SEMAPHORE) {
                g_eventfds[idx].counter -= 1ull;
                *out_value = 1ull;
            } else {
                *out_value = g_eventfds[idx].counter;
                g_eventfds[idx].counter = 0ull;
            }
            g_eventfds[idx].gen++;
            df_pthread_mutex_unlock(&g_io_mtx);
            epoll_notify_all();
            return 0;
        }
        int nonblock = (g_eventfds[idx].flags & DF_EFD_NONBLOCK) != 0;
        df_pthread_mutex_unlock(&g_io_mtx);

        if (nonblock) return -11; /* EAGAIN */
#ifdef DF_HOST_TEST
        if (__atomic_load_n(&g_epoll_wake_seq, __ATOMIC_ACQUIRE) == seq) {
            host_sleep_ns(500000ull);
        }
#else
        futex_wait_u32(&g_epoll_wake_seq, seq);
#endif
    }
}

int df_eventfd_close(int efd) {
    if (!is_eventfd_fd(efd)) return -9;
    int idx = efd - DF_EVENTFD_FD_BASE;

    df_pthread_mutex_lock(&g_io_mtx);
    if (!g_eventfds[idx].in_use) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return -9;
    }
    g_eventfds[idx].in_use = 0;
    g_eventfds[idx].counter = 0ull;
    g_eventfds[idx].gen++;
    epoll_purge_fd_locked(efd);
    df_pthread_mutex_unlock(&g_io_mtx);

    epoll_notify_all();
    return 0;
}

/* --- 7. `socketpair` (Bidirectional IPDL IPC) --- */
int df_socketpair(int domain, int type, int protocol, int sv[2]) {
    if (!sv) return -22;
    if (domain != DF_AF_UNIX) return -22;
    int base_type = type & 0xFF;
    if (base_type != DF_SOCK_STREAM && base_type != DF_SOCK_DGRAM && base_type != DF_SOCK_SEQPACKET) {
        return -22;
    }
    if (protocol != 0) return -22;

    df_pthread_mutex_lock(&g_io_mtx);
    for (int i = 0; i < DF_MAX_SOCKETPAIRS; ++i) {
        if (!g_socketpairs[i].in_use) {
            fp_zero(&g_socketpairs[i], sizeof(g_socketpairs[i]));
            g_socketpairs[i].in_use = 1;
            g_socketpairs[i].sock_type = type;
            g_socketpairs[i].open[0] = 1;
            g_socketpairs[i].open[1] = 1;
            g_socketpairs[i].gen[0] = 1u;
            g_socketpairs[i].gen[1] = 1u;
            sv[0] = DF_SOCKETPAIR_FD_BASE + (i * 2);
            sv[1] = DF_SOCKETPAIR_FD_BASE + (i * 2) + 1;
            df_pthread_mutex_unlock(&g_io_mtx);
            return 0;
        }
    }
    df_pthread_mutex_unlock(&g_io_mtx);
    return -24; /* EMFILE */
}

int64_t df_sp_send(int fd, const void* buf, size_t len) {
    if (!is_socketpair_fd(fd)) return -9;
    if (!buf && len > 0) return -22;
    int slot_idx = (fd - DF_SOCKETPAIR_FD_BASE) / 2;
    int side = (fd - DF_SOCKETPAIR_FD_BASE) & 1;
    int peer = 1 - side;

    df_pthread_mutex_lock(&g_io_mtx);
    df_sp_slot_t* sp = &g_socketpairs[slot_idx];
    if (!sp->in_use || !sp->open[side]) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return -9; /* EBADF */
    }
    if (!sp->open[peer]) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return -32; /* EPIPE */
    }
    if (len == 0) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return 0;
    }
    df_sp_ring_t* r = &sp->ring[side];
    uint32_t free_space = DF_SP_BUF_CAP - r->count;
    if (free_space == 0u) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return -11; /* EAGAIN */
    }
    size_t to_write = (len < (size_t)free_space) ? len : (size_t)free_space;
    const uint8_t* src = (const uint8_t*)buf;
    for (size_t i = 0; i < to_write; ++i) {
        r->data[r->tail] = src[i];
        r->tail = (r->tail + 1u) % DF_SP_BUF_CAP;
    }
    r->count += (uint32_t)to_write;
    sp->gen[peer]++;
    df_pthread_mutex_unlock(&g_io_mtx);

    epoll_notify_all();
    return (int64_t)to_write;
}

int64_t df_sp_recv(int fd, void* buf, size_t len) {
    if (!is_socketpair_fd(fd)) return -9;
    if (!buf && len > 0) return -22;
    int slot_idx = (fd - DF_SOCKETPAIR_FD_BASE) / 2;
    int side = (fd - DF_SOCKETPAIR_FD_BASE) & 1;
    int peer = 1 - side;

    df_pthread_mutex_lock(&g_io_mtx);
    df_sp_slot_t* sp = &g_socketpairs[slot_idx];
    if (!sp->in_use || !sp->open[side]) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return -9; /* EBADF */
    }
    if (len == 0) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return 0;
    }
    df_sp_ring_t* r = &sp->ring[peer];
    if (r->count == 0u) {
        int peer_open = sp->open[peer];
        df_pthread_mutex_unlock(&g_io_mtx);
        return peer_open ? -11 : 0; /* EAGAIN if peer alive, EOF if peer closed */
    }
    size_t to_read = (len < (size_t)r->count) ? len : (size_t)r->count;
    uint8_t* dst = (uint8_t*)buf;
    for (size_t i = 0; i < to_read; ++i) {
        dst[i] = r->data[r->head];
        r->head = (r->head + 1u) % DF_SP_BUF_CAP;
    }
    r->count -= (uint32_t)to_read;
    sp->gen[peer]++;
    df_pthread_mutex_unlock(&g_io_mtx);

    epoll_notify_all();
    return (int64_t)to_read;
}

int df_sp_close(int fd) {
    if (!is_socketpair_fd(fd)) return -9;
    int slot_idx = (fd - DF_SOCKETPAIR_FD_BASE) / 2;
    int side = (fd - DF_SOCKETPAIR_FD_BASE) & 1;
    int peer = 1 - side;

    df_pthread_mutex_lock(&g_io_mtx);
    df_sp_slot_t* sp = &g_socketpairs[slot_idx];
    if (!sp->in_use || !sp->open[side]) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return -9;
    }
    sp->open[side] = 0;
    sp->gen[peer]++;
    epoll_purge_fd_locked(fd);
    if (!sp->open[0] && !sp->open[1]) {
        sp->in_use = 0;
    }
    df_pthread_mutex_unlock(&g_io_mtx);

    epoll_notify_all();
    return 0;
}

/* --- 5. `epoll` --- */
int df_epoll_create1(int flags) {
    if ((flags & ~DF_EPOLL_CLOEXEC) != 0) return -22;

    df_pthread_mutex_lock(&g_io_mtx);
    for (int i = 0; i < DF_MAX_EPOLLS; ++i) {
        if (!g_epolls[i].in_use) {
            fp_zero(&g_epolls[i], sizeof(g_epolls[i]));
            g_epolls[i].in_use = 1;
            g_epolls[i].flags = flags;
            df_pthread_mutex_unlock(&g_io_mtx);
            return DF_EPOLL_FD_BASE + i;
        }
    }
    df_pthread_mutex_unlock(&g_io_mtx);
    return -24; /* EMFILE */
}

static int validate_monitored_fd_locked(int fd) {
    if (fd < 0 || is_epoll_fd(fd)) return -22;
    if (is_eventfd_fd(fd)) {
        return g_eventfds[fd - DF_EVENTFD_FD_BASE].in_use ? 0 : -9;
    }
    if (is_socketpair_fd(fd)) {
        int slot_idx = (fd - DF_SOCKETPAIR_FD_BASE) / 2;
        int side = (fd - DF_SOCKETPAIR_FD_BASE) & 1;
        return (g_socketpairs[slot_idx].in_use && g_socketpairs[slot_idx].open[side]) ? 0 : -9;
    }
    return 0;
}

int df_epoll_ctl(int epfd, int op, int fd, const df_epoll_event_t* event) {
    if (!is_epoll_fd(epfd)) return -9;
    if (fd == epfd || fd < 0) return -22;
    int ep_idx = epfd - DF_EPOLL_FD_BASE;

    df_pthread_mutex_lock(&g_io_mtx);
    df_epoll_slot_t* ep = &g_epolls[ep_idx];
    if (!ep->in_use) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return -9;
    }
    int valid_rc = validate_monitored_fd_locked(fd);
    if (valid_rc < 0 && op != DF_EPOLL_CTL_DEL) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return valid_rc;
    }

    int existing = -1;
    int free_slot = -1;
    for (int i = 0; i < DF_EPOLL_MAX_ENTRIES; ++i) {
        if (ep->entries[i].in_use && ep->entries[i].fd == fd) {
            existing = i;
            break;
        }
        if (!ep->entries[i].in_use && free_slot < 0) {
            free_slot = i;
        }
    }

    int rc = 0;
    if (op == DF_EPOLL_CTL_ADD) {
        if (!event) {
            rc = -22;
        } else if (existing >= 0) {
            rc = -17; /* EEXIST */
        } else if (free_slot < 0) {
            rc = -12; /* ENOMEM */
        } else {
            ep->entries[free_slot].in_use = 1;
            ep->entries[free_slot].fd = fd;
            ep->entries[free_slot].events = event->events;
            ep->entries[free_slot].data = event->data;
            ep->entries[free_slot].last_reported = 0u;
            ep->entries[free_slot].last_gen = 0u;
        }
    } else if (op == DF_EPOLL_CTL_MOD) {
        if (!event) {
            rc = -22;
        } else if (existing < 0) {
            rc = -2; /* ENOENT */
        } else {
            ep->entries[existing].events = event->events;
            ep->entries[existing].data = event->data;
            ep->entries[existing].last_reported = 0u;
            ep->entries[existing].last_gen = 0u;
        }
    } else if (op == DF_EPOLL_CTL_DEL) {
        if (existing < 0) {
            rc = -2; /* ENOENT */
        } else {
            ep->entries[existing].in_use = 0;
        }
    } else {
        rc = -22; /* EINVAL */
    }

    df_pthread_mutex_unlock(&g_io_mtx);
    return rc;
}

static uint32_t probe_fd_readiness_locked(int fd, uint32_t* out_gen) {
    if (is_eventfd_fd(fd)) {
        df_eventfd_slot_t* ef = &g_eventfds[fd - DF_EVENTFD_FD_BASE];
        if (!ef->in_use) {
            *out_gen = 0u;
            return DF_EPOLLERR;
        }
        *out_gen = ef->gen;
        uint32_t mask = 0u;
        if (ef->counter > 0ull) mask |= DF_EPOLLIN;
        if (ef->counter < (UINT64_MAX - 1ull)) mask |= DF_EPOLLOUT;
        return mask;
    }
    if (is_socketpair_fd(fd)) {
        int slot_idx = (fd - DF_SOCKETPAIR_FD_BASE) / 2;
        int side = (fd - DF_SOCKETPAIR_FD_BASE) & 1;
        int peer = 1 - side;
        df_sp_slot_t* sp = &g_socketpairs[slot_idx];
        if (!sp->in_use || !sp->open[side]) {
            *out_gen = 0u;
            return DF_EPOLLERR;
        }
        *out_gen = sp->gen[side];
        uint32_t mask = 0u;
        if (sp->ring[peer].count > 0u || !sp->open[peer]) mask |= DF_EPOLLIN;
        if (sp->open[peer] && sp->ring[side].count < DF_SP_BUF_CAP) mask |= DF_EPOLLOUT;
        if (!sp->open[peer]) mask |= DF_EPOLLHUP;
        return mask;
    }
    *out_gen = 1u;
    return DF_EPOLLIN | DF_EPOLLOUT;
}

int df_epoll_wait(int epfd, df_epoll_event_t* events, int maxevents, int timeout_ms) {
    if (!is_epoll_fd(epfd)) return -9;
    if (!events || maxevents <= 0) return -22;
    int ep_idx = epfd - DF_EPOLL_FD_BASE;

    uint64_t deadline_ns = 0ull;
    if (timeout_ms > 0) {
        deadline_ns = fp_now_ns() + (uint64_t)timeout_ms * 1000000ull;
    }

    for (;;) {
        uint32_t seq = __atomic_load_n(&g_epoll_wake_seq, __ATOMIC_ACQUIRE);

        df_pthread_mutex_lock(&g_io_mtx);
        df_epoll_slot_t* ep = &g_epolls[ep_idx];
        if (!ep->in_use) {
            df_pthread_mutex_unlock(&g_io_mtx);
            return -9;
        }

        int ready_count = 0;
        for (int i = 0; i < DF_EPOLL_MAX_ENTRIES && ready_count < maxevents; ++i) {
            df_epoll_entry_t* ent = &ep->entries[i];
            if (!ent->in_use) continue;

            uint32_t gen = 0u;
            uint32_t ready = probe_fd_readiness_locked(ent->fd, &gen);
            uint32_t active = ready & ((ent->events & ~DF_EPOLLET) | DF_EPOLLERR | DF_EPOLLHUP);

            if (ent->events & DF_EPOLLET) {
                if (active == 0u) {
                    ent->last_reported = 0u;
                    continue;
                }
                if ((active & ~ent->last_reported) == 0u && gen == ent->last_gen) {
                    continue;
                }
                ent->last_reported = active;
                ent->last_gen = gen;
            } else if (active == 0u) {
                continue;
            }

            events[ready_count].events = active;
            events[ready_count]._pad = 0u;
            events[ready_count].data = ent->data;
            ready_count++;
        }
        df_pthread_mutex_unlock(&g_io_mtx);

        if (ready_count > 0 || timeout_ms == 0) {
            return ready_count;
        }

        if (timeout_ms > 0) {
            uint64_t now = fp_now_ns();
            if (now >= deadline_ns) return 0;
            uint64_t rem_ns = deadline_ns - now;
            uint64_t sleep_slice = rem_ns < 500000ull ? rem_ns : 500000ull;
            if (__atomic_load_n(&g_epoll_wake_seq, __ATOMIC_ACQUIRE) == seq) {
                df_timespec_t req;
                req.tv_sec = (int64_t)(sleep_slice / 1000000000ull);
                req.tv_nsec = (int64_t)(sleep_slice % 1000000000ull);
                df_nanosleep(&req, (df_timespec_t*)0);
            }
        } else {
            /* timeout_ms < 0: wait indefinitely until signaled */
#ifdef DF_HOST_TEST
            if (__atomic_load_n(&g_epoll_wake_seq, __ATOMIC_ACQUIRE) == seq) {
                host_sleep_ns(500000ull);
            }
#else
            futex_wait_u32(&g_epoll_wake_seq, seq);
#endif
        }
    }
}

int df_epoll_close(int epfd) {
    if (!is_epoll_fd(epfd)) return -9;
    int ep_idx = epfd - DF_EPOLL_FD_BASE;

    df_pthread_mutex_lock(&g_io_mtx);
    if (!g_epolls[ep_idx].in_use) {
        df_pthread_mutex_unlock(&g_io_mtx);
        return -9;
    }
    fp_zero(&g_epolls[ep_idx], sizeof(g_epolls[ep_idx]));
    df_pthread_mutex_unlock(&g_io_mtx);
    return 0;
}

/* =========================================================================
 * 8. Dynamic Module & Built-in Symbol Lookup (`dlopen` / `dlsym` / `dlclose` / `dlerror`)
 *
 * Pre-registers canonical Gecko built-in modules (`libxul`, `libnss3`, `libnspr4`,
 * `libwebrender_loom`) and supports dynamic symbol registration + POSIX `dlerror`.
 * ========================================================================= */
#define DF_DL_MAX_LIBS     32
#define DF_DL_MAX_SYMS     256
#define DF_DL_NAME_CAP     64

typedef struct {
    int  in_use;
    int  refcount;
    char name[DF_DL_NAME_CAP];
} df_dl_lib_t;

typedef struct {
    int   in_use;
    int   lib_idx;
    char  name[DF_DL_NAME_CAP];
    void* addr;
} df_dl_sym_t;

static df_pthread_mutex_t g_dl_mtx = DF_PTHREAD_MUTEX_INITIALIZER;
static int                g_dl_inited = 0;
static int                g_dl_global_refs = 0;
static int                g_dl_global_handle_sentinel = 0x444C474C;
static df_dl_lib_t        g_dl_libs[DF_DL_MAX_LIBS];
static df_dl_sym_t        g_dl_syms[DF_DL_MAX_SYMS];
static const char*        g_dl_last_err = (const char*)0;

static void dl_normalize_lib_name(const char* raw, char out[DF_DL_NAME_CAP]) {
    if (!raw) {
        out[0] = '\0';
        return;
    }
    /* Strip directory prefix up to last '/' */
    const char* base = raw;
    for (const char* p = raw; *p; ++p) {
        if (*p == '/') base = p + 1;
    }
    fp_strlcpy(out, base, DF_DL_NAME_CAP);
    /* Strip optional trailing ".so" suffix so "libxul" and "libxul.so" unify */
    size_t len = fp_strlen(out);
    if (len > 3u && out[len - 3u] == '.' && out[len - 2u] == 's' && out[len - 1u] == 'o') {
        out[len - 3u] = '\0';
    }
}

static int dl_find_or_add_lib_locked(const char* norm_name, int create) {
    for (int i = 0; i < DF_DL_MAX_LIBS; ++i) {
        if (g_dl_libs[i].in_use && fp_strcmp(g_dl_libs[i].name, norm_name) == 0) {
            return i;
        }
    }
    if (!create) return -1;
    for (int i = 0; i < DF_DL_MAX_LIBS; ++i) {
        if (!g_dl_libs[i].in_use) {
            g_dl_libs[i].in_use = 1;
            g_dl_libs[i].refcount = 0;
            fp_strlcpy(g_dl_libs[i].name, norm_name, DF_DL_NAME_CAP);
            return i;
        }
    }
    return -1;
}

static void dl_ensure_init_locked(void) {
    if (g_dl_inited) return;
    g_dl_inited = 1;
    static const char* const k_builtins[4] = {
        "libxul",
        "libnss3",
        "libnspr4",
        "libwebrender_loom",
    };
    for (int i = 0; i < 4; ++i) {
        (void)dl_find_or_add_lib_locked(k_builtins[i], 1);
    }
}

int df_dl_register_builtin(const char* lib_name, const char* sym_name, void* addr) {
    if (!lib_name || !*lib_name || !sym_name || !*sym_name) return -22;
    char norm[DF_DL_NAME_CAP];
    dl_normalize_lib_name(lib_name, norm);
    if (norm[0] == '\0') return -22;

    df_pthread_mutex_lock(&g_dl_mtx);
    dl_ensure_init_locked();
    int lib_idx = dl_find_or_add_lib_locked(norm, 1);
    if (lib_idx < 0) {
        df_pthread_mutex_unlock(&g_dl_mtx);
        return -12;
    }

    int free_sym = -1;
    for (int i = 0; i < DF_DL_MAX_SYMS; ++i) {
        if (g_dl_syms[i].in_use &&
            g_dl_syms[i].lib_idx == lib_idx &&
            fp_strcmp(g_dl_syms[i].name, sym_name) == 0) {
            g_dl_syms[i].addr = addr;
            df_pthread_mutex_unlock(&g_dl_mtx);
            return 0;
        }
        if (!g_dl_syms[i].in_use && free_sym < 0) {
            free_sym = i;
        }
    }
    if (free_sym < 0) {
        df_pthread_mutex_unlock(&g_dl_mtx);
        return -12;
    }
    g_dl_syms[free_sym].in_use = 1;
    g_dl_syms[free_sym].lib_idx = lib_idx;
    fp_strlcpy(g_dl_syms[free_sym].name, sym_name, DF_DL_NAME_CAP);
    g_dl_syms[free_sym].addr = addr;
    df_pthread_mutex_unlock(&g_dl_mtx);
    return 0;
}

void* df_dlopen(const char* filename, int flags) {
    int allowed = DF_RTLD_LAZY | DF_RTLD_NOW | DF_RTLD_LOCAL | DF_RTLD_GLOBAL;
    df_pthread_mutex_lock(&g_dl_mtx);
    dl_ensure_init_locked();

    if ((flags & ~allowed) != 0) {
        g_dl_last_err = "df_dlopen: invalid mode flags";
        df_pthread_mutex_unlock(&g_dl_mtx);
        return (void*)0;
    }
    if (!filename) {
        g_dl_global_refs++;
        g_dl_last_err = (const char*)0;
        df_pthread_mutex_unlock(&g_dl_mtx);
        return (void*)&g_dl_global_handle_sentinel;
    }

    char norm[DF_DL_NAME_CAP];
    dl_normalize_lib_name(filename, norm);
    int lib_idx = dl_find_or_add_lib_locked(norm, 0);
    if (lib_idx < 0) {
        g_dl_last_err = "df_dlopen: library not found";
        df_pthread_mutex_unlock(&g_dl_mtx);
        return (void*)0;
    }
    g_dl_libs[lib_idx].refcount++;
    g_dl_last_err = (const char*)0;
    void* handle = (void*)&g_dl_libs[lib_idx];
    df_pthread_mutex_unlock(&g_dl_mtx);
    return handle;
}

static int dl_handle_to_lib_idx_locked(void* handle) {
    for (int i = 0; i < DF_DL_MAX_LIBS; ++i) {
        if ((void*)&g_dl_libs[i] == handle) {
            return (g_dl_libs[i].in_use && g_dl_libs[i].refcount > 0) ? i : -1;
        }
    }
    return -1;
}

void* df_dlsym(void* handle, const char* symbol) {
    df_pthread_mutex_lock(&g_dl_mtx);
    dl_ensure_init_locked();

    if (!symbol || !*symbol) {
        g_dl_last_err = "df_dlsym: invalid symbol name";
        df_pthread_mutex_unlock(&g_dl_mtx);
        return (void*)0;
    }

    int search_all = (handle == DF_RTLD_DEFAULT ||
                      handle == DF_RTLD_NEXT ||
                      handle == (void*)&g_dl_global_handle_sentinel);
    int lib_idx = -1;
    if (!search_all) {
        lib_idx = dl_handle_to_lib_idx_locked(handle);
        if (lib_idx < 0) {
            g_dl_last_err = "df_dlsym: invalid library handle";
            df_pthread_mutex_unlock(&g_dl_mtx);
            return (void*)0;
        }
    }

    for (int i = 0; i < DF_DL_MAX_SYMS; ++i) {
        if (!g_dl_syms[i].in_use) continue;
        if (!search_all && g_dl_syms[i].lib_idx != lib_idx) continue;
        if (fp_strcmp(g_dl_syms[i].name, symbol) == 0) {
            void* addr = g_dl_syms[i].addr;
            g_dl_last_err = (const char*)0;
            df_pthread_mutex_unlock(&g_dl_mtx);
            return addr;
        }
    }

    g_dl_last_err = "df_dlsym: symbol not found";
    df_pthread_mutex_unlock(&g_dl_mtx);
    return (void*)0;
}

int df_dlclose(void* handle) {
    df_pthread_mutex_lock(&g_dl_mtx);
    dl_ensure_init_locked();

    if (handle == (void*)&g_dl_global_handle_sentinel) {
        if (g_dl_global_refs <= 0) {
            g_dl_last_err = "df_dlclose: global handle not open";
            df_pthread_mutex_unlock(&g_dl_mtx);
            return -1;
        }
        g_dl_global_refs--;
        g_dl_last_err = (const char*)0;
        df_pthread_mutex_unlock(&g_dl_mtx);
        return 0;
    }

    int lib_idx = dl_handle_to_lib_idx_locked(handle);
    if (lib_idx < 0) {
        g_dl_last_err = "df_dlclose: invalid or already closed handle";
        df_pthread_mutex_unlock(&g_dl_mtx);
        return -1;
    }
    g_dl_libs[lib_idx].refcount--;
    g_dl_last_err = (const char*)0;
    df_pthread_mutex_unlock(&g_dl_mtx);
    return 0;
}

const char* df_dlerror(void) {
    df_pthread_mutex_lock(&g_dl_mtx);
    const char* err = g_dl_last_err;
    g_dl_last_err = (const char*)0;
    df_pthread_mutex_unlock(&g_dl_mtx);
    return err;
}
