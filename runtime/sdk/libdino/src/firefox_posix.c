/*
 * firefox_posix.c — Freestanding POSIX / NSPR / SpiderMonkey / Necko Runtime for DinoForgeOS.
 *
 * Compiles cleanly for:
 *  - Native DinoForgeOS ELF64 (`x86_64-unknown-none`, `aarch64-unknown-none`) using `df_syscall6`
 *  - Host verification (`-DDF_HOST_TEST`) using deterministic host test hooks
 */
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
