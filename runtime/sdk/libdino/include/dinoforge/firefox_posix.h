#pragma once
/*
 * dinoforge/firefox_posix.h — POSIX / NSPR / SpiderMonkey / Necko Compatibility Layer for Firefox.
 *
 * Bridges Gecko's C/C++20 OS expectations onto native DinoForgeOS syscalls:
 *  - Virtual memory (`mmap` / `munmap` / `mprotect` W^X) -> VMO syscalls
 *  - Pthreads (`pthread_mutex_t`, `pthread_cond_t`, `pthread_once_t`, `pthread_key_t`) -> Futex + TLS
 *  - Monotonic/realtime clocks (`clock_gettime`, `nanosleep`) -> `ClockNowNs` / `SleepNs`
 *  - Cryptographic entropy (`getrandom`) -> Hardware CSPRNG / TPM2 seed
 *  - Necko DNS + IPC (`df_getaddrinfo`, `df_pipe`) -> `NetDnsLookup` + `ChannelCreate/Send/Recv`
 */
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Memory Protection & mmap (SpiderMonkey Ion/Baseline JIT + WebRender buffers) --- */
#define PROT_NONE   0x0
#define PROT_READ   0x1
#define PROT_WRITE  0x2
#define PROT_EXEC   0x4

#define MAP_SHARED    0x01
#define MAP_PRIVATE   0x02
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED     0x10
#define MAP_FAILED    ((void*)(intptr_t)-1)

#define MADV_NORMAL     0
#define MADV_DONTNEED   4
#define MADV_FREE       8

#define _SC_PAGESIZE          30
#define _SC_NPROCESSORS_ONLN  84

void* df_mmap(void* addr, size_t len, int prot, int flags, int fd, int64_t offset);
int   df_munmap(void* addr, size_t len);
int   df_mprotect(void* addr, size_t len, int prot);
int   df_madvise(void* addr, size_t len, int advice);
long  df_sysconf(int name);

/* --- Futex-Backed Pthreads Primitives (NSPR / Gecko XPCOM / SpiderMonkey) --- */
typedef uint64_t df_pthread_t;
typedef uint32_t df_pthread_key_t;

typedef struct {
    volatile uint32_t state; /* 0 = unlocked, 1 = locked uncontended, 2 = locked contended */
    uint32_t          _pad;
} df_pthread_mutex_t;

typedef struct {
    volatile uint32_t seq;
    uint32_t          _pad;
} df_pthread_cond_t;

typedef struct {
    volatile uint32_t state; /* 0 = uninit, 1 = running, 2 = done */
} df_pthread_once_t;

#define DF_PTHREAD_MUTEX_INITIALIZER { 0u, 0u }
#define DF_PTHREAD_COND_INITIALIZER  { 0u, 0u }
#define DF_PTHREAD_ONCE_INIT         { 0u }

int df_pthread_mutex_init(df_pthread_mutex_t* m);
int df_pthread_mutex_destroy(df_pthread_mutex_t* m);
int df_pthread_mutex_lock(df_pthread_mutex_t* m);
int df_pthread_mutex_trylock(df_pthread_mutex_t* m);
int df_pthread_mutex_unlock(df_pthread_mutex_t* m);

int df_pthread_cond_init(df_pthread_cond_t* c);
int df_pthread_cond_destroy(df_pthread_cond_t* c);
int df_pthread_cond_wait(df_pthread_cond_t* c, df_pthread_mutex_t* m);
int df_pthread_cond_signal(df_pthread_cond_t* c);
int df_pthread_cond_broadcast(df_pthread_cond_t* c);

int df_pthread_once(df_pthread_once_t* once, void (*init_fn)(void));

int   df_pthread_key_create(df_pthread_key_t* key, void (*destructor)(void*));
int   df_pthread_key_delete(df_pthread_key_t key);
int   df_pthread_setspecific(df_pthread_key_t key, const void* value);
void* df_pthread_getspecific(df_pthread_key_t key);

/* --- Clocks & Entropy (NSS TLS / SpiderMonkey GC / Media Timers) --- */
#define DF_CLOCK_REALTIME  0
#define DF_CLOCK_MONOTONIC 1

typedef struct {
    int64_t tv_sec;
    int64_t tv_nsec;
} df_timespec_t;

int      df_clock_gettime(int clk_id, df_timespec_t* tp);
int      df_nanosleep(const df_timespec_t* req, df_timespec_t* rem);
int64_t  df_getrandom(void* buf, size_t buflen, unsigned int flags);

/* --- Necko DNS Lookup & Multi-Process IPDL Pipe/Channel Bridge --- */
typedef struct {
    uint8_t  ipv4[4];
    uint16_t port;
    uint16_t family; /* 2 = AF_INET */
} df_addrinfo_t;

int df_resolve_ipv4(const char* hostname, uint16_t port, df_addrinfo_t* out);
int df_ipc_channel_create(uint32_t* out_cap);
int64_t df_ipc_channel_send(uint32_t cap, const void* data, size_t len);
int64_t df_ipc_channel_recv(uint32_t cap, void* buf, size_t cap_bytes);

#ifdef __cplusplus
}
#endif
