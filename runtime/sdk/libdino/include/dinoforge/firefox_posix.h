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

#ifdef DF_HOST_TEST
#include <unistd.h>
#include <sys/mman.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* --- Memory Protection & mmap (SpiderMonkey Ion/Baseline JIT + WebRender buffers) --- */
#ifndef PROT_NONE
#define PROT_NONE   0x0
#endif
#ifndef PROT_READ
#define PROT_READ   0x1
#endif
#ifndef PROT_WRITE
#define PROT_WRITE  0x2
#endif
#ifndef PROT_EXEC
#define PROT_EXEC   0x4
#endif

#ifndef MAP_SHARED
#define MAP_SHARED    0x01
#endif
#ifndef MAP_PRIVATE
#define MAP_PRIVATE   0x02
#endif
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS 0x20
#endif
#ifndef MAP_FIXED
#define MAP_FIXED     0x10
#endif
#ifndef MAP_FAILED
#define MAP_FAILED    ((void*)(intptr_t)-1)
#endif

#ifndef MADV_NORMAL
#define MADV_NORMAL     0
#endif
#ifndef MADV_DONTNEED
#define MADV_DONTNEED   4
#endif
#ifndef MADV_FREE
#define MADV_FREE       8
#endif

#ifndef _SC_PAGESIZE
#define _SC_PAGESIZE          30
#endif
#ifndef _SC_NPROCESSORS_ONLN
#define _SC_NPROCESSORS_ONLN  84
#endif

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

/* --- Event Loop Multiplexing (`epoll`) for Gecko nsAppShell / MessagePump --- */
#define DF_EPOLLIN        0x001u
#define DF_EPOLLOUT       0x004u
#define DF_EPOLLERR       0x008u
#define DF_EPOLLHUP       0x010u
#define DF_EPOLLET        0x80000000u

#define DF_EPOLL_CTL_ADD  1
#define DF_EPOLL_CTL_DEL  2
#define DF_EPOLL_CTL_MOD  3
#define DF_EPOLL_CLOEXEC  0x80000

typedef union df_epoll_data {
    void*    ptr;
    int      fd;
    uint32_t u32;
    uint64_t u64;
} df_epoll_data_t;

typedef struct df_epoll_event {
    uint32_t        events;
    uint32_t        _pad;
    df_epoll_data_t data;
} df_epoll_event_t;

int df_epoll_create1(int flags);
int df_epoll_ctl(int epfd, int op, int fd, const df_epoll_event_t* event);
int df_epoll_wait(int epfd, df_epoll_event_t* events, int maxevents, int timeout_ms);
int df_epoll_close(int epfd);

/* --- Lightweight Event Signaling (`eventfd`) integrated with `df_epoll_wait` --- */
#define DF_EFD_SEMAPHORE  0x00001
#define DF_EFD_NONBLOCK   0x00800
#define DF_EFD_CLOEXEC    0x80000

int df_eventfd(uint32_t initval, int flags);
int df_eventfd_write(int efd, uint64_t value);
int df_eventfd_read(int efd, uint64_t* out_value);
int df_eventfd_close(int efd);

/* --- Bidirectional IPC Socketpair (`socketpair`) for Gecko IPDL, integrated with `df_epoll_wait` --- */
#define DF_AF_UNIX        1
#define DF_SOCK_STREAM    1
#define DF_SOCK_DGRAM     2
#define DF_SOCK_SEQPACKET 5
#define DF_SOCK_NONBLOCK  0x00800
#define DF_SOCK_CLOEXEC   0x80000

int     df_socketpair(int domain, int type, int protocol, int sv[2]);
int64_t df_sp_send(int fd, const void* buf, size_t len);
int64_t df_sp_recv(int fd, void* buf, size_t len);
int     df_sp_close(int fd);

/* --- Dynamic Module & Built-in Symbol Lookup (`dlopen` / `dlsym` / `dlclose` / `dlerror`) --- */
#define DF_RTLD_LAZY      0x0001
#define DF_RTLD_NOW       0x0002
#define DF_RTLD_LOCAL     0x0000
#define DF_RTLD_GLOBAL    0x0100
#define DF_RTLD_DEFAULT   ((void*)0)
#define DF_RTLD_NEXT      ((void*)(intptr_t)-1)

int         df_dl_register_builtin(const char* lib_name, const char* sym_name, void* addr);
void*       df_dlopen(const char* filename, int flags);
void*       df_dlsym(void* handle, const char* symbol);
int         df_dlclose(void* handle);
const char* df_dlerror(void);

#ifdef __cplusplus
}
#endif
