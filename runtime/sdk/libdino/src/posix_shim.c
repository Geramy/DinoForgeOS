/*
 * posix_shim.c — Optimal DinoForge-Native POSIX / C++23 Runtime Shim.
 *
 * Compiles cleanly in C11 both:
 *  - Freestanding on DinoForgeOS (x86_64, aarch64, riscv64) via `df_syscall6`
 *  - Host unit-test mode (`-DDINOFORGE_HOST_TEST`) via `df_posix_set_mock_syscall`
 */
#include <dinoforge/posix_shim.h>

#ifdef DINOFORGE_HOST_TEST
static df_mock_syscall_fn g_mock_syscall = (df_mock_syscall_fn)0;

void df_posix_set_mock_syscall(df_mock_syscall_fn fn) {
    g_mock_syscall = fn;
}

static inline df_ssize_t df_raw_syscall6(
    uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
    uint64_t a3, uint64_t a4, uint64_t a5
) {
    if (!g_mock_syscall) return -DF_ENOSYS;
    return g_mock_syscall(nr, a0, a1, a2, a3, a4, a5);
}
#else
#include <dinoforge/abi.h>

static inline df_ssize_t df_raw_syscall6(
    uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
    uint64_t a3, uint64_t a4, uint64_t a5
) {
    return df_syscall6(nr, a0, a1, a2, a3, a4, a5);
}
#endif

/* --- Syscall Numbers & Wire Constants (match dinoforge/runtime/abi/src/syscall.rs) --- */
enum {
    SHIM_SYS_DEBUG_WRITE       = 0u,
    SHIM_SYS_TASK_EXIT         = 1u,
    SHIM_SYS_TASK_YIELD        = 2u,
    SHIM_SYS_DEBUG_READ        = 8u,
    SHIM_SYS_PROC_SET_TLS      = 10u,
    SHIM_SYS_PROC_GET_TLS      = 11u,
    SHIM_SYS_TASK_WAIT         = 14u,
    SHIM_SYS_THREAD_CREATE     = 15u,
    SHIM_SYS_VMO_CREATE        = 16u,
    SHIM_SYS_VMO_MAP           = 17u,
    SHIM_SYS_VMO_UNMAP         = 18u,
    SHIM_SYS_VMO_MAP_FILE      = 23u,
    SHIM_SYS_THREAD_JOIN       = 26u,
    SHIM_SYS_TASK_SPAWN_EX     = 27u,
    SHIM_SYS_FAULT_HANDLER_REG = 28u,
    SHIM_SYS_PIPE_CREATE       = 38u,
    SHIM_SYS_FS_OPEN           = 48u,
    SHIM_SYS_FS_READ           = 49u,
    SHIM_SYS_FS_WRITE          = 50u,
    SHIM_SYS_FS_CLOSE          = 51u,
    SHIM_SYS_FS_STAT           = 52u,
    SHIM_SYS_FS_LIST           = 53u,
    SHIM_SYS_FS_MKDIR          = 54u,
    SHIM_SYS_FS_UNLINK         = 55u,
    SHIM_SYS_FS_RENAME         = 56u,
    SHIM_SYS_FS_SEEK           = 59u,
    SHIM_SYS_FS_TRUNCATE       = 60u,
    SHIM_SYS_FS_GETCWD         = 61u,
    SHIM_SYS_FS_CHDIR          = 62u,
    SHIM_SYS_NET_SEND          = 88u,
    SHIM_SYS_NET_RECV          = 89u,
    SHIM_SYS_NET_CLOSE         = 90u,
};

enum {
    SHIM_K_O_READ   = 1u << 0,
    SHIM_K_O_WRITE  = 1u << 1,
    SHIM_K_O_CREATE = 1u << 2,
    SHIM_K_O_TRUNC  = 1u << 3,
};

typedef struct shim_k_file_stat {
    uint64_t size_bytes;
    uint32_t crc32c;
    uint32_t kind; /* 1 = file, 2 = dir */
} shim_k_file_stat_t;

_Static_assert(sizeof(df_spawn_ex_desc_t) == 64, "df_spawn_ex_desc_t must be 64 bytes");
_Static_assert(sizeof(shim_k_file_stat_t) == 16, "shim_k_file_stat_t must be 16 bytes");

/* --- Freestanding Zero-Dependency Memory & String Helpers --- */
static size_t df_c_strlen(const char* s) {
    size_t n = 0;
    while (s && s[n] != '\0') ++n;
    return n;
}

static void df_c_memcpy(void* dst, const void* src, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

static void df_c_memset(void* dst, int v, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)v;
}

static uint64_t df_hash_path(const char* s) {
    uint64_t h = 14695981039346656037ULL;
    while (s && *s) {
        h ^= (uint64_t)(uint8_t)(*s++);
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

/* =========================================================================
 * 1. Thread-Local Errno & LIFO atexit Registry
 * ========================================================================= */
typedef struct df_tls_block {
    struct df_tls_block* self;
    uint64_t             tid;
    int                  tls_errno;
    int                  done;
    df_thread_start_fn   start_fn;
    void*                start_arg;
    void*                retval;
} df_tls_block_t;

#ifdef DINOFORGE_HOST_TEST
static _Thread_local int g_host_tls_errno = 0;
#else
static int g_main_errno = 0;
#endif

int* df_errno(void) {
#ifdef DINOFORGE_HOST_TEST
    return &g_host_tls_errno;
#else
    df_ssize_t tls_raw = df_raw_syscall6(SHIM_SYS_PROC_GET_TLS, 0, 0, 0, 0, 0, 0);
    if (tls_raw > 0) {
        df_tls_block_t* blk = (df_tls_block_t*)(uintptr_t)tls_raw;
        return &blk->tls_errno;
    }
    return &g_main_errno;
#endif
}

static inline df_ssize_t df_ret_errno(df_ssize_t r) {
    if (r < 0) {
        *df_errno() = (int)(-r);
        return -1;
    }
    return r;
}

#define DF_MAX_ATEXIT 64
static void (*g_atexit_fns[DF_MAX_ATEXIT])(void);
static uint32_t g_atexit_count = 0;

int df_atexit(void (*fn)(void)) {
    if (!fn) {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    if (g_atexit_count >= DF_MAX_ATEXIT) {
        *df_errno() = DF_ENOMEM;
        return -1;
    }
    g_atexit_fns[g_atexit_count++] = fn;
    return 0;
}

void df_run_atexit_handlers(void) {
    while (g_atexit_count > 0) {
        void (*fn)(void) = g_atexit_fns[--g_atexit_count];
        g_atexit_fns[g_atexit_count] = (void (*)(void))0;
        if (fn) fn();
    }
}

void df_exit(int status) {
    df_run_atexit_handlers();
    (void)df_raw_syscall6(SHIM_SYS_TASK_EXIT, (uint64_t)(int64_t)status, 0, 0, 0, 0, 0);
}

/* =========================================================================
 * 2. Unified 256-Entry FD Table with Refcounted Open File Descriptions
 * ========================================================================= */
enum {
    DF_DESC_FREE        = 0,
    DF_DESC_CONSOLE_IN  = 1,
    DF_DESC_CONSOLE_OUT = 2,
    DF_DESC_FILE        = 3,
    DF_DESC_PIPE_READ   = 4,
    DF_DESC_PIPE_WRITE  = 5,
    DF_DESC_SOCKET      = 6,
};

typedef struct df_file_desc {
    int      kind;
    uint32_t refcount;
    df_cap_t cap;
    int      flags;
    uint64_t offset;
    char     path[128];
} df_file_desc_t;

static df_file_desc_t g_descs[DF_MAX_FDS];
static int            g_fd_map[DF_MAX_FDS];
static int            g_fd_inited = 0;

static void fd_ensure_init(void) {
    if (g_fd_inited) return;
    df_c_memset(g_descs, 0, sizeof(g_descs));
    for (int i = 0; i < DF_MAX_FDS; ++i) g_fd_map[i] = -1;

    g_descs[0].kind = DF_DESC_CONSOLE_IN;
    g_descs[0].refcount = 1;
    g_descs[0].flags = DF_POSIX_O_RDONLY;
    g_fd_map[0] = 0;

    g_descs[1].kind = DF_DESC_CONSOLE_OUT;
    g_descs[1].refcount = 1;
    g_descs[1].flags = DF_POSIX_O_WRONLY;
    g_fd_map[1] = 1;

    g_descs[2].kind = DF_DESC_CONSOLE_OUT;
    g_descs[2].refcount = 1;
    g_descs[2].flags = DF_POSIX_O_WRONLY;
    g_fd_map[2] = 2;

    g_fd_inited = 1;
}

static int alloc_desc_slot(int kind, df_cap_t cap, int flags, const char* path) {
    for (int i = 0; i < DF_MAX_FDS; ++i) {
        if (g_descs[i].kind == DF_DESC_FREE) {
            g_descs[i].kind = kind;
            g_descs[i].refcount = 1;
            g_descs[i].cap = cap;
            g_descs[i].flags = flags;
            g_descs[i].offset = 0;
            g_descs[i].path[0] = '\0';
            if (path) {
                size_t len = df_c_strlen(path);
                if (len >= sizeof(g_descs[i].path)) len = sizeof(g_descs[i].path) - 1u;
                df_c_memcpy(g_descs[i].path, path, len);
                g_descs[i].path[len] = '\0';
            }
            return i;
        }
    }
    return -1;
}

static int alloc_fd_slot(int min_fd) {
    for (int fd = min_fd; fd < DF_MAX_FDS; ++fd) {
        if (g_fd_map[fd] < 0) return fd;
    }
    return -1;
}

static df_file_desc_t* get_fd_desc(int fd) {
    fd_ensure_init();
    if (fd < 0 || fd >= DF_MAX_FDS) return (df_file_desc_t*)0;
    int idx = g_fd_map[fd];
    if (idx < 0 || idx >= DF_MAX_FDS) return (df_file_desc_t*)0;
    if (g_descs[idx].kind == DF_DESC_FREE) return (df_file_desc_t*)0;
    return &g_descs[idx];
}

static void release_desc_idx(int idx) {
    if (idx < 0 || idx >= DF_MAX_FDS) return;
    df_file_desc_t* d = &g_descs[idx];
    if (d->kind == DF_DESC_FREE) return;
    if (d->refcount > 1u) {
        d->refcount--;
        return;
    }
    if (d->kind == DF_DESC_FILE || d->kind == DF_DESC_PIPE_READ || d->kind == DF_DESC_PIPE_WRITE) {
        (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, d->cap, 0, 0, 0, 0, 0);
    } else if (d->kind == DF_DESC_SOCKET) {
        (void)df_raw_syscall6(SHIM_SYS_NET_CLOSE, d->cap, 0, 0, 0, 0, 0);
    }
    df_c_memset(d, 0, sizeof(*d));
}

/* =========================================================================
 * 3. File, Pipe, Dup & Directory Operations
 * ========================================================================= */
int df_open(const char* path, int flags) {
    fd_ensure_init();
    if (!path || path[0] == '\0') {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    uint64_t kflags = 0;
    int acc = flags & DF_POSIX_O_ACCMODE;
    if (acc == DF_POSIX_O_RDONLY) kflags = SHIM_K_O_READ;
    else if (acc == DF_POSIX_O_WRONLY) kflags = SHIM_K_O_WRITE;
    else if (acc == DF_POSIX_O_RDWR) kflags = SHIM_K_O_READ | SHIM_K_O_WRITE;
    else kflags = SHIM_K_O_READ;

    if (flags & DF_POSIX_O_CREAT) kflags |= SHIM_K_O_CREATE | SHIM_K_O_WRITE;
    if (flags & DF_POSIX_O_TRUNC) kflags |= SHIM_K_O_TRUNC;

    df_ssize_t cap = df_raw_syscall6(
        SHIM_SYS_FS_OPEN,
        (uint64_t)(uintptr_t)path,
        df_c_strlen(path),
        kflags,
        0, 0, 0
    );
    if (cap < 0) return (int)df_ret_errno(cap);

    int fd = alloc_fd_slot(0);
    int desc_idx = (fd >= 0) ? alloc_desc_slot(DF_DESC_FILE, (df_cap_t)cap, flags, path) : -1;
    if (fd < 0 || desc_idx < 0) {
        (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, (uint64_t)cap, 0, 0, 0, 0, 0);
        *df_errno() = DF_EMFILE;
        return -1;
    }
    g_fd_map[fd] = desc_idx;

    if (flags & DF_POSIX_O_APPEND) {
        df_ssize_t end_off = df_raw_syscall6(
            SHIM_SYS_FS_SEEK, (uint64_t)cap, 0, DF_POSIX_SEEK_END, 0, 0, 0
        );
        if (end_off >= 0) {
            g_descs[desc_idx].offset = (uint64_t)end_off;
        }
    }
    return fd;
}

int df_close(int fd) {
    fd_ensure_init();
    if (fd < 0 || fd >= DF_MAX_FDS || g_fd_map[fd] < 0) {
        *df_errno() = DF_EBADF;
        return -1;
    }
    int idx = g_fd_map[fd];
    g_fd_map[fd] = -1;
    release_desc_idx(idx);
    return 0;
}

df_ssize_t df_read(int fd, void* buf, size_t count) {
    df_file_desc_t* d = get_fd_desc(fd);
    if (!d) {
        *df_errno() = DF_EBADF;
        return -1;
    }
    if (!buf && count > 0) {
        *df_errno() = DF_EFAULT;
        return -1;
    }
    if (d->kind == DF_DESC_CONSOLE_IN) {
        return df_ret_errno(df_raw_syscall6(
            SHIM_SYS_DEBUG_READ, (uint64_t)(uintptr_t)buf, count, 1, 0, 0, 0
        ));
    }
    if (d->kind == DF_DESC_PIPE_READ) {
        return df_ret_errno(df_raw_syscall6(
            SHIM_SYS_FS_READ, d->cap, (uint64_t)(uintptr_t)buf, count, 0, 0, 0
        ));
    }
    if (d->kind == DF_DESC_FILE) {
        /* Pass UINT64_MAX so kernel reads from & advances its tracked file cursor */
        df_ssize_t n = df_raw_syscall6(
            SHIM_SYS_FS_READ, d->cap, (uint64_t)(uintptr_t)buf, count, UINT64_MAX, 0, 0
        );
        if (n > 0) d->offset += (uint64_t)n;
        return df_ret_errno(n);
    }
    if (d->kind == DF_DESC_SOCKET) {
        return df_ret_errno(df_raw_syscall6(
            SHIM_SYS_NET_RECV, d->cap, (uint64_t)(uintptr_t)buf, count, 0, 0, 0
        ));
    }
    *df_errno() = DF_EBADF;
    return -1;
}

df_ssize_t df_write(int fd, const void* buf, size_t count) {
    df_file_desc_t* d = get_fd_desc(fd);
    if (!d) {
        *df_errno() = DF_EBADF;
        return -1;
    }
    if (!buf && count > 0) {
        *df_errno() = DF_EFAULT;
        return -1;
    }
    if (d->kind == DF_DESC_CONSOLE_OUT) {
        return df_ret_errno(df_raw_syscall6(
            SHIM_SYS_DEBUG_WRITE, (uint64_t)(uintptr_t)buf, count, 0, 0, 0, 0
        ));
    }
    if (d->kind == DF_DESC_PIPE_WRITE) {
        return df_ret_errno(df_raw_syscall6(
            SHIM_SYS_FS_WRITE, d->cap, (uint64_t)(uintptr_t)buf, count, 0, 0, 0
        ));
    }
    if (d->kind == DF_DESC_FILE) {
        if (d->flags & DF_POSIX_O_APPEND) {
            df_ssize_t end_off = df_raw_syscall6(
                SHIM_SYS_FS_SEEK, d->cap, 0, DF_POSIX_SEEK_END, 0, 0, 0
            );
            if (end_off >= 0) d->offset = (uint64_t)end_off;
        }
        df_ssize_t n = df_raw_syscall6(
            SHIM_SYS_FS_WRITE, d->cap, (uint64_t)(uintptr_t)buf, count, 0, 0, 0
        );
        if (n > 0) d->offset += (uint64_t)n;
        return df_ret_errno(n);
    }
    if (d->kind == DF_DESC_SOCKET) {
        return df_ret_errno(df_raw_syscall6(
            SHIM_SYS_NET_SEND, d->cap, (uint64_t)(uintptr_t)buf, count, 0, 0, 0
        ));
    }
    *df_errno() = DF_EBADF;
    return -1;
}

df_off_t df_lseek(int fd, df_off_t offset, int whence) {
    df_file_desc_t* d = get_fd_desc(fd);
    if (!d) {
        *df_errno() = DF_EBADF;
        return -1;
    }
    if (d->kind == DF_DESC_PIPE_READ || d->kind == DF_DESC_PIPE_WRITE ||
        d->kind == DF_DESC_CONSOLE_IN || d->kind == DF_DESC_CONSOLE_OUT ||
        d->kind == DF_DESC_SOCKET) {
        *df_errno() = DF_ESPIPE;
        return -1;
    }
    df_ssize_t r = df_raw_syscall6(
        SHIM_SYS_FS_SEEK, d->cap, (uint64_t)offset, (uint64_t)(uint32_t)whence, 0, 0, 0
    );
    if (r < 0) return (df_off_t)df_ret_errno(r);
    d->offset = (uint64_t)r;
    return (df_off_t)r;
}

int df_ftruncate(int fd, df_off_t length) {
    df_file_desc_t* d = get_fd_desc(fd);
    if (!d || d->kind != DF_DESC_FILE) {
        *df_errno() = DF_EBADF;
        return -1;
    }
    if (length < 0) {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    return (int)df_ret_errno(
        df_raw_syscall6(SHIM_SYS_FS_TRUNCATE, d->cap, (uint64_t)length, 0, 0, 0, 0)
    );
}

static void populate_stat_from_kstat(const char* path, const shim_k_file_stat_t* ks, df_stat_t* out) {
    df_c_memset(out, 0, sizeof(*out));
    out->st_dev = 1;
    out->st_ino = df_hash_path(path);
    out->st_mode = (ks->kind == 2u) ? (DF_S_IFDIR | 0755u) : (DF_S_IFREG | 0644u);
    out->st_nlink = 1;
    out->st_size = (int64_t)ks->size_bytes;
    out->st_blksize = 4096;
    out->st_blocks = (int64_t)((ks->size_bytes + 511u) / 512u);
    out->st_crc32c = ks->crc32c;
}

int df_stat(const char* path, df_stat_t* st) {
    if (!path || !st) {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    shim_k_file_stat_t ks;
    df_c_memset(&ks, 0, sizeof(ks));
    df_ssize_t r = df_raw_syscall6(
        SHIM_SYS_FS_STAT,
        (uint64_t)(uintptr_t)path,
        df_c_strlen(path),
        (uint64_t)(uintptr_t)&ks,
        0, 0, 0
    );
    if (r < 0) return (int)df_ret_errno(r);
    populate_stat_from_kstat(path, &ks, st);
    return 0;
}

int df_fstat(int fd, df_stat_t* st) {
    if (!st) {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    df_file_desc_t* d = get_fd_desc(fd);
    if (!d) {
        *df_errno() = DF_EBADF;
        return -1;
    }
    if (d->kind == DF_DESC_FILE) {
        return df_stat(d->path, st);
    }
    df_c_memset(st, 0, sizeof(*st));
    st->st_dev = 1;
    st->st_ino = (uint64_t)(d->cap ? d->cap : (uint32_t)(fd + 1));
    st->st_nlink = 1;
    st->st_blksize = 4096;
    if (d->kind == DF_DESC_PIPE_READ || d->kind == DF_DESC_PIPE_WRITE) {
        st->st_mode = DF_S_IFIFO | 0600u;
    } else if (d->kind == DF_DESC_SOCKET) {
        st->st_mode = DF_S_IFSOCK | 0600u;
    } else {
        st->st_mode = DF_S_IFCHR | 0620u;
    }
    return 0;
}

int df_pipe(int fds[2]) {
    fd_ensure_init();
    if (!fds) {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    uint32_t pair[2] = { 0u, 0u };
    df_ssize_t r = df_raw_syscall6(
        SHIM_SYS_PIPE_CREATE, (uint64_t)(uintptr_t)pair, 0, 0, 0, 0, 0
    );
    if (r < 0) return (int)df_ret_errno(r);

    int rfd = alloc_fd_slot(0);
    int rdesc = (rfd >= 0) ? alloc_desc_slot(DF_DESC_PIPE_READ, pair[0], DF_POSIX_O_RDONLY, (const char*)0) : -1;
    if (rfd < 0 || rdesc < 0) {
        (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, pair[0], 0, 0, 0, 0, 0);
        (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, pair[1], 0, 0, 0, 0, 0);
        *df_errno() = DF_EMFILE;
        return -1;
    }
    g_fd_map[rfd] = rdesc;

    int wfd = alloc_fd_slot(0);
    int wdesc = (wfd >= 0) ? alloc_desc_slot(DF_DESC_PIPE_WRITE, pair[1], DF_POSIX_O_WRONLY, (const char*)0) : -1;
    if (wfd < 0 || wdesc < 0) {
        g_fd_map[rfd] = -1;
        release_desc_idx(rdesc);
        (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, pair[1], 0, 0, 0, 0, 0);
        *df_errno() = DF_EMFILE;
        return -1;
    }
    g_fd_map[wfd] = wdesc;

    fds[0] = rfd;
    fds[1] = wfd;
    return 0;
}

int df_dup(int oldfd) {
    fd_ensure_init();
    if (oldfd < 0 || oldfd >= DF_MAX_FDS || g_fd_map[oldfd] < 0) {
        *df_errno() = DF_EBADF;
        return -1;
    }
    int newfd = alloc_fd_slot(0);
    if (newfd < 0) {
        *df_errno() = DF_EMFILE;
        return -1;
    }
    int idx = g_fd_map[oldfd];
    g_descs[idx].refcount++;
    g_fd_map[newfd] = idx;
    return newfd;
}

int df_dup2(int oldfd, int newfd) {
    fd_ensure_init();
    if (oldfd < 0 || oldfd >= DF_MAX_FDS || g_fd_map[oldfd] < 0 ||
        newfd < 0 || newfd >= DF_MAX_FDS) {
        *df_errno() = DF_EBADF;
        return -1;
    }
    if (oldfd == newfd) return newfd;
    if (g_fd_map[newfd] >= 0) {
        int prev_idx = g_fd_map[newfd];
        g_fd_map[newfd] = -1;
        release_desc_idx(prev_idx);
    }
    int idx = g_fd_map[oldfd];
    g_descs[idx].refcount++;
    g_fd_map[newfd] = idx;
    return newfd;
}

char* df_getcwd(char* buf, size_t size) {
    if (!buf || size == 0) {
        *df_errno() = DF_EINVAL;
        return (char*)0;
    }
    if (size < 2) {
        *df_errno() = DF_ERANGE;
        return (char*)0;
    }
    df_ssize_t n = df_raw_syscall6(
        SHIM_SYS_FS_GETCWD, (uint64_t)(uintptr_t)buf, size - 1u, 0, 0, 0, 0
    );
    if (n < 0) {
        *df_errno() = (n == -DF_EINVAL) ? DF_ERANGE : (int)(-n);
        return (char*)0;
    }
    buf[(size_t)n] = '\0';
    return buf;
}

int df_chdir(const char* path) {
    if (!path || path[0] == '\0') {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    return (int)df_ret_errno(df_raw_syscall6(
        SHIM_SYS_FS_CHDIR, (uint64_t)(uintptr_t)path, df_c_strlen(path), 0, 0, 0, 0
    ));
}

int df_unlink(const char* path) {
    if (!path || path[0] == '\0') {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    return (int)df_ret_errno(df_raw_syscall6(
        SHIM_SYS_FS_UNLINK, (uint64_t)(uintptr_t)path, df_c_strlen(path), 0, 0, 0, 0
    ));
}

int df_rename(const char* oldpath, const char* newpath) {
    if (!oldpath || !newpath || oldpath[0] == '\0' || newpath[0] == '\0') {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    return (int)df_ret_errno(df_raw_syscall6(
        SHIM_SYS_FS_RENAME,
        (uint64_t)(uintptr_t)oldpath,
        df_c_strlen(oldpath),
        (uint64_t)(uintptr_t)newpath,
        df_c_strlen(newpath),
        0, 0
    ));
}

int df_mkdir(const char* path, uint32_t mode) {
    (void)mode;
    if (!path || path[0] == '\0') {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    return (int)df_ret_errno(df_raw_syscall6(
        SHIM_SYS_FS_MKDIR, (uint64_t)(uintptr_t)path, df_c_strlen(path), 0, 0, 0, 0
    ));
}

/* --- Directory Stream Pool (`opendir` / `readdir` / `closedir`) --- */
#define DF_MAX_DIRS 16
#define DF_DIR_BUF  4096

struct df_dir {
    int         in_use;
    size_t      len;
    size_t      cursor;
    char        buf[DF_DIR_BUF];
    df_dirent_t ent;
};

static struct df_dir g_dirs[DF_MAX_DIRS];

df_DIR* df_opendir(const char* path) {
    if (!path || path[0] == '\0') {
        *df_errno() = DF_EINVAL;
        return (df_DIR*)0;
    }
    struct df_dir* slot = (struct df_dir*)0;
    for (int i = 0; i < DF_MAX_DIRS; ++i) {
        if (!g_dirs[i].in_use) {
            slot = &g_dirs[i];
            break;
        }
    }
    if (!slot) {
        *df_errno() = DF_EMFILE;
        return (df_DIR*)0;
    }
    df_ssize_t n = df_raw_syscall6(
        SHIM_SYS_FS_LIST,
        (uint64_t)(uintptr_t)slot->buf,
        sizeof(slot->buf),
        (uint64_t)(uintptr_t)path,
        df_c_strlen(path),
        0, 0
    );
    if (n < 0) {
        *df_errno() = (int)(-n);
        return (df_DIR*)0;
    }
    slot->in_use = 1;
    slot->len = (size_t)n;
    slot->cursor = 0;
    return slot;
}

df_dirent_t* df_readdir(df_DIR* dirp) {
    if (!dirp || !dirp->in_use) {
        *df_errno() = DF_EBADF;
        return (df_dirent_t*)0;
    }
    while (dirp->cursor < dirp->len &&
           (dirp->buf[dirp->cursor] == '\n' || dirp->buf[dirp->cursor] == '\r')) {
        dirp->cursor++;
    }
    if (dirp->cursor >= dirp->len) {
        return (df_dirent_t*)0;
    }
    size_t start = dirp->cursor;
    while (dirp->cursor < dirp->len && dirp->buf[dirp->cursor] != '\n') {
        dirp->cursor++;
    }
    size_t seg_len = dirp->cursor - start;
    if (dirp->cursor < dirp->len && dirp->buf[dirp->cursor] == '\n') {
        dirp->cursor++;
    }
    uint8_t dtype = DF_DT_REG;
    if (seg_len > 0 && dirp->buf[start + seg_len - 1u] == '/') {
        dtype = DF_DT_DIR;
        seg_len--;
    }
    if (seg_len >= sizeof(dirp->ent.d_name)) {
        seg_len = sizeof(dirp->ent.d_name) - 1u;
    }
    df_c_memcpy(dirp->ent.d_name, &dirp->buf[start], seg_len);
    dirp->ent.d_name[seg_len] = '\0';
    dirp->ent.d_ino = df_hash_path(dirp->ent.d_name);
    dirp->ent.d_type = dtype;
    return &dirp->ent;
}

int df_closedir(df_DIR* dirp) {
    if (!dirp || !dirp->in_use) {
        *df_errno() = DF_EBADF;
        return -1;
    }
    dirp->in_use = 0;
    dirp->len = 0;
    dirp->cursor = 0;
    return 0;
}

/* =========================================================================
 * 4. Zero-Copy File-Backed mmap(fd) (`VmoMapFile = 23`)
 * ========================================================================= */
void* df_mmap_file(void* addr, size_t len, int prot, int flags, int fd, int64_t offset) {
    if (len == 0 || offset < 0) {
        *df_errno() = DF_EINVAL;
        return DF_MMAP_FAILED;
    }
    /* Enforce W^X discipline */
    if ((prot & DF_MMAP_PROT_WRITE) && (prot & DF_MMAP_PROT_EXEC)) {
        *df_errno() = DF_EPERM;
        return DF_MMAP_FAILED;
    }
    uint32_t kprot = 0u;
    if (prot & DF_MMAP_PROT_READ)  kprot |= 1u;
    if (prot & DF_MMAP_PROT_WRITE) kprot |= 2u;
    if (prot & DF_MMAP_PROT_EXEC)  kprot |= 4u;

    /* Anonymous mapping fallback via VmoCreate + VmoMap */
    if ((flags & DF_MMAP_ANONYMOUS) || fd < 0) {
        size_t aligned = (len + 4095u) & ~(size_t)4095u;
        df_ssize_t cap = df_raw_syscall6(SHIM_SYS_VMO_CREATE, aligned, 0, 0, 0, 0, 0);
        if (cap < 0) {
            *df_errno() = (int)(-cap);
            return DF_MMAP_FAILED;
        }
        df_ssize_t va = df_raw_syscall6(SHIM_SYS_VMO_MAP, (uint64_t)cap, kprot, 0, 0, 0, 0);
        if (va < 0) {
            (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, (uint64_t)cap, 0, 0, 0, 0, 0);
            *df_errno() = (int)(-va);
            return DF_MMAP_FAILED;
        }
        return (void*)(uintptr_t)va;
    }

    df_file_desc_t* d = get_fd_desc(fd);
    if (!d || d->kind != DF_DESC_FILE) {
        *df_errno() = DF_EBADF;
        return DF_MMAP_FAILED;
    }

    df_ssize_t va = df_raw_syscall6(
        SHIM_SYS_VMO_MAP_FILE,
        d->cap,
        (uint64_t)offset,
        (uint64_t)len,
        (uint64_t)kprot,
        (uint64_t)(uintptr_t)addr,
        0
    );
    if (va < 0) {
        *df_errno() = (int)(-va);
        return DF_MMAP_FAILED;
    }
    return (void*)(uintptr_t)va;
}

int df_munmap_file(void* addr, size_t len) {
    if (!addr || len == 0) {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    return (int)df_ret_errno(df_raw_syscall6(
        SHIM_SYS_VMO_UNMAP, (uint64_t)(uintptr_t)addr, (uint64_t)len, 0, 0, 0, 0
    ));
}

/* =========================================================================
 * 5. Fast Fork-Free posix_spawn + waitpid (`TaskSpawnEx = 27`, `TaskWait = 14`)
 * ========================================================================= */
int df_posix_spawn_file_actions_init(df_posix_spawn_file_actions_t* fa) {
    if (!fa) return DF_EINVAL;
    df_c_memset(fa, 0, sizeof(*fa));
    return 0;
}

int df_posix_spawn_file_actions_destroy(df_posix_spawn_file_actions_t* fa) {
    if (!fa) return DF_EINVAL;
    fa->count = 0;
    return 0;
}

int df_posix_spawn_file_actions_adddup2(df_posix_spawn_file_actions_t* fa, int fd, int newfd) {
    if (!fa || fd < 0 || fd >= DF_MAX_FDS || newfd < 0 || newfd >= DF_MAX_FDS) {
        return DF_EBADF;
    }
    if (fa->count >= DF_SPAWN_MAX_ACTIONS) return DF_ENOMEM;
    df_spawn_file_action_t* act = &fa->actions[fa->count++];
    df_c_memset(act, 0, sizeof(*act));
    act->kind = DF_FA_DUP2;
    act->src_fd = fd;
    act->fd = newfd;
    return 0;
}

int df_posix_spawn_file_actions_addclose(df_posix_spawn_file_actions_t* fa, int fd) {
    if (!fa || fd < 0 || fd >= DF_MAX_FDS) return DF_EBADF;
    if (fa->count >= DF_SPAWN_MAX_ACTIONS) return DF_ENOMEM;
    df_spawn_file_action_t* act = &fa->actions[fa->count++];
    df_c_memset(act, 0, sizeof(*act));
    act->kind = DF_FA_CLOSE;
    act->fd = fd;
    return 0;
}

int df_posix_spawn_file_actions_addopen(
    df_posix_spawn_file_actions_t* fa, int fd, const char* path, int oflag, uint32_t mode
) {
    if (!fa || !path || fd < 0 || fd >= DF_MAX_FDS) return DF_EINVAL;
    if (fa->count >= DF_SPAWN_MAX_ACTIONS) return DF_ENOMEM;
    df_spawn_file_action_t* act = &fa->actions[fa->count++];
    df_c_memset(act, 0, sizeof(*act));
    act->kind = DF_FA_OPEN;
    act->fd = fd;
    act->oflag = oflag;
    act->mode = mode;
    size_t len = df_c_strlen(path);
    if (len >= sizeof(act->path)) len = sizeof(act->path) - 1u;
    df_c_memcpy(act->path, path, len);
    act->path[len] = '\0';
    return 0;
}

static uint32_t fd_to_stdio_cap(int fd) {
    df_file_desc_t* d = get_fd_desc(fd);
    if (!d) return 0u;
    if (d->kind == DF_DESC_CONSOLE_IN || d->kind == DF_DESC_CONSOLE_OUT) return 0u;
    return d->cap;
}

int df_posix_spawn(
    int* pid,
    const char* path,
    const df_posix_spawn_file_actions_t* file_actions,
    char* const argv[],
    char* const envp[]
) {
    fd_ensure_init();
    if (!path || path[0] == '\0') {
        *df_errno() = DF_EINVAL;
        return DF_EINVAL;
    }

    char argv_buf[128];
    size_t argv_len = 0;
    if (argv) {
        for (size_t i = 0; argv[i] != (char*)0; ++i) {
            size_t alen = df_c_strlen(argv[i]);
            if (argv_len > 0 && argv_len < sizeof(argv_buf)) {
                argv_buf[argv_len++] = ' ';
            }
            if (argv_len + alen > sizeof(argv_buf)) {
                alen = sizeof(argv_buf) - argv_len;
            }
            if (alen > 0) {
                df_c_memcpy(&argv_buf[argv_len], argv[i], alen);
                argv_len += alen;
            }
        }
    }

    char envp_buf[256];
    size_t envp_len = 0;
    if (envp) {
        for (size_t i = 0; envp[i] != (char*)0; ++i) {
            size_t elen = df_c_strlen(envp[i]);
            if (envp_len + elen + 1u > sizeof(envp_buf)) break;
            df_c_memcpy(&envp_buf[envp_len], envp[i], elen);
            envp_len += elen;
            envp_buf[envp_len++] = '\0';
        }
    }

    uint32_t stdio_h[3];
    stdio_h[0] = fd_to_stdio_cap(0);
    stdio_h[1] = fd_to_stdio_cap(1);
    stdio_h[2] = fd_to_stdio_cap(2);

    int temp_fds[DF_SPAWN_MAX_ACTIONS];
    uint32_t temp_fd_count = 0;
    int err = 0;

    if (file_actions) {
        for (uint32_t i = 0; i < file_actions->count && i < DF_SPAWN_MAX_ACTIONS; ++i) {
            const df_spawn_file_action_t* act = &file_actions->actions[i];
            if (act->kind == DF_FA_DUP2) {
                df_file_desc_t* sd = get_fd_desc(act->src_fd);
                if (!sd) {
                    err = DF_EBADF;
                    break;
                }
                if (act->fd >= 0 && act->fd < 3) {
                    stdio_h[act->fd] = (sd->kind == DF_DESC_CONSOLE_IN || sd->kind == DF_DESC_CONSOLE_OUT)
                        ? 0u : sd->cap;
                }
            } else if (act->kind == DF_FA_CLOSE) {
                if (act->fd >= 0 && act->fd < 3) {
                    stdio_h[act->fd] = 0xFFFFFFFFu;
                }
            } else if (act->kind == DF_FA_OPEN) {
                int tfd = df_open(act->path, act->oflag);
                if (tfd < 0) {
                    err = *df_errno();
                    break;
                }
                temp_fds[temp_fd_count++] = tfd;
                if (act->fd >= 0 && act->fd < 3) {
                    stdio_h[act->fd] = fd_to_stdio_cap(tfd);
                }
            }
        }
    }

    df_ssize_t r = 0;
    if (err == 0) {
        df_spawn_ex_desc_t desc;
        df_c_memset(&desc, 0, sizeof(desc));
        desc.path_ptr = (uint64_t)(uintptr_t)path;
        desc.path_len = df_c_strlen(path);
        desc.argv_ptr = argv_len ? (uint64_t)(uintptr_t)argv_buf : 0u;
        desc.argv_len = argv_len;
        desc.envp_ptr = envp_len ? (uint64_t)(uintptr_t)envp_buf : 0u;
        desc.envp_len = envp_len;
        desc.stdin_h  = stdio_h[0];
        desc.stdout_h = stdio_h[1];
        desc.stderr_h = stdio_h[2];

        r = df_raw_syscall6(
            SHIM_SYS_TASK_SPAWN_EX, (uint64_t)(uintptr_t)&desc, 0, 0, 0, 0, 0
        );
        if (r < 0) err = (int)(-r);
    }

    for (uint32_t i = 0; i < temp_fd_count; ++i) {
        (void)df_close(temp_fds[i]);
    }

    if (err != 0) {
        *df_errno() = err;
        return err;
    }
    if (pid) *pid = (int)r;
    return 0;
}

int df_waitpid(int pid, int* status, int options) {
    uint64_t target = (pid <= 0) ? 0u : (uint64_t)(uint32_t)pid;
    for (;;) {
        df_ssize_t r = df_raw_syscall6(SHIM_SYS_TASK_WAIT, target, 0, 0, 0, 0, 0);
        if (r == -DF_EAGAIN) {
            if (options & DF_WNOHANG) return 0;
            (void)df_raw_syscall6(SHIM_SYS_TASK_YIELD, 0, 0, 0, 0, 0, 0);
            continue;
        }
        if (r < 0) {
            *df_errno() = (int)(-r);
            return -1;
        }
        if (status) {
            *status = ((int)(r & 0xFF) << 8);
        }
        return (pid > 0) ? pid : 1;
    }
}

/* =========================================================================
 * 6. Shared-Address-Space Threads (`ThreadCreate = 15`, `ThreadJoin = 26`)
 * ========================================================================= */
#define DF_MAX_THREADS        64
#define DF_THREAD_STACK_BYTES 65536u
#define DF_THREAD_TLS_BYTES   4096u

typedef struct df_thread_slot {
    uint32_t        in_use;
    uint64_t        tid;
    df_cap_t        stack_cap;
    void*           stack_va;
    size_t          stack_size;
    df_cap_t        tls_cap;
    df_tls_block_t* tls;
} df_thread_slot_t;

static df_thread_slot_t g_threads[DF_MAX_THREADS];

static void df_thread_trampoline(void* raw_tls) {
    df_tls_block_t* tls = (df_tls_block_t*)raw_tls;
    void* rv = (void*)0;
    if (tls && tls->start_fn) {
        rv = tls->start_fn(tls->start_arg);
        tls->retval = rv;
        __atomic_store_n(&tls->done, 1, __ATOMIC_RELEASE);
    }
    (void)df_raw_syscall6(SHIM_SYS_TASK_EXIT, (uint64_t)(uintptr_t)rv, 0, 0, 0, 0, 0);
}

int df_pthread_create(uint64_t* tid_out, df_thread_start_fn entry, void* arg) {
    if (!tid_out || !entry) {
        *df_errno() = DF_EINVAL;
        return DF_EINVAL;
    }

    /* Claim a thread table slot atomically */
    int slot_idx = -1;
    for (int i = 0; i < DF_MAX_THREADS; ++i) {
        uint32_t expected = 0u;
        if (__atomic_compare_exchange_n(
                &g_threads[i].in_use, &expected, 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx < 0) {
        *df_errno() = DF_EAGAIN;
        return DF_EAGAIN;
    }

    /* 1. Allocate thread stack VMO */
    df_ssize_t stack_cap = df_raw_syscall6(
        SHIM_SYS_VMO_CREATE, DF_THREAD_STACK_BYTES, 0, 0, 0, 0, 0
    );
    if (stack_cap < 0) {
        __atomic_store_n(&g_threads[slot_idx].in_use, 0u, __ATOMIC_RELEASE);
        *df_errno() = (int)(-stack_cap);
        return (int)(-stack_cap);
    }
    df_ssize_t stack_va = df_raw_syscall6(
        SHIM_SYS_VMO_MAP, (uint64_t)stack_cap, DF_MMAP_PROT_READ | DF_MMAP_PROT_WRITE, 0, 0, 0, 0
    );
    if (stack_va < 0) {
        (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, (uint64_t)stack_cap, 0, 0, 0, 0, 0);
        __atomic_store_n(&g_threads[slot_idx].in_use, 0u, __ATOMIC_RELEASE);
        *df_errno() = (int)(-stack_va);
        return (int)(-stack_va);
    }

    /* 2. Allocate per-thread TLS block VMO */
    df_ssize_t tls_cap = df_raw_syscall6(
        SHIM_SYS_VMO_CREATE, DF_THREAD_TLS_BYTES, 0, 0, 0, 0, 0
    );
    if (tls_cap < 0) {
        (void)df_raw_syscall6(SHIM_SYS_VMO_UNMAP, (uint64_t)stack_va, DF_THREAD_STACK_BYTES, 0, 0, 0, 0);
        (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, (uint64_t)stack_cap, 0, 0, 0, 0, 0);
        __atomic_store_n(&g_threads[slot_idx].in_use, 0u, __ATOMIC_RELEASE);
        *df_errno() = (int)(-tls_cap);
        return (int)(-tls_cap);
    }
    df_ssize_t tls_va = df_raw_syscall6(
        SHIM_SYS_VMO_MAP, (uint64_t)tls_cap, DF_MMAP_PROT_READ | DF_MMAP_PROT_WRITE, 0, 0, 0, 0
    );
    if (tls_va < 0) {
        (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, (uint64_t)tls_cap, 0, 0, 0, 0, 0);
        (void)df_raw_syscall6(SHIM_SYS_VMO_UNMAP, (uint64_t)stack_va, DF_THREAD_STACK_BYTES, 0, 0, 0, 0);
        (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, (uint64_t)stack_cap, 0, 0, 0, 0, 0);
        __atomic_store_n(&g_threads[slot_idx].in_use, 0u, __ATOMIC_RELEASE);
        *df_errno() = (int)(-tls_va);
        return (int)(-tls_va);
    }

    df_tls_block_t* tls = (df_tls_block_t*)(uintptr_t)tls_va;
    df_c_memset(tls, 0, sizeof(*tls));
    tls->self = tls;
    tls->start_fn = entry;
    tls->start_arg = arg;

    uint64_t stack_top = ((uint64_t)(uintptr_t)stack_va + DF_THREAD_STACK_BYTES) & ~(uint64_t)15u;

    /* Populate slot metadata before launching thread so concurrent join sees valid pointers */
    g_threads[slot_idx].stack_cap = (df_cap_t)stack_cap;
    g_threads[slot_idx].stack_va = (void*)(uintptr_t)stack_va;
    g_threads[slot_idx].stack_size = DF_THREAD_STACK_BYTES;
    g_threads[slot_idx].tls_cap = (df_cap_t)tls_cap;
    g_threads[slot_idx].tls = tls;

    df_ssize_t tid = df_raw_syscall6(
        SHIM_SYS_THREAD_CREATE,
        (uint64_t)(uintptr_t)df_thread_trampoline,
        stack_top,
        (uint64_t)(uintptr_t)tls,
        (uint64_t)(uintptr_t)tls,
        0, 0
    );
    if (tid < 0) {
        (void)df_raw_syscall6(SHIM_SYS_VMO_UNMAP, (uint64_t)tls_va, DF_THREAD_TLS_BYTES, 0, 0, 0, 0);
        (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, (uint64_t)tls_cap, 0, 0, 0, 0, 0);
        (void)df_raw_syscall6(SHIM_SYS_VMO_UNMAP, (uint64_t)stack_va, DF_THREAD_STACK_BYTES, 0, 0, 0, 0);
        (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, (uint64_t)stack_cap, 0, 0, 0, 0, 0);
        __atomic_store_n(&g_threads[slot_idx].in_use, 0u, __ATOMIC_RELEASE);
        *df_errno() = (int)(-tid);
        return (int)(-tid);
    }

    tls->tid = (uint64_t)tid;
    __atomic_store_n(&g_threads[slot_idx].tid, (uint64_t)tid, __ATOMIC_RELEASE);
    *tid_out = (uint64_t)tid;
    return 0;
}

int df_pthread_join(uint64_t tid, void** retval) {
    if (tid == 0) {
        *df_errno() = DF_EINVAL;
        return DF_EINVAL;
    }
    df_ssize_t r;
    for (;;) {
        r = df_raw_syscall6(SHIM_SYS_THREAD_JOIN, tid, 0, 0, 0, 0, 0);
        if (r == -DF_EAGAIN) {
            (void)df_raw_syscall6(SHIM_SYS_TASK_YIELD, 0, 0, 0, 0, 0, 0);
            continue;
        }
        if (r < 0) {
            *df_errno() = (int)(-r);
            return (int)(-r);
        }
        break;
    }

    void* rv = (void*)(uintptr_t)r;
    for (int i = 0; i < DF_MAX_THREADS; ++i) {
        if (__atomic_load_n(&g_threads[i].in_use, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&g_threads[i].tid, __ATOMIC_ACQUIRE) == tid) {
            df_tls_block_t* tls = g_threads[i].tls;
            if (tls && __atomic_load_n(&tls->done, __ATOMIC_ACQUIRE)) {
                rv = tls->retval;
            }
            if (g_threads[i].tls) {
                (void)df_raw_syscall6(
                    SHIM_SYS_VMO_UNMAP, (uint64_t)(uintptr_t)g_threads[i].tls,
                    DF_THREAD_TLS_BYTES, 0, 0, 0, 0
                );
                (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, g_threads[i].tls_cap, 0, 0, 0, 0, 0);
            }
            if (g_threads[i].stack_va) {
                (void)df_raw_syscall6(
                    SHIM_SYS_VMO_UNMAP, (uint64_t)(uintptr_t)g_threads[i].stack_va,
                    g_threads[i].stack_size, 0, 0, 0, 0
                );
                (void)df_raw_syscall6(SHIM_SYS_FS_CLOSE, g_threads[i].stack_cap, 0, 0, 0, 0, 0);
            }
            g_threads[i].tid = 0;
            g_threads[i].stack_va = (void*)0;
            g_threads[i].tls = (df_tls_block_t*)0;
            __atomic_store_n(&g_threads[i].in_use, 0u, __ATOMIC_RELEASE);
            break;
        }
    }
    if (retval) *retval = rv;
    return 0;
}

/* =========================================================================
 * 7. Structured Crash / Signal Bridge (`FaultHandlerRegister = 28`)
 * ========================================================================= */
static df_sighandler_t g_sig_handlers[DF_NSIG];
static uint64_t        g_sig_fault_mask = 0u;

static void df_fault_trampoline(int sig, uint64_t fault_addr, uint64_t fault_ip) {
    (void)fault_addr;
    (void)fault_ip;
    if (sig > 0 && sig < DF_NSIG) {
        df_sighandler_t h = g_sig_handlers[sig];
        if (h == DF_SIG_IGN) return;
        if (h != DF_SIG_DFL && h != DF_SIG_ERR) {
            h(sig);
            return;
        }
    }
    (void)df_raw_syscall6(SHIM_SYS_TASK_EXIT, (uint64_t)(128 + sig), 0, 0, 0, 0, 0);
}

int df_sigaction_ex(int sig, df_sighandler_t handler, df_sighandler_t* old_handler) {
    if (sig <= 0 || sig >= DF_NSIG || sig == DF_SIGKILL) {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    if (old_handler) {
        *old_handler = g_sig_handlers[sig];
    }
    if (handler == DF_SIG_ERR) {
        *df_errno() = DF_EINVAL;
        return -1;
    }

    uint64_t next_mask = g_sig_fault_mask;
    if (handler == DF_SIG_DFL) {
        next_mask &= ~(1ULL << (uint32_t)sig);
    } else {
        next_mask |= (1ULL << (uint32_t)sig);
    }

    uint64_t handler_va = next_mask ? (uint64_t)(uintptr_t)df_fault_trampoline : 0u;
    df_ssize_t r = df_raw_syscall6(
        SHIM_SYS_FAULT_HANDLER_REG, handler_va, 0, next_mask, 0, 0, 0
    );
    if (r < 0) {
        *df_errno() = (int)(-r);
        return -1;
    }

    g_sig_handlers[sig] = handler;
    g_sig_fault_mask = next_mask;
    return 0;
}

int df_sigaction(int sig, df_sighandler_t handler) {
    return df_sigaction_ex(sig, handler, (df_sighandler_t*)0);
}

df_sighandler_t df_sigget(int sig) {
    if (sig <= 0 || sig >= DF_NSIG) {
        *df_errno() = DF_EINVAL;
        return DF_SIG_ERR;
    }
    return g_sig_handlers[sig];
}

df_sighandler_t df_signal(int sig, df_sighandler_t handler) {
    df_sighandler_t prev = DF_SIG_DFL;
    if (df_sigaction_ex(sig, handler, &prev) < 0) {
        return DF_SIG_ERR;
    }
    return prev;
}

int df_raise(int sig) {
    if (sig <= 0 || sig >= DF_NSIG) {
        *df_errno() = DF_EINVAL;
        return -1;
    }
    df_sighandler_t h = g_sig_handlers[sig];
    if (h == DF_SIG_IGN) return 0;
    if (h != DF_SIG_DFL && h != DF_SIG_ERR) {
        h(sig);
        return 0;
    }
    if (sig == DF_SIGCHLD) return 0;
    (void)df_raw_syscall6(SHIM_SYS_TASK_EXIT, (uint64_t)(128 + sig), 0, 0, 0, 0, 0);
    return 0;
}

#ifndef DINOFORGE_HOST_TEST
/* Standard POSIX unprefixed C symbols for freestanding DinoForgeOS binaries */
int open(const char* path, int flags, ...) { return df_open(path, flags); }
df_ssize_t read(int fd, void* buf, size_t count) { return df_read(fd, buf, count); }
df_ssize_t write(int fd, const void* buf, size_t count) { return df_write(fd, buf, count); }
int close(int fd) { return df_close(fd); }
df_off_t lseek(int fd, df_off_t offset, int whence) { return df_lseek(fd, offset, whence); }
#endif

#ifdef DINOFORGE_HOST_TEST
void df_posix_reset_state(void) {
    df_c_memset(g_descs, 0, sizeof(g_descs));
    for (int i = 0; i < DF_MAX_FDS; ++i) g_fd_map[i] = -1;
    g_fd_inited = 0;
    df_c_memset(g_dirs, 0, sizeof(g_dirs));
    df_c_memset(g_threads, 0, sizeof(g_threads));
    df_c_memset(g_sig_handlers, 0, sizeof(g_sig_handlers));
    g_sig_fault_mask = 0u;
    df_c_memset(g_atexit_fns, 0, sizeof(g_atexit_fns));
    g_atexit_count = 0u;
    g_host_tls_errno = 0;
}
#endif
