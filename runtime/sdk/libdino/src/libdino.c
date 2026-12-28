/*
 * libdino — Zero-glibc C/C++23 runtime bridging coalescing free-list malloc/realloc/free,
 * errno, POSIX fds, stdio, string/formatting, and sockets straight onto DinoForgeOS capabilities.
 */
#include <libdino.h>

int errno = 0;

static df_ssize_t set_errno_if_neg(df_ssize_t r) {
    if (r < 0) {
        errno = (int)(-r);
        return -1;
    }
    return r;
}

/* --- Widest-width 64B-aligned memory & string routines (auto-vectorized to AVX-512 / AVX2 / NEON) --- */
void* memcpy(void* dst, const void* src, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    while (n >= 64) {
        uint64_t* d64 = (uint64_t*)d;
        const uint64_t* s64 = (const uint64_t*)s;
        d64[0] = s64[0]; d64[1] = s64[1]; d64[2] = s64[2]; d64[3] = s64[3];
        d64[4] = s64[4]; d64[5] = s64[5]; d64[6] = s64[6]; d64[7] = s64[7];
        d += 64; s += 64; n -= 64;
    }
    while (n >= 8) {
        *(uint64_t*)d = *(const uint64_t*)s;
        d += 8; s += 8; n -= 8;
    }
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

void* memset(void* dst, int c, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    uint64_t fill = (uint64_t)(uint8_t)c;
    fill |= fill << 8; fill |= fill << 16; fill |= fill << 32;
    while (n >= 64) {
        uint64_t* d64 = (uint64_t*)d;
        d64[0] = fill; d64[1] = fill; d64[2] = fill; d64[3] = fill;
        d64[4] = fill; d64[5] = fill; d64[6] = fill; d64[7] = fill;
        d += 64; n -= 64;
    }
    while (n >= 8) {
        *(uint64_t*)d = fill;
        d += 8; n -= 8;
    }
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)c;
    return dst;
}

void* memmove(void* dst, const void* src, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    if (d < s || d >= s + n) {
        return memcpy(dst, src, n);
    } else if (d > s) {
        while (n >= 8) {
            n -= 8;
            *(uint64_t*)(d + n) = *(const uint64_t*)(s + n);
        }
        for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
    }
    return dst;
}

size_t strlen(const char* s) {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

int strcmp(const char* a, const char* b) {
    while (*a && (*a == *b)) { ++a; ++b; }
    return (int)(uint8_t)(*a) - (int)(uint8_t)(*b);
}

int strncmp(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (a[i] != b[i] || a[i] == '\0') {
            return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
        }
    }
    return 0;
}

char* strchr(const char* s, int c) {
    if (!s) return (char*)0;
    char target = (char)c;
    while (*s) {
        if (*s == target) return (char*)s;
        ++s;
    }
    return target == '\0' ? (char*)s : (char*)0;
}

char* strstr(const char* haystack, const char* needle) {
    if (!haystack || !needle) return (char*)0;
    if (*needle == '\0') return (char*)haystack;
    size_t nlen = strlen(needle);
    for (const char* p = haystack; *p; ++p) {
        if (*p == *needle && strncmp(p, needle, nlen) == 0) {
            return (char*)p;
        }
    }
    return (char*)0;
}

/* =========================================================================
 * Real Coalescing Free-List Heap Allocator (malloc/calloc/realloc/free)
 * backed by VMO growth (`DF_SYS_VMO_CREATE` + `DF_SYS_VMO_MAP`).
 *
 * Every block header is exactly 64 bytes and every payload is rounded up to
 * 64-byte granularity, giving automatic 64B AVX-512/NEON/DMA alignment AND
 * O(1) forward/backward coalescing with zero hidden alignment tags!
 * ========================================================================= */
#define DF_BLOCK_MAGIC 0x44464D45u /* "DFME" */
#define DF_BLOCK_USED  (1u << 0)
#define DF_BLOCK_LAST  (1u << 1)
#define DF_BLOCK_ALIGN 64u

typedef struct df_block {
    uint32_t         magic;
    uint32_t         flags;
    size_t           size;      /* payload bytes following this 64B header */
    struct df_block* prev_phys; /* previous adjacent block in the same VMO arena */
    struct df_block* next_free; /* intrusive doubly-linked free list */
    struct df_block* prev_free;
    size_t           _pad[3];
} df_block_t;

_Static_assert(sizeof(df_block_t) == 64, "df_block_t must be 64 bytes");

static df_block_t* g_free_head = (df_block_t*)0;

static inline df_block_t* block_next_phys(df_block_t* b) {
    if (!b || (b->flags & DF_BLOCK_LAST)) return (df_block_t*)0;
    return (df_block_t*)((uint8_t*)(b + 1) + b->size);
}

static void freelist_insert(df_block_t* b) {
    b->prev_free = (df_block_t*)0;
    b->next_free = g_free_head;
    if (g_free_head) {
        g_free_head->prev_free = b;
    }
    g_free_head = b;
}

static void freelist_remove(df_block_t* b) {
    if (b->prev_free) {
        b->prev_free->next_free = b->next_free;
    } else if (g_free_head == b) {
        g_free_head = b->next_free;
    }
    if (b->next_free) {
        b->next_free->prev_free = b->prev_free;
    }
    b->prev_free = (df_block_t*)0;
    b->next_free = (df_block_t*)0;
}

static void split_trailing(df_block_t* b, size_t needed) {
    if (b->size >= needed + sizeof(df_block_t) + DF_BLOCK_ALIGN) {
        df_block_t* rem = (df_block_t*)((uint8_t*)(b + 1) + needed);
        rem->magic = DF_BLOCK_MAGIC;
        rem->flags = b->flags & DF_BLOCK_LAST;
        rem->size = b->size - needed - sizeof(df_block_t);
        rem->prev_phys = b;
        rem->next_free = (df_block_t*)0;
        rem->prev_free = (df_block_t*)0;

        b->flags &= ~DF_BLOCK_LAST;
        b->size = needed;

        df_block_t* after = block_next_phys(rem);
        if (after) {
            after->prev_phys = rem;
        }
        freelist_insert(rem);
    }
}

static df_block_t* grow_vmo_arena(size_t min_payload) {
    size_t raw_need = min_payload + sizeof(df_block_t);
    size_t chunk = raw_need < 65536u ? 65536u : ((raw_need + 4095u) & ~(size_t)4095u);
    df_ssize_t cap = df_syscall6(DF_SYS_VMO_CREATE, chunk, 0, 0, 0, 0, 0);
    if (cap < 0) {
        errno = ENOMEM;
        return (df_block_t*)0;
    }
    df_ssize_t va = df_syscall6(DF_SYS_VMO_MAP, (uint64_t)cap, 0, 0, 0, 0, 0);
    if (va < 0) {
        errno = ENOMEM;
        return (df_block_t*)0;
    }
    df_block_t* blk = (df_block_t*)(uintptr_t)va;
    blk->magic = DF_BLOCK_MAGIC;
    blk->flags = DF_BLOCK_LAST;
    blk->size = chunk - sizeof(df_block_t);
    blk->prev_phys = (df_block_t*)0;
    blk->next_free = (df_block_t*)0;
    blk->prev_free = (df_block_t*)0;
    freelist_insert(blk);
    return blk;
}

void* aligned_alloc(size_t alignment, size_t size) {
    if (alignment == 0u || (alignment & (alignment - 1u)) != 0u) {
        errno = EINVAL;
        return (void*)0;
    }
    if (alignment < DF_BLOCK_ALIGN) alignment = DF_BLOCK_ALIGN;
    if (size == 0u) size = DF_BLOCK_ALIGN;
    size_t needed = (size + DF_BLOCK_ALIGN - 1u) & ~(size_t)(DF_BLOCK_ALIGN - 1u);

    /* Fast path: natural 64B alignment */
    if (alignment == DF_BLOCK_ALIGN) {
        df_block_t* cur = g_free_head;
        while (cur) {
            if (cur->size >= needed) {
                freelist_remove(cur);
                cur->flags |= DF_BLOCK_USED;
                split_trailing(cur, needed);
                return (void*)(cur + 1);
            }
            cur = cur->next_free;
        }
        df_block_t* fresh = grow_vmo_arena(needed);
        if (!fresh) return (void*)0;
        freelist_remove(fresh);
        fresh->flags |= DF_BLOCK_USED;
        split_trailing(fresh, needed);
        return (void*)(fresh + 1);
    }

    /* Over-aligned path (alignment >= 128, power of two): keep a real 64B header immediately
     * before the aligned pointer by splitting any leading slack into a valid free block. */
    df_block_t* cur = g_free_head;
    df_block_t* chosen = (df_block_t*)0;
    uintptr_t aligned_user = 0;
    while (cur) {
        uintptr_t base_user = (uintptr_t)(cur + 1);
        uintptr_t cand = (base_user + alignment - 1u) & ~(uintptr_t)(alignment - 1u);
        uintptr_t end = base_user + cur->size;
        if (cand >= base_user && cand + needed <= end) {
            chosen = cur;
            aligned_user = cand;
            break;
        }
        cur = cur->next_free;
    }
    if (!chosen) {
        chosen = grow_vmo_arena(needed + alignment);
        if (!chosen) return (void*)0;
        uintptr_t base_user = (uintptr_t)(chosen + 1);
        aligned_user = (base_user + alignment - 1u) & ~(uintptr_t)(alignment - 1u);
    }

    freelist_remove(chosen);
    uintptr_t base_user = (uintptr_t)(chosen + 1);
    if (aligned_user > base_user) {
        /* Split leading prefix block so `aligned_blk` sits at `aligned_user - 64` */
        size_t orig_total_end = base_user + chosen->size;
        uint32_t orig_last = chosen->flags & DF_BLOCK_LAST;
        df_block_t* aligned_blk = (df_block_t*)(aligned_user - sizeof(df_block_t));

        chosen->flags = 0u; /* free, not last */
        chosen->size = (uintptr_t)aligned_blk - base_user;

        aligned_blk->magic = DF_BLOCK_MAGIC;
        aligned_blk->flags = DF_BLOCK_USED | orig_last;
        aligned_blk->size = orig_total_end - aligned_user;
        aligned_blk->prev_phys = chosen;
        aligned_blk->next_free = (df_block_t*)0;
        aligned_blk->prev_free = (df_block_t*)0;

        df_block_t* after = block_next_phys(aligned_blk);
        if (after) after->prev_phys = aligned_blk;

        freelist_insert(chosen);
        chosen = aligned_blk;
    } else {
        chosen->flags |= DF_BLOCK_USED;
    }

    split_trailing(chosen, needed);
    return (void*)(chosen + 1);
}

void* malloc(size_t size) {
    if (size == 0u) size = DF_BLOCK_ALIGN;
    return aligned_alloc(DF_BLOCK_ALIGN, size);
}

void* calloc(size_t nmemb, size_t size) {
    if (nmemb != 0u && size > ((size_t)-1) / nmemb) {
        errno = ENOMEM;
        return (void*)0;
    }
    size_t total = nmemb * size;
    void* p = malloc(total);
    if (p) memset(p, 0, total);
    return p;
}

void free(void* ptr) {
    if (!ptr) return;
    df_block_t* blk = ((df_block_t*)ptr) - 1;
    if (blk->magic != DF_BLOCK_MAGIC || !(blk->flags & DF_BLOCK_USED)) {
        return;
    }
    blk->flags &= ~DF_BLOCK_USED;

    /* Forward coalesce with physically adjacent next free block */
    df_block_t* nxt = block_next_phys(blk);
    if (nxt && nxt->magic == DF_BLOCK_MAGIC && !(nxt->flags & DF_BLOCK_USED)) {
        freelist_remove(nxt);
        blk->size += sizeof(df_block_t) + nxt->size;
        if (nxt->flags & DF_BLOCK_LAST) {
            blk->flags |= DF_BLOCK_LAST;
        }
        df_block_t* after = block_next_phys(blk);
        if (after) after->prev_phys = blk;
    }

    /* Backward coalesce with physically adjacent previous free block */
    df_block_t* prv = blk->prev_phys;
    if (prv && prv->magic == DF_BLOCK_MAGIC && !(prv->flags & DF_BLOCK_USED)) {
        freelist_remove(prv);
        prv->size += sizeof(df_block_t) + blk->size;
        if (blk->flags & DF_BLOCK_LAST) {
            prv->flags |= DF_BLOCK_LAST;
        }
        df_block_t* after = block_next_phys(prv);
        if (after) after->prev_phys = prv;
        blk = prv;
    }

    freelist_insert(blk);
}

void* realloc(void* ptr, size_t new_size) {
    if (!ptr) return malloc(new_size);
    if (new_size == 0u) {
        free(ptr);
        return (void*)0;
    }

    df_block_t* blk = ((df_block_t*)ptr) - 1;
    if (blk->magic != DF_BLOCK_MAGIC || !(blk->flags & DF_BLOCK_USED)) {
        errno = EINVAL;
        return (void*)0;
    }

    size_t needed = (new_size + DF_BLOCK_ALIGN - 1u) & ~(size_t)(DF_BLOCK_ALIGN - 1u);
    if (blk->size >= needed) {
        split_trailing(blk, needed);
        return ptr;
    }

    /* Try in-place expansion into immediately following free block */
    df_block_t* nxt = block_next_phys(blk);
    if (nxt && nxt->magic == DF_BLOCK_MAGIC && !(nxt->flags & DF_BLOCK_USED) &&
        blk->size + sizeof(df_block_t) + nxt->size >= needed) {
        freelist_remove(nxt);
        blk->size += sizeof(df_block_t) + nxt->size;
        if (nxt->flags & DF_BLOCK_LAST) {
            blk->flags |= DF_BLOCK_LAST;
        }
        df_block_t* after = block_next_phys(blk);
        if (after) after->prev_phys = blk;
        split_trailing(blk, needed);
        return ptr;
    }

    void* fresh = malloc(new_size);
    if (!fresh) return (void*)0;
    memcpy(fresh, ptr, blk->size < new_size ? blk->size : new_size);
    free(ptr);
    return fresh;
}

/* --- Per-Process POSIX fd Table (fd 0/1/2 = Console, fd 3..31 = DinoFS Files / Sockets) --- */
enum { FD_FREE = 0, FD_FILE = 1, FD_SOCK = 2 };

typedef struct {
    int      kind;
    df_cap_t cap;
    uint64_t offset;
    char     path[64];
} fd_entry_t;

static fd_entry_t g_fds[32];
static DF_FILE    g_files[16];

static int alloc_fd(int kind, df_cap_t cap, const char* path) {
    for (int i = 3; i < 32; ++i) {
        if (g_fds[i].kind == FD_FREE) {
            g_fds[i].kind = kind;
            g_fds[i].cap = cap;
            g_fds[i].offset = 0;
            g_fds[i].path[0] = '\0';
            if (path) {
                size_t len = strlen(path);
                if (len >= sizeof(g_fds[i].path)) len = sizeof(g_fds[i].path) - 1;
                memcpy(g_fds[i].path, path, len);
                g_fds[i].path[len] = '\0';
            }
            return i;
        }
    }
    errno = EMFILE;
    return -1;
}

__attribute__((weak)) int df_open(const char* path, int flags) {
    if (!path) {
        errno = EINVAL;
        return -1;
    }
    uint64_t df_flags = DF_O_READ;
    if ((flags & 3) == O_WRONLY) df_flags = DF_O_WRITE;
    else if ((flags & 3) == O_RDWR) df_flags = DF_O_READ | DF_O_WRITE;
    if (flags & O_CREAT) df_flags |= DF_O_CREATE | DF_O_WRITE;
    if (flags & O_TRUNC) df_flags |= DF_O_TRUNC;
    df_ssize_t cap = df_syscall6(
        DF_SYS_FS_OPEN, (uint64_t)(uintptr_t)path, strlen(path), df_flags, 0, 0, 0
    );
    if (cap < 0) return (int)set_errno_if_neg(cap);
    return alloc_fd(FD_FILE, (df_cap_t)cap, path);
}

__attribute__((weak)) df_ssize_t df_read(int fd, void* buf, size_t count) {
    if (fd == 0) {
        return set_errno_if_neg(
            df_syscall6(DF_SYS_DEBUG_READ, (uint64_t)(uintptr_t)buf, count, 1, 0, 0, 0)
        );
    }
    if (fd < 3 || fd >= 32 || g_fds[fd].kind == FD_FREE) {
        errno = EBADF;
        return -1;
    }
    if (g_fds[fd].kind == FD_SOCK) {
        return set_errno_if_neg(
            df_syscall6(DF_SYS_NET_RECV, g_fds[fd].cap, (uint64_t)(uintptr_t)buf, count, 0, 0, 0)
        );
    }
    df_ssize_t n = df_syscall6(
        DF_SYS_FS_READ, g_fds[fd].cap, (uint64_t)(uintptr_t)buf, count, g_fds[fd].offset, 0, 0
    );
    if (n > 0) g_fds[fd].offset += (uint64_t)n;
    return set_errno_if_neg(n);
}

__attribute__((weak)) df_ssize_t df_write(int fd, const void* buf, size_t count) {
    if (fd == 1 || fd == 2) {
        return set_errno_if_neg(
            df_syscall6(DF_SYS_DEBUG_WRITE, (uint64_t)(uintptr_t)buf, count, 0, 0, 0, 0)
        );
    }
    if (fd < 3 || fd >= 32 || g_fds[fd].kind == FD_FREE) {
        errno = EBADF;
        return -1;
    }
    if (g_fds[fd].kind == FD_SOCK) {
        return set_errno_if_neg(
            df_syscall6(DF_SYS_NET_SEND, g_fds[fd].cap, (uint64_t)(uintptr_t)buf, count, 0, 0, 0)
        );
    }
    df_ssize_t n = df_syscall6(
        DF_SYS_FS_WRITE, g_fds[fd].cap, (uint64_t)(uintptr_t)buf, count, 0, 0, 0
    );
    if (n > 0) g_fds[fd].offset += (uint64_t)n;
    return set_errno_if_neg(n);
}

__attribute__((weak)) int df_close(int fd) {
    if (fd < 3 || fd >= 32 || g_fds[fd].kind == FD_FREE) {
        errno = EBADF;
        return -1;
    }
    uint64_t nr = (g_fds[fd].kind == FD_SOCK) ? DF_SYS_NET_CLOSE : DF_SYS_FS_CLOSE;
    df_syscall6(nr, g_fds[fd].cap, 0, 0, 0, 0, 0);
    g_fds[fd].kind = FD_FREE;
    g_fds[fd].offset = 0;
    g_fds[fd].path[0] = '\0';
    return 0;
}

__attribute__((weak)) df_off_t df_lseek(int fd, df_off_t offset, int whence) {
    if (fd < 3 || fd >= 32 || g_fds[fd].kind != FD_FILE) {
        errno = EBADF;
        return -1;
    }
    int64_t base = 0;
    if (whence == SEEK_SET) {
        base = 0;
    } else if (whence == SEEK_CUR) {
        base = (int64_t)g_fds[fd].offset;
    } else if (whence == SEEK_END) {
        df_file_stat_t st;
        memset(&st, 0, sizeof(st));
        if (g_fds[fd].path[0] != '\0') {
            df_ssize_t r = df_syscall6(
                DF_SYS_FS_STAT,
                (uint64_t)(uintptr_t)g_fds[fd].path,
                strlen(g_fds[fd].path),
                (uint64_t)(uintptr_t)&st,
                0, 0, 0
            );
            if (r < 0) return (df_off_t)set_errno_if_neg(r);
        }
        base = (int64_t)st.size_bytes;
    } else {
        errno = EINVAL;
        return -1;
    }
    int64_t next_off = base + offset;
    if (next_off < 0) {
        errno = EINVAL;
        return -1;
    }
    g_fds[fd].offset = (uint64_t)next_off;
    return (df_off_t)next_off;
}

/* Standard POSIX file descriptor aliases */
__attribute__((weak)) int open(const char* path, int flags, ...) { return df_open(path, flags); }
__attribute__((weak)) df_ssize_t read(int fd, void* buf, size_t count) { return df_read(fd, buf, count); }
__attribute__((weak)) df_ssize_t write(int fd, const void* buf, size_t count) { return df_write(fd, buf, count); }
__attribute__((weak)) int close(int fd) { return df_close(fd); }
__attribute__((weak)) df_off_t lseek(int fd, df_off_t offset, int whence) { return df_lseek(fd, offset, whence); }

DF_FILE* df_fopen(const char* path, const char* mode) {
    int flags = O_RDONLY;
    if (mode && mode[0] == 'w') flags = O_RDWR | O_CREAT | O_TRUNC;
    else if (mode && mode[0] == 'a') flags = O_RDWR | O_CREAT;
    else if (mode && strchr(mode, '+')) flags = O_RDWR;
    int fd = df_open(path, flags);
    if (fd < 0) return (DF_FILE*)0;
    for (int i = 0; i < 16; ++i) {
        if (!g_files[i].in_use) {
            g_files[i].fd = fd;
            g_files[i].in_use = 1;
            return &g_files[i];
        }
    }
    df_close(fd);
    errno = EMFILE;
    return (DF_FILE*)0;
}

size_t df_fread(void* ptr, size_t size, size_t nmemb, DF_FILE* stream) {
    if (!stream || !stream->in_use || size == 0) return 0;
    df_ssize_t n = df_read(stream->fd, ptr, size * nmemb);
    return n > 0 ? ((size_t)n / size) : 0;
}

size_t df_fwrite(const void* ptr, size_t size, size_t nmemb, DF_FILE* stream) {
    if (!stream || !stream->in_use || size == 0) return 0;
    df_ssize_t n = df_write(stream->fd, ptr, size * nmemb);
    return n > 0 ? ((size_t)n / size) : 0;
}

int df_fclose(DF_FILE* stream) {
    if (!stream || !stream->in_use) {
        errno = EBADF;
        return -1;
    }
    df_close(stream->fd);
    stream->in_use = 0;
    return 0;
}

FILE* fopen(const char* path, const char* mode) { return df_fopen(path, mode); }
size_t fread(void* ptr, size_t size, size_t nmemb, FILE* stream) {
    return df_fread(ptr, size, nmemb, stream);
}
size_t fwrite(const void* ptr, size_t size, size_t nmemb, FILE* stream) {
    return df_fwrite(ptr, size, nmemb, stream);
}
int fclose(FILE* stream) { return df_fclose(stream); }

/* --- Formatted string & console output (`vsnprintf` / `snprintf` / `printf` / `puts`) --- */
typedef struct {
    char*  buf;
    size_t cap;
    size_t len;
} fmt_sink_t;

static void sink_putc(fmt_sink_t* s, char c) {
    if (s->buf && s->cap > 0 && s->len + 1 < s->cap) {
        s->buf[s->len] = c;
    }
    s->len++;
}

static void sink_puts(fmt_sink_t* s, const char* str) {
    if (!str) str = "(null)";
    while (*str) sink_putc(s, *str++);
}

static void sink_u64(fmt_sink_t* s, uint64_t v, int base, int upper) {
    char tmp[32];
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    int i = 0;
    if (v == 0) {
        tmp[i++] = '0';
    } else {
        while (v > 0 && i < 31) {
            tmp[i++] = digits[v % (uint64_t)base];
            v /= (uint64_t)base;
        }
    }
    while (i > 0) sink_putc(s, tmp[--i]);
}

int df_vsnprintf(char* buf, size_t size, const char* fmt, va_list ap) {
    fmt_sink_t s = { buf, size, 0 };
    const char* p = fmt ? fmt : "";
    while (*p) {
        if (*p != '%') {
            sink_putc(&s, *p++);
            continue;
        }
        ++p;
        int is_long = 0;
        while (*p == 'l' || *p == 'z') { is_long = 1; ++p; }
        switch (*p) {
            case 's': sink_puts(&s, va_arg(ap, const char*)); break;
            case 'c': sink_putc(&s, (char)va_arg(ap, int)); break;
            case 'u': sink_u64(&s, is_long ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, uint32_t), 10, 0); break;
            case 'd':
            case 'i': {
                int64_t v = is_long ? va_arg(ap, int64_t) : (int64_t)va_arg(ap, int);
                uint64_t uv;
                if (v < 0) {
                    sink_putc(&s, '-');
                    uv = (uint64_t)(-(v + 1)) + 1u;
                } else {
                    uv = (uint64_t)v;
                }
                sink_u64(&s, uv, 10, 0);
                break;
            }
            case 'x': sink_u64(&s, is_long ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, uint32_t), 16, 0); break;
            case 'X': sink_u64(&s, is_long ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, uint32_t), 16, 1); break;
            case 'p':
                sink_puts(&s, "0x");
                sink_u64(&s, (uint64_t)(uintptr_t)va_arg(ap, void*), 16, 0);
                break;
            case '%': sink_putc(&s, '%'); break;
            default: break;
        }
        if (*p) ++p;
    }
    if (s.buf && s.cap > 0) {
        size_t nul = s.len < s.cap ? s.len : s.cap - 1;
        s.buf[nul] = '\0';
    }
    return (int)s.len;
}

int df_snprintf(char* buf, size_t size, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = df_vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n;
}

int vsnprintf(char* buf, size_t size, const char* fmt, va_list ap) {
    return df_vsnprintf(buf, size, fmt, ap);
}

int snprintf(char* buf, size_t size, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = df_vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n;
}

int df_puts(const char* s) {
    if (s) df_write(1, s, strlen(s));
    df_write(1, "\n", 1);
    return 0;
}

int puts(const char* s) { return df_puts(s); }

int df_printf(const char* fmt, ...) {
    char out_buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = df_vsnprintf(out_buf, sizeof(out_buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t wlen = (size_t)n < sizeof(out_buf) - 1 ? (size_t)n : sizeof(out_buf) - 1;
        df_write(1, out_buf, wlen);
    }
    return n;
}

int printf(const char* fmt, ...) {
    char out_buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = df_vsnprintf(out_buf, sizeof(out_buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t wlen = (size_t)n < sizeof(out_buf) - 1 ? (size_t)n : sizeof(out_buf) - 1;
        df_write(1, out_buf, wlen);
    }
    return n;
}

/* --- Capability Socket Layer + Standard BSD Socket Aliases --- */
int df_socket(uint32_t proto) {
    df_ssize_t cap = df_syscall6(DF_SYS_NET_SOCKET, proto, 0, 0, 0, 0, 0);
    if (cap < 0) return (int)set_errno_if_neg(cap);
    return alloc_fd(FD_SOCK, (df_cap_t)cap, (const char*)0);
}

int df_connect(int sockfd, uint32_t ipv4_be, uint16_t port) {
    if (sockfd < 3 || sockfd >= 32 || g_fds[sockfd].kind != FD_SOCK) {
        errno = EBADF;
        return -1;
    }
    return (int)set_errno_if_neg(
        df_syscall6(DF_SYS_NET_CONNECT, g_fds[sockfd].cap, ipv4_be, port, 0, 0, 0)
    );
}

df_ssize_t df_send(int sockfd, const void* buf, size_t len) {
    return df_write(sockfd, buf, len);
}

df_ssize_t df_recv(int sockfd, void* buf, size_t len) {
    return df_read(sockfd, buf, len);
}

int df_closesocket(int sockfd) {
    return df_close(sockfd);
}

int socket(uint32_t proto) { return df_socket(proto); }
int connect(int sockfd, uint32_t ipv4_be, uint16_t port) { return df_connect(sockfd, ipv4_be, port); }
df_ssize_t send(int sockfd, const void* buf, size_t len) { return df_send(sockfd, buf, len); }
df_ssize_t recv(int sockfd, void* buf, size_t len) { return df_recv(sockfd, buf, len); }
int closesocket(int sockfd) { return df_closesocket(sockfd); }
