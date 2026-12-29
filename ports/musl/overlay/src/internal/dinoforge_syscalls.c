/*
 * DinoForgeOS Native Syscall Translator for musl libc
 *
 * Maps Linux/musl `SYS_*` calls directly onto DinoForgeOS kernel syscalls (`0..=125`)
 * without any fake Linux kernel shim inside userspace. Maintains a thread-safe
 * POSIX FD <-> Kernel CapId table, refcounted open file descriptions, SCM_RIGHTS
 * translation, uniform 16-byte epoll_event dispatch, POSIX thread lifecycle tracking,
 * and native DF_SYS_TASK_SPAWN_EX process launch.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <signal.h>
#include <time.h>
#include <poll.h>
#include <limits.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <sys/file.h>
#include <sys/utsname.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <bits/syscall.h>
#include "kstat.h"

/* -------------------------------------------------------------------------
 * Direct DinoForgeOS Kernel Syscall Numbers (dinoforge/runtime/abi/src/syscall.rs)
 * ------------------------------------------------------------------------- */
#define DF_SYS_DEBUG_WRITE    0L
#define DF_SYS_TASK_EXIT      1L
#define DF_SYS_TASK_YIELD     2L
#define DF_SYS_CLOCK_NOW_NS   4L
#define DF_SYS_SLEEP_NS       5L
#define DF_SYS_DEBUG_READ     8L
#define DF_SYS_PROC_SET_TLS   10L
#define DF_SYS_PROC_GET_TLS   11L
#define DF_SYS_FUTEX_WAIT     12L
#define DF_SYS_FUTEX_WAKE     13L
#define DF_SYS_TASK_WAIT      14L
#define DF_SYS_THREAD_CREATE  15L
#define DF_SYS_VMO_UNMAP      18L
#define DF_SYS_VMO_MAP_FILE   23L
#define DF_SYS_THREAD_JOIN    26L
#define DF_SYS_TASK_SPAWN_EX  27L
#define DF_SYS_PIPE_CREATE       38L
#define DF_SYS_FUTEX_WAIT_TIMEOUT 46L
#define DF_SYS_TASK_GET_STDIO    47L
#define DF_SYS_FS_OPEN        48L
#define DF_SYS_FS_READ        49L
#define DF_SYS_FS_WRITE       50L
#define DF_SYS_FS_CLOSE       51L
#define DF_SYS_FS_STAT        52L
#define DF_SYS_FS_LIST        53L
#define DF_SYS_FS_MKDIR       54L
#define DF_SYS_FS_UNLINK      55L
#define DF_SYS_FS_RENAME      56L
#define DF_SYS_FS_SEEK        59L
#define DF_SYS_FS_TRUNCATE    60L
#define DF_SYS_FS_GETCWD      61L
#define DF_SYS_FS_CHDIR       62L
#define DF_SYS_NET_SOCKET     86L
#define DF_SYS_NET_CONNECT    87L
#define DF_SYS_NET_SEND       88L
#define DF_SYS_NET_RECV       89L
#define DF_SYS_NET_CLOSE      90L
#define DF_SYS_VMO_PROTECT    109L
#define DF_SYS_EPOLL_CREATE   110L
#define DF_SYS_EPOLL_CTL      111L
#define DF_SYS_EPOLL_WAIT     112L
#define DF_SYS_EVENTFD        113L
#define DF_SYS_SOCKETPAIR     114L
#define DF_SYS_SOCKET_SENDMSG 115L
#define DF_SYS_SOCKET_RECVMSG 116L
#define DF_SYS_SOCKET_BIND    117L
#define DF_SYS_SOCKET_LISTEN  118L
#define DF_SYS_SOCKET_ACCEPT  119L
#define DF_SYS_SOCKET_SETOPT  120L
#define DF_SYS_GETRANDOM      121L
#define DF_SYS_GETPID_TID     122L
#define DF_SYS_KILL_SIGNAL    123L
#define DF_SYS_SOCKET_GETNAME 124L
#define DF_SYS_MMAP_ANON      125L
#define DF_SYS_FS_FLOCK       128L
#define DF_SYS_FS_LINK        129L
#define DF_SYS_FS_IOCTL       132L
#define DF_SYS_FS_CHMOD       133L
#define DF_SYS_SENDFILE          136L
#define DF_SYS_TASK_SPAWN_EX_FDS 137L
#define DF_SYS_TASK_GET_EXTRA_FDS 138L
#define DF_SYS_VMO_MADVISE       139L
#define DF_SYS_MEMFD_CREATE      140L
#define DF_SYS_FS_FCNTL          141L

#define DF_F_DUPFD_CLOEXEC_RO    0x4446524FL
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC              0x0001U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS              1033
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS              1034
#endif

#define DF_MAX_SPAWN_EXTRA_FDS 64

#define DF_ZC_MAX_CHUNK       (4UL * 1024UL * 1024UL)

#define DF_FS_MODE_VALID      0x10000U

#define DF_STDIO_CAP_CLOSED   0xFFFFFFFFU
#define DF_STDIO_KIND_CONSOLE 0U
#define DF_STDIO_KIND_FILE    1U
#define DF_STDIO_KIND_PIPE    4U
#define DF_STDIO_KIND_SOCKET  7U
#define DF_STDIO_KIND_DEVNULL 8U
#define DF_STDIO_KIND_PTY     10U

struct df_stdio_slot_desc {
	uint32_t cap_id;
	uint32_t kind;
};

#define DF_O_READ    1U
#define DF_O_WRITE   2U
#define DF_O_CREATE  4U
#define DF_O_TRUNC   8U
#define DF_O_EXCL    16U

#define DF_STAT_FILE 1U
#define DF_STAT_DIR  2U
#define DF_STAT_FIFO 3U
#define DF_STAT_SOCK 4U
#define DF_STAT_CHR  5U

#define DF_CAP_INVALID 0xFFFFFFFFU

struct df_file_stat {
	uint64_t size_bytes;
	uint32_t crc32c;
	uint32_t kind;
};

struct df_socket_msg_desc {
	uint64_t iov_ptr;
	size_t   iov_count;
	uint64_t rights_caps_ptr;
	size_t   rights_count;
	uint32_t flags;
	uint32_t _pad;
};

struct df_spawn_ex_desc {
	uint64_t path_ptr;
	uint64_t path_len;
	uint64_t argv_ptr;
	uint64_t argv_len;
	uint64_t envp_ptr;
	uint64_t envp_len;
	uint32_t stdin_h;
	uint32_t stdout_h;
	uint32_t stderr_h;
};

struct df_spawn_fd_map {
	uint32_t child_fd;
	uint32_t cap_id;
};

struct df_spawn_ex_fds_desc {
	struct df_spawn_ex_desc base;
	uint64_t extra_ptr;
	uint64_t extra_count;
};

struct df_child_extra_fd_desc {
	uint32_t child_fd;
	uint32_t cap_id;
	uint32_t kind;
	uint32_t _pad;
};

#define DF_ABI_ASSERT(name, cond) \
	typedef char df_abi_chk_##name[(cond) ? 1 : -1] __attribute__((unused))

DF_ABI_ASSERT(spawn_ex_desc_size, sizeof(struct df_spawn_ex_desc) == 64);
DF_ABI_ASSERT(spawn_fd_map_size, sizeof(struct df_spawn_fd_map) == 8);
DF_ABI_ASSERT(spawn_ex_fds_extra_off, offsetof(struct df_spawn_ex_fds_desc, extra_ptr) == 64);
DF_ABI_ASSERT(spawn_ex_fds_desc_size, sizeof(struct df_spawn_ex_fds_desc) == 80);
DF_ABI_ASSERT(child_extra_fd_desc_size, sizeof(struct df_child_extra_fd_desc) == 16);

/* Layout must match musl src/stat/fstatat.c */
struct df_linux_statx {
	uint32_t stx_mask;
	uint32_t stx_blksize;
	uint64_t stx_attributes;
	uint32_t stx_nlink;
	uint32_t stx_uid;
	uint32_t stx_gid;
	uint16_t stx_mode;
	uint16_t pad1;
	uint64_t stx_ino;
	uint64_t stx_size;
	uint64_t stx_blocks;
	uint64_t stx_attributes_mask;
	struct {
		int64_t tv_sec;
		uint32_t tv_nsec;
		int32_t pad;
	} stx_atime, stx_btime, stx_ctime, stx_mtime;
	uint32_t stx_rdev_major;
	uint32_t stx_rdev_minor;
	uint32_t stx_dev_major;
	uint32_t stx_dev_minor;
	uint64_t spare[14];
};

static inline long df_syscall6(
	long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
#if defined(__x86_64__)
	long ret;
	register long r10 __asm__("r10") = a3;
	register long r8  __asm__("r8")  = a4;
	register long r9  __asm__("r9")  = a5;
	__asm__ __volatile__ (
		"syscall"
		: "=a"(ret)
		: "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
		: "rcx", "r11", "memory"
	);
	return ret;
#elif defined(__aarch64__)
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	register long x2 __asm__("x2") = a2;
	register long x3 __asm__("x3") = a3;
	register long x4 __asm__("x4") = a4;
	register long x5 __asm__("x5") = a5;
	__asm__ __volatile__ (
		"svc #0"
		: "+r"(x0)
		: "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
		: "memory", "cc"
	);
	return x0;
#else
#error "Unsupported DinoForgeOS architecture"
#endif
}

static inline long df_syscall0(long n) { return df_syscall6(n, 0, 0, 0, 0, 0, 0); }
static inline long df_syscall1(long n, long a) { return df_syscall6(n, a, 0, 0, 0, 0, 0); }
static inline long df_syscall2(long n, long a, long b) { return df_syscall6(n, a, b, 0, 0, 0, 0); }
static inline long df_syscall3(long n, long a, long b, long c) { return df_syscall6(n, a, b, c, 0, 0, 0); }
static inline long df_syscall4(long n, long a, long b, long c, long d) { return df_syscall6(n, a, b, c, d, 0, 0); }
static inline long df_syscall5(long n, long a, long b, long c, long d, long e) { return df_syscall6(n, a, b, c, d, e, 0); }

/* -------------------------------------------------------------------------
 * Minimal Spinlock Helpers
 * ------------------------------------------------------------------------- */
static void df_spin_lock(volatile int *lk)
{
	while (__atomic_exchange_n(lk, 1, __ATOMIC_ACQUIRE) != 0) {
		df_syscall0(DF_SYS_TASK_YIELD);
	}
}

static void df_spin_unlock(volatile int *lk)
{
	__atomic_store_n(lk, 0, __ATOMIC_RELEASE);
}

/* -------------------------------------------------------------------------
 * POSIX FD <-> Kernel CapId Table (thread-safe, refcounted open descriptions)
 * ------------------------------------------------------------------------- */
#define DF_MAX_FDS 512

enum df_fd_kind {
	DF_KIND_NONE    = 0,
	DF_KIND_CONSOLE = 1,
	DF_KIND_FILE    = 2,
	DF_KIND_DIR     = 3,
	DF_KIND_PIPE    = 4,
	DF_KIND_EVENTFD = 5,
	DF_KIND_EPOLL   = 6,
	DF_KIND_SOCKET  = 7,
	DF_KIND_DEVNULL = 8,
	DF_KIND_URANDOM = 9,
	DF_KIND_PTY     = 10
};

struct df_open_desc {
	uint32_t refs;
	uint32_t cap_id;
	uint8_t  kind;
	uint8_t  nonblock;
	uint8_t  flock_held;
	uint16_t sock_domain;
	uint16_t sock_type;
	uint32_t open_flags;
	uint32_t dir_pos;
	char     path[256];
};

struct df_fd_slot {
	uint8_t  used;
	uint8_t  cloexec;
	uint16_t desc_idx;
};

static volatile int g_fd_lock = 0;
static volatile int g_fd_inited = 0;
static volatile unsigned int g_umask = 0022U;
static volatile int g_cred_lock = 0;
static uid_t g_ruid = 0, g_euid = 0, g_suid = 0;
static gid_t g_rgid = 0, g_egid = 0, g_sgid = 0;
static gid_t g_groups[32];
static int g_ngroups = 0;
static struct df_open_desc g_descs[DF_MAX_FDS];
static struct df_fd_slot   g_fds[DF_MAX_FDS];

static void df_probe_socket_meta(uint32_t cap_id, uint16_t *domain_out, uint16_t *type_out)
{
	uint16_t dom = AF_UNIX;
	uint16_t typ = SOCK_STREAM;
	if (cap_id != 0) {
		struct sockaddr_storage ss;
		memset(&ss, 0, sizeof(ss));
		socklen_t slen = sizeof(ss);
		if (df_syscall4(DF_SYS_SOCKET_GETNAME, (long)cap_id, 0L,
		                (long)(uintptr_t)&ss, (long)(uintptr_t)&slen) == 0 &&
		    slen >= (socklen_t)sizeof(sa_family_t) && ss.ss_family != 0) {
			dom = (uint16_t)ss.ss_family;
		}
	}
	if (domain_out) *domain_out = dom;
	if (type_out)   *type_out = typ;
}

static void df_init_inherited_fd(int fd, uint32_t cap_id, uint32_t stdio_kind, int is_stdio)
{
	memset(&g_descs[fd], 0, sizeof(g_descs[fd]));
	g_descs[fd].refs = 1;
	g_descs[fd].open_flags = is_stdio ? ((fd == 0) ? O_RDONLY : O_WRONLY) : O_RDWR;
	if (cap_id != 0 && cap_id != DF_STDIO_CAP_CLOSED) {
		g_descs[fd].cap_id = cap_id;
		switch (stdio_kind) {
		case DF_STDIO_KIND_FILE:   g_descs[fd].kind = DF_KIND_FILE;   break;
		case DF_STDIO_KIND_PIPE:   g_descs[fd].kind = DF_KIND_PIPE;   break;
		case DF_STDIO_KIND_SOCKET: {
			g_descs[fd].kind = DF_KIND_SOCKET;
			g_descs[fd].open_flags = O_RDWR;
			df_probe_socket_meta(
				cap_id,
				&g_descs[fd].sock_domain,
				&g_descs[fd].sock_type);
			break;
		}
		case DF_STDIO_KIND_PTY:
			g_descs[fd].kind = DF_KIND_PTY;
			g_descs[fd].open_flags = O_RDWR;
			break;
		default:                   g_descs[fd].kind = DF_KIND_FILE;   break;
		}
	} else if (stdio_kind == DF_STDIO_KIND_DEVNULL) {
		g_descs[fd].cap_id = 0;
		g_descs[fd].kind = DF_KIND_DEVNULL;
	} else {
		g_descs[fd].cap_id = 0;
		g_descs[fd].kind = DF_KIND_CONSOLE;
	}
	g_fds[fd].used = 1;
	g_fds[fd].cloexec = 0;
	g_fds[fd].desc_idx = (uint16_t)fd;
}

static void df_fd_init_locked(void)
{
	if (__atomic_load_n(&g_fd_inited, __ATOMIC_RELAXED))
		return;
	struct df_stdio_slot_desc slots[3];
	memset(slots, 0, sizeof(slots));
	long r = df_syscall2(DF_SYS_TASK_GET_STDIO, (long)(uintptr_t)slots, (long)sizeof(slots));
	for (int i = 0; i < 3; i++) {
		if (r == 0) {
			df_init_inherited_fd(i, slots[i].cap_id, slots[i].kind, 1);
		} else {
			df_init_inherited_fd(i, 0, DF_STDIO_KIND_CONSOLE, 1);
		}
	}
	struct df_child_extra_fd_desc extra[DF_MAX_SPAWN_EXTRA_FDS];
	memset(extra, 0, sizeof(extra));
	long n_extra = df_syscall2(
		DF_SYS_TASK_GET_EXTRA_FDS,
		(long)(uintptr_t)extra,
		(long)sizeof(extra));
	if (n_extra > 0) {
		if (n_extra > DF_MAX_SPAWN_EXTRA_FDS)
			n_extra = DF_MAX_SPAWN_EXTRA_FDS;
		for (long k = 0; k < n_extra; k++) {
			uint32_t cfd = extra[k].child_fd;
			if (cfd >= 3 && cfd < DF_MAX_FDS) {
				df_init_inherited_fd((int)cfd, extra[k].cap_id, extra[k].kind, 0);
			}
		}
	}
	__atomic_store_n(&g_fd_inited, 1, __ATOMIC_RELEASE);
}

static void df_fd_ensure_init(void)
{
	if (!__atomic_load_n(&g_fd_inited, __ATOMIC_ACQUIRE)) {
		df_spin_lock(&g_fd_lock);
		df_fd_init_locked();
		df_spin_unlock(&g_fd_lock);
	}
}

static int df_alloc_desc_locked(
	uint32_t cap_id, uint8_t kind, uint32_t flags, const char *path)
{
	for (int i = 0; i < DF_MAX_FDS; i++) {
		if (g_descs[i].refs == 0) {
			memset(&g_descs[i], 0, sizeof(g_descs[i]));
			g_descs[i].refs = 1;
			g_descs[i].cap_id = cap_id;
			g_descs[i].kind = kind;
			g_descs[i].nonblock = (flags & O_NONBLOCK) ? 1 : 0;
			g_descs[i].open_flags = flags;
			if (path) {
				size_t n = strlen(path);
				if (n >= sizeof(g_descs[i].path))
					n = sizeof(g_descs[i].path) - 1;
				memcpy(g_descs[i].path, path, n);
				g_descs[i].path[n] = '\0';
			}
			return i;
		}
	}
	return -1;
}

static int df_alloc_fd_at_locked(int min_fd, int desc_idx, int cloexec)
{
	for (int fd = min_fd; fd < DF_MAX_FDS; fd++) {
		if (!g_fds[fd].used) {
			g_fds[fd].used = 1;
			g_fds[fd].cloexec = cloexec ? 1 : 0;
			g_fds[fd].desc_idx = (uint16_t)desc_idx;
			return fd;
		}
	}
	return -1;
}

static int df_install_fd_at(
	int min_fd, uint32_t cap_id, uint8_t kind, uint32_t flags, int cloexec,
	uint16_t sock_domain, uint16_t sock_type, const char *path)
{
	df_fd_ensure_init();
	df_spin_lock(&g_fd_lock);
	int didx = df_alloc_desc_locked(cap_id, kind, flags, path);
	if (didx < 0) {
		df_spin_unlock(&g_fd_lock);
		return -ENFILE;
	}
	g_descs[didx].sock_domain = sock_domain;
	g_descs[didx].sock_type = sock_type;
	int fd = df_alloc_fd_at_locked(min_fd, didx, cloexec);
	if (fd < 0) {
		g_descs[didx].refs = 0;
		df_spin_unlock(&g_fd_lock);
		return -EMFILE;
	}
	df_spin_unlock(&g_fd_lock);
	return fd;
}

static int df_install_fd(
	uint32_t cap_id, uint8_t kind, uint32_t flags, int cloexec,
	uint16_t sock_domain, uint16_t sock_type, const char *path)
{
	return df_install_fd_at(
		0, cap_id, kind, flags, cloexec, sock_domain, sock_type, path);
}

static int df_lookup_fd(int fd, struct df_open_desc *out_desc, uint8_t *out_cloexec)
{
	if (fd < 0 || fd >= DF_MAX_FDS)
		return -EBADF;
	df_fd_ensure_init();
	df_spin_lock(&g_fd_lock);
	if (!g_fds[fd].used) {
		df_spin_unlock(&g_fd_lock);
		return -EBADF;
	}
	uint16_t didx = g_fds[fd].desc_idx;
	if (out_desc)
		*out_desc = g_descs[didx];
	if (out_cloexec)
		*out_cloexec = g_fds[fd].cloexec;
	df_spin_unlock(&g_fd_lock);
	return 0;
}

static int df_close_fd(int fd)
{
	if (fd < 0 || fd >= DF_MAX_FDS)
		return -EBADF;
	df_fd_ensure_init();
	df_spin_lock(&g_fd_lock);
	if (!g_fds[fd].used) {
		df_spin_unlock(&g_fd_lock);
		return -EBADF;
	}
	uint16_t didx = g_fds[fd].desc_idx;
	g_fds[fd].used = 0;
	g_fds[fd].cloexec = 0;
	g_fds[fd].desc_idx = 0;

	uint32_t close_cap = 0;
	uint8_t  close_kind = DF_KIND_NONE;
	if (g_descs[didx].refs > 0) {
		g_descs[didx].refs--;
		if (g_descs[didx].refs == 0) {
			close_cap = g_descs[didx].cap_id;
			close_kind = g_descs[didx].kind;
			memset(&g_descs[didx], 0, sizeof(g_descs[didx]));
		}
	}
	df_spin_unlock(&g_fd_lock);

	if (close_cap != 0) {
		if (close_kind == DF_KIND_SOCKET)
			return (int)df_syscall1(DF_SYS_NET_CLOSE, (long)close_cap);
		return (int)df_syscall1(DF_SYS_FS_CLOSE, (long)close_cap);
	}
	return 0;
}

static int df_dup_fd(int oldfd, int min_newfd, int exact, int cloexec)
{
	if (oldfd < 0 || oldfd >= DF_MAX_FDS || min_newfd < 0 || min_newfd >= DF_MAX_FDS)
		return -EBADF;
	df_fd_ensure_init();
	if (exact && oldfd == min_newfd) {
		int r = df_lookup_fd(oldfd, 0, 0);
		return r < 0 ? r : oldfd;
	}

	uint32_t close_cap = 0;
	uint8_t  close_kind = DF_KIND_NONE;

	df_spin_lock(&g_fd_lock);
	if (!g_fds[oldfd].used) {
		df_spin_unlock(&g_fd_lock);
		return -EBADF;
	}
	uint16_t src_didx = g_fds[oldfd].desc_idx;
	int target_fd = min_newfd;
	if (!exact) {
		target_fd = df_alloc_fd_at_locked(min_newfd, src_didx, cloexec);
		if (target_fd < 0) {
			df_spin_unlock(&g_fd_lock);
			return -EMFILE;
		}
		g_descs[src_didx].refs++;
	} else {
		if (g_fds[target_fd].used) {
			uint16_t old_didx = g_fds[target_fd].desc_idx;
			if (g_descs[old_didx].refs > 0) {
				g_descs[old_didx].refs--;
				if (g_descs[old_didx].refs == 0) {
					close_cap = g_descs[old_didx].cap_id;
					close_kind = g_descs[old_didx].kind;
					memset(&g_descs[old_didx], 0, sizeof(g_descs[old_didx]));
				}
			}
		}
		g_fds[target_fd].used = 1;
		g_fds[target_fd].cloexec = cloexec ? 1 : 0;
		g_fds[target_fd].desc_idx = src_didx;
		g_descs[src_didx].refs++;
	}
	df_spin_unlock(&g_fd_lock);

	if (close_cap != 0) {
		if (close_kind == DF_KIND_SOCKET)
			df_syscall1(DF_SYS_NET_CLOSE, (long)close_cap);
		else
			df_syscall1(DF_SYS_FS_CLOSE, (long)close_cap);
	}
	return target_fd;
}

/* -------------------------------------------------------------------------
 * Path Resolution Helpers (*at dirfd + normalization)
 * ------------------------------------------------------------------------- */
static int df_resolve_at_path(int dirfd, const char *path, char out[256])
{
	if (!path || !*path)
		return -EINVAL;
	if (path[0] == '/' || dirfd == AT_FDCWD) {
		size_t n = strlen(path);
		if (n >= 256) return -ENAMETOOLONG;
		memcpy(out, path, n + 1);
		return 0;
	}
	struct df_open_desc d;
	if (df_lookup_fd(dirfd, &d, 0) < 0)
		return -EBADF;
	if (d.kind != DF_KIND_DIR)
		return -ENOTDIR;
	size_t bl = strlen(d.path);
	size_t rl = strlen(path);
	if (bl == 0 || (bl == 1 && d.path[0] == '/')) {
		if (rl + 1 >= 256) return -ENAMETOOLONG;
		out[0] = '/';
		memcpy(out + 1, path, rl + 1);
		return 0;
	}
	if (bl + 1 + rl >= 256) return -ENAMETOOLONG;
	memcpy(out, d.path, bl);
	if (d.path[bl - 1] != '/') {
		out[bl] = '/';
		memcpy(out + bl + 1, path, rl + 1);
	} else {
		memcpy(out + bl, path, rl + 1);
	}
	return 0;
}

static int df_is_root_path(const char *p)
{
	if (!p || !*p) return 0;
	while (*p == '/') p++;
	return *p == '\0';
}

/* -------------------------------------------------------------------------
 * POSIX Thread Lifecycle Bridge (for DF_SYS_THREAD_CREATE / DF_SYS_THREAD_JOIN)
 * ------------------------------------------------------------------------- */
#define DF_MAX_TRACKED_THREADS 256

struct df_thread_entry {
	uint8_t   used;
	uint8_t   rollback;
	uintptr_t tls_ptr;
	int       kernel_tid;
	int      *ctid;
};

struct df_clone_pkt {
	int (*func)(void *);
	void *arg;
	int  *ptid;
	int  *ctid;
	uintptr_t tls_ptr;
};

static volatile int g_thr_lock = 0;
static struct df_thread_entry g_threads[DF_MAX_TRACKED_THREADS];
static uintptr_t g_main_tp = 0;
static int *g_main_ctid = 0;

__attribute__((__visibility__("hidden")))
uintptr_t __dinoforge_get_tls_raw(void)
{
	return (uintptr_t)df_syscall0(DF_SYS_PROC_GET_TLS);
}

static void df_track_thread(uintptr_t tls_ptr, int ktid, int *ctid)
{
	df_spin_lock(&g_thr_lock);
	for (int i = 0; i < DF_MAX_TRACKED_THREADS; i++) {
		if (g_threads[i].used && g_threads[i].tls_ptr == tls_ptr) {
			g_threads[i].kernel_tid = ktid;
			if (ctid) g_threads[i].ctid = ctid;
			df_spin_unlock(&g_thr_lock);
			return;
		}
	}
	for (int i = 0; i < DF_MAX_TRACKED_THREADS; i++) {
		if (!g_threads[i].used) {
			g_threads[i].used = 1;
			g_threads[i].rollback = 0;
			g_threads[i].tls_ptr = tls_ptr;
			g_threads[i].kernel_tid = ktid;
			g_threads[i].ctid = ctid;
			df_spin_unlock(&g_thr_lock);
			return;
		}
	}
	df_spin_unlock(&g_thr_lock);
}

static long df_set_current_tid_address(int *ctid)
{
	uintptr_t tp = __dinoforge_get_tls_raw();
	long ktid = df_syscall1(DF_SYS_GETPID_TID, 1);
	df_spin_lock(&g_thr_lock);
	int updated = 0;
	if (tp) {
		for (int i = 0; i < DF_MAX_TRACKED_THREADS; i++) {
			if (g_threads[i].used && g_threads[i].tls_ptr == tp) {
				g_threads[i].kernel_tid = (int)ktid;
				g_threads[i].ctid = ctid;
				g_threads[i].rollback = 1;
				updated = 1;
				break;
			}
		}
	}
	if (!updated) {
		if (!g_main_tp || (tp && tp == g_main_tp)) {
			if (tp) g_main_tp = tp;
			g_main_ctid = ctid;
		} else if (tp) {
			for (int i = 0; i < DF_MAX_TRACKED_THREADS; i++) {
				if (!g_threads[i].used) {
					g_threads[i].used = 1;
					g_threads[i].rollback = 1;
					g_threads[i].tls_ptr = tp;
					g_threads[i].kernel_tid = (int)ktid;
					g_threads[i].ctid = ctid;
					break;
				}
			}
		}
	}
	df_spin_unlock(&g_thr_lock);
	return ktid;
}

static int *df_take_exit_ctid(uintptr_t tp)
{
	int *ctid = 0;
	df_spin_lock(&g_thr_lock);
	for (int i = 0; i < DF_MAX_TRACKED_THREADS; i++) {
		if (g_threads[i].used && g_threads[i].tls_ptr == tp) {
			ctid = g_threads[i].ctid;
			g_threads[i].ctid = 0;
			if (g_threads[i].rollback) {
				g_threads[i].used = 0;
				g_threads[i].rollback = 0;
				g_threads[i].tls_ptr = 0;
				g_threads[i].kernel_tid = 0;
			}
			df_spin_unlock(&g_thr_lock);
			return ctid;
		}
	}
	if (!tp || tp == g_main_tp)
		ctid = g_main_ctid;
	df_spin_unlock(&g_thr_lock);
	return ctid;
}

__attribute__((__visibility__("hidden")))
void __dinoforge_thread_join_reap(void *pthread_ptr)
{
	if (!pthread_ptr)
		return;
	/* Find matching tracked thread by tls_ptr (within +/- 512 bytes of struct pthread) */
	uintptr_t paddr = (uintptr_t)pthread_ptr;
	int ktid = 0;
	df_spin_lock(&g_thr_lock);
	for (int i = 0; i < DF_MAX_TRACKED_THREADS; i++) {
		if (g_threads[i].used) {
			uintptr_t tp = g_threads[i].tls_ptr;
			uintptr_t diff = (tp >= paddr) ? (tp - paddr) : (paddr - tp);
			if (diff <= 512) {
				ktid = g_threads[i].kernel_tid;
				g_threads[i].used = 0;
				g_threads[i].tls_ptr = 0;
				g_threads[i].kernel_tid = 0;
				g_threads[i].ctid = 0;
				break;
			}
		}
	}
	df_spin_unlock(&g_thr_lock);

	if (ktid > 0) {
		df_syscall1(DF_SYS_THREAD_JOIN, (long)ktid);
	}
}

static _Noreturn void df_exit_current_thread(int code)
{
	uintptr_t tp = (uintptr_t)df_syscall0(DF_SYS_PROC_GET_TLS);
	int *ctid = df_take_exit_ctid(tp);
	if (ctid) {
		__atomic_store_n(ctid, 0, __ATOMIC_RELEASE);
		df_syscall2(DF_SYS_FUTEX_WAKE, (long)(uintptr_t)ctid, 1);
	}
	df_syscall1(DF_SYS_TASK_EXIT, (long)code);
	for (;;) {}
}

static void __df_thread_trampoline(void *arg_pkt)
{
	struct df_clone_pkt pkt = *(struct df_clone_pkt *)arg_pkt;
	int my_tid = (int)df_syscall1(DF_SYS_GETPID_TID, 1);
	if (my_tid > 0) {
		if (pkt.ptid)
			__atomic_store_n(pkt.ptid, my_tid, __ATOMIC_RELEASE);
		df_track_thread(pkt.tls_ptr, my_tid, pkt.ctid);
	}
	int rc = pkt.func(pkt.arg);
	df_exit_current_thread(rc);
}

__attribute__((__visibility__("hidden")))
long __dinoforge_clone(
	int (*func)(void *), void *stack, int flags, void *arg,
	int *ptid, void *tls, int *ctid)
{
	/* Reject fork()/vfork()-style process cloning cleanly; posix_spawn uses DF_SYS_TASK_SPAWN_EX */
	if (!(flags & 0x00000100 /* CLONE_VM */))
		return -ENOSYS;
	if (!func || !stack)
		return -EINVAL;

	int *parent_ptid = (flags & 0x00100000 /* CLONE_PARENT_SETTID */) ? ptid : 0;
	int *child_ctid = (flags & 0x00200000 /* CLONE_CHILD_CLEARTID */) ? ctid : 0;
	uintptr_t child_tls = (uintptr_t)tls;

	uintptr_t sp = (uintptr_t)stack & ~(uintptr_t)15;
	/* Place df_clone_pkt cleanly below stack_top while keeping 16-byte stack alignment */
	sp -= ((sizeof(struct df_clone_pkt) + 15) & ~(size_t)15);
	struct df_clone_pkt *pkt = (struct df_clone_pkt *)sp;
	pkt->func = func;
	pkt->arg = arg;
	pkt->ptid = parent_ptid;
	pkt->ctid = child_ctid;
	pkt->tls_ptr = child_tls;

	long tid = df_syscall4(
		DF_SYS_THREAD_CREATE,
		(long)(uintptr_t)__df_thread_trampoline,
		(long)sp,
		(long)child_tls,
		(long)(uintptr_t)pkt);
	if (tid < 0)
		return tid;

	if (parent_ptid)
		__atomic_store_n(parent_ptid, (int)tid, __ATOMIC_RELEASE);
	df_track_thread(child_tls, (int)tid, child_ctid);
	return tid;
}

__attribute__((__visibility__("hidden")))
size_t __dinoforge_collect_inheritable_fds(int out_fds[], size_t max_fds)
{
	df_fd_ensure_init();
	df_spin_lock(&g_fd_lock);
	size_t n = 0;
	for (int fd = 3; fd < DF_MAX_FDS && n < max_fds; fd++) {
		if (g_fds[fd].used && !g_fds[fd].cloexec) {
			out_fds[n++] = fd;
		}
	}
	df_spin_unlock(&g_fd_lock);
	return n;
}

__attribute__((__visibility__("hidden")))
int __dinoforge_fd_exists(int fd)
{
	df_fd_ensure_init();
	if (fd < 0 || fd >= DF_MAX_FDS)
		return 0;
	df_spin_lock(&g_fd_lock);
	int used = g_fds[fd].used ? 1 : 0;
	df_spin_unlock(&g_fd_lock);
	return used;
}

__attribute__((__visibility__("hidden")))
long __dinoforge_spawn_ex_fds(
	const char *path,
	const char *argv_buf,
	size_t argv_len,
	const char *envp_buf,
	size_t envp_len,
	int stdio_fds[3],
	const int *extra_child_fds,
	const int *extra_parent_fds,
	size_t extra_count)
{
	struct df_spawn_ex_fds_desc desc;
	struct df_spawn_fd_map maps[DF_MAX_SPAWN_EXTRA_FDS];
	memset(&desc, 0, sizeof(desc));
	desc.base.path_ptr = (uint64_t)(uintptr_t)path;
	desc.base.path_len = (uint64_t)strlen(path);
	desc.base.argv_ptr = (uint64_t)(uintptr_t)argv_buf;
	desc.base.argv_len = (uint64_t)argv_len;
	desc.base.envp_ptr = (uint64_t)(uintptr_t)envp_buf;
	desc.base.envp_len = (uint64_t)envp_len;
	desc.base.stdin_h = 0;
	desc.base.stdout_h = 0;
	desc.base.stderr_h = 0;

	uint32_t *handles[3] = {
		&desc.base.stdin_h,
		&desc.base.stdout_h,
		&desc.base.stderr_h
	};
	for (int i = 0; i < 3; i++) {
		if (stdio_fds[i] < 0) {
			*handles[i] = DF_STDIO_CAP_CLOSED;
			continue;
		}
		struct df_open_desc d;
		if (df_lookup_fd(stdio_fds[i], &d, 0) == 0) {
			if (d.kind == DF_KIND_DEVNULL)
				*handles[i] = DF_STDIO_CAP_CLOSED;
			else if (d.cap_id != 0)
				*handles[i] = d.cap_id;
			else
				*handles[i] = 0;
		} else {
			*handles[i] = DF_STDIO_CAP_CLOSED;
		}
	}

	size_t map_count = 0;
	for (size_t i = 0; i < extra_count && map_count < DF_MAX_SPAWN_EXTRA_FDS; i++) {
		int cfd = extra_child_fds[i];
		int pfd = extra_parent_fds[i];
		if (cfd < 3 || pfd < 0)
			continue;
		struct df_open_desc d;
		if (df_lookup_fd(pfd, &d, 0) == 0 &&
		    d.kind != DF_KIND_DEVNULL &&
		    d.cap_id != 0 &&
		    d.cap_id != DF_STDIO_CAP_CLOSED) {
			maps[map_count].child_fd = (uint32_t)cfd;
			maps[map_count].cap_id = d.cap_id;
			map_count++;
		}
	}

	desc.extra_ptr = map_count ? (uint64_t)(uintptr_t)maps : 0ULL;
	desc.extra_count = (uint64_t)map_count;

	long r = df_syscall1(DF_SYS_TASK_SPAWN_EX_FDS, (long)(uintptr_t)&desc);
	if (r == -ENOSYS && map_count == 0) {
		r = df_syscall1(DF_SYS_TASK_SPAWN_EX, (long)(uintptr_t)&desc.base);
	}
	return r;
}

__attribute__((__visibility__("hidden")))
long __dinoforge_spawn_ex(
	const char *path,
	const char *argv_buf,
	size_t argv_len,
	const char *envp_buf,
	size_t envp_len,
	int stdio_fds[3])
{
	return __dinoforge_spawn_ex_fds(
		path, argv_buf, argv_len, envp_buf, envp_len,
		stdio_fds, NULL, NULL, 0);
}

/* -------------------------------------------------------------------------
 * Stat / Statx Filling Helpers
 * ------------------------------------------------------------------------- */
static uint64_t df_fnv1a64_path(const char *path)
{
	char joined[512];
	const char *src = path;
	if (!src || !*src)
		src = "/";
	else if (src[0] != '/') {
		char cwd[256];
		long n = df_syscall2(DF_SYS_FS_GETCWD, (long)(uintptr_t)cwd, (long)(sizeof(cwd) - 1));
		if (n > 0 && n < (long)sizeof(cwd)) {
			cwd[n] = '\0';
			size_t cl = (size_t)n;
			size_t rl = strlen(src);
			if (cl + 1 + rl < sizeof(joined)) {
				memcpy(joined, cwd, cl);
				if (cwd[cl - 1] != '/')
					joined[cl++] = '/';
				memcpy(joined + cl, src, rl + 1);
				src = joined;
			}
		}
	}

	/* Canonicalize segments so `/lib`, `/lib/`, `/lib/.`, `/a/../lib` hash identically. */
	const char *segs[64];
	size_t lens[64];
	int depth = 0;
	const char *p = src;
	while (*p) {
		while (*p == '/') p++;
		if (!*p) break;
		const char *start = p;
		while (*p && *p != '/') p++;
		size_t len = (size_t)(p - start);
		if (len == 1 && start[0] == '.') {
			continue;
		} else if (len == 2 && start[0] == '.' && start[1] == '.') {
			if (depth > 0) depth--;
		} else if (depth < 64) {
			segs[depth] = start;
			lens[depth] = len;
			depth++;
		}
	}

	uint64_t h = 14695981039346656037ULL;
	if (depth == 0) {
		h ^= (unsigned char)'/';
		h *= 1099511628211ULL;
	} else {
		for (int i = 0; i < depth; i++) {
			h ^= (unsigned char)'/';
			h *= 1099511628211ULL;
			for (size_t j = 0; j < lens[i]; j++) {
				h ^= (unsigned char)segs[i][j];
				h *= 1099511628211ULL;
			}
		}
	}
	return (h <= 1ULL) ? (h + 2ULL) : h;
}

static inline uint32_t df_stat_base_kind(uint32_t raw_kind)
{
	return raw_kind & 0xFFFFU;
}

static inline mode_t df_stat_perm_mode(uint32_t raw_kind, mode_t fallback)
{
	uint32_t enc = (raw_kind >> 16) & 0xFFFFU;
	if (enc & 0x8000U)
		return (mode_t)(enc & 07777U);
	return fallback;
}

static void df_fill_kstat(struct kstat *kst, const struct df_file_stat *fst, uint8_t kind, uint64_t path_ino)
{
	uint32_t bkind = df_stat_base_kind(fst->kind);
	memset(kst, 0, sizeof(*kst));
	kst->st_dev = 1;
	/* Never derive st_ino from content hash (fst->crc32c); SQLite/Firefox require
	 * st_ino to stay constant across 0-byte creation and subsequent writes. */
	kst->st_ino = (ino_t)(path_ino > 1ULL ? path_ino : 2ULL);
	kst->st_nlink = 1;
	kst->st_blksize = 4096;
	if (kind == DF_KIND_DIR || bkind == DF_STAT_DIR) {
		kst->st_mode = S_IFDIR | df_stat_perm_mode(fst->kind, 0755);
		kst->st_nlink = 2;
	} else if (kind == DF_KIND_PIPE || bkind == DF_STAT_FIFO) {
		kst->st_mode = S_IFIFO | df_stat_perm_mode(fst->kind, 0600);
	} else if (kind == DF_KIND_SOCKET || bkind == DF_STAT_SOCK) {
		kst->st_mode = S_IFSOCK | df_stat_perm_mode(fst->kind, 0666);
	} else if (kind == DF_KIND_PTY || bkind == DF_STAT_CHR ||
	           kind == DF_KIND_CONSOLE || kind == DF_KIND_DEVNULL || kind == DF_KIND_URANDOM) {
		mode_t dflt = (kind == DF_KIND_PTY || bkind == DF_STAT_CHR) ? 0620 : 0666;
		kst->st_mode = S_IFCHR | df_stat_perm_mode(fst->kind, dflt);
	} else {
		kst->st_mode = S_IFREG | df_stat_perm_mode(fst->kind, 0755);
		kst->st_size = (off_t)fst->size_bytes;
		kst->st_blocks = (blkcnt_t)((fst->size_bytes + 511) / 512);
	}
}

static void df_fill_statx(struct df_linux_statx *stx, const struct df_file_stat *fst, uint8_t kind, uint64_t path_ino)
{
	uint32_t bkind = df_stat_base_kind(fst->kind);
	memset(stx, 0, sizeof(*stx));
	stx->stx_mask = 0x7ff;
	stx->stx_blksize = 4096;
	stx->stx_nlink = 1;
	stx->stx_ino = (path_ino > 1ULL ? path_ino : 2ULL);
	stx->stx_dev_major = 1;
	if (kind == DF_KIND_DIR || bkind == DF_STAT_DIR) {
		stx->stx_mode = (uint16_t)(S_IFDIR | df_stat_perm_mode(fst->kind, 0755));
		stx->stx_nlink = 2;
	} else if (kind == DF_KIND_PIPE || bkind == DF_STAT_FIFO) {
		stx->stx_mode = (uint16_t)(S_IFIFO | df_stat_perm_mode(fst->kind, 0600));
	} else if (kind == DF_KIND_SOCKET || bkind == DF_STAT_SOCK) {
		stx->stx_mode = (uint16_t)(S_IFSOCK | df_stat_perm_mode(fst->kind, 0666));
	} else if (kind == DF_KIND_PTY || bkind == DF_STAT_CHR ||
	           kind == DF_KIND_CONSOLE || kind == DF_KIND_DEVNULL || kind == DF_KIND_URANDOM) {
		mode_t dflt = (kind == DF_KIND_PTY || bkind == DF_STAT_CHR) ? 0620 : 0666;
		stx->stx_mode = (uint16_t)(S_IFCHR | df_stat_perm_mode(fst->kind, dflt));
	} else {
		stx->stx_mode = (uint16_t)(S_IFREG | df_stat_perm_mode(fst->kind, 0755));
		stx->stx_size = fst->size_bytes;
		stx->stx_blocks = (fst->size_bytes + 511) / 512;
	}
}

static void df_fill_statfs(struct statfs *sfs)
{
	memset(sfs, 0, sizeof(*sfs));
	sfs->f_type = 0x44494E4FUL; /* "DINO" */
	sfs->f_bsize = 4096UL;
	sfs->f_frsize = 4096UL;
	sfs->f_blocks = 262144ULL;  /* 1 GiB in 4 KiB blocks */
	sfs->f_bfree = 196608ULL;
	sfs->f_bavail = 196608ULL;
	sfs->f_files = 65536ULL;
	sfs->f_ffree = 60000ULL;
	sfs->f_fsid.__val[0] = 0x44494E4F;
	sfs->f_fsid.__val[1] = 1;
	sfs->f_namelen = 255UL;
	sfs->f_flags = 0UL;
}

static long df_stat_resolved(int dirfd, const char *path, struct df_file_stat *out, uint8_t *out_kind, uint64_t *out_ino)
{
	if (out_ino) *out_ino = 0;
	if (!path || !*path) {
		if (dirfd >= 0) {
			struct df_open_desc d;
			int r = df_lookup_fd(dirfd, &d, 0);
			if (r < 0) return r;
			*out_kind = d.kind;
			if (out_ino) {
				if (d.path[0] != '\0')
					*out_ino = df_fnv1a64_path(d.path);
				else
					*out_ino = (d.cap_id != 0) ? ((uint64_t)d.cap_id + 2ULL)
					                           : ((uint64_t)dirfd + 2ULL);
			}
			if (d.cap_id != 0) {
				long sr = df_syscall3(DF_SYS_FS_STAT, (long)d.cap_id, 0, (long)(uintptr_t)out);
				if (sr < 0 && (d.kind == DF_KIND_PIPE || d.kind == DF_KIND_SOCKET ||
				               d.kind == DF_KIND_EVENTFD || d.kind == DF_KIND_EPOLL)) {
					memset(out, 0, sizeof(*out));
					out->kind = (d.kind == DF_KIND_PIPE) ? DF_STAT_FIFO : DF_STAT_SOCK;
					return 0;
				}
				return sr;
			}
			memset(out, 0, sizeof(*out));
			out->kind = (d.kind == DF_KIND_DIR) ? DF_STAT_DIR : DF_STAT_FILE;
			return 0;
		}
		return -ENOENT;
	}
	char full[256];
	int r = df_resolve_at_path(dirfd, path, full);
	if (r < 0) return r;
	if (strcmp(full, "/dev/null") == 0) {
		memset(out, 0, sizeof(*out));
		*out_kind = DF_KIND_DEVNULL;
		if (out_ino) *out_ino = df_fnv1a64_path(full);
		return 0;
	}
	if (strcmp(full, "/dev/urandom") == 0 || strcmp(full, "/dev/random") == 0) {
		memset(out, 0, sizeof(*out));
		*out_kind = DF_KIND_URANDOM;
		if (out_ino) *out_ino = df_fnv1a64_path(full);
		return 0;
	}
	if (df_is_root_path(full)) {
		memset(out, 0, sizeof(*out));
		out->kind = DF_STAT_DIR;
		*out_kind = DF_KIND_DIR;
		if (out_ino) *out_ino = df_fnv1a64_path("/");
		return 0;
	}
	long sr = df_syscall3(DF_SYS_FS_STAT, (long)(uintptr_t)full, (long)strlen(full), (long)(uintptr_t)out);
	if (sr == 0) {
		uint32_t bkind = df_stat_base_kind(out->kind);
		if (bkind == DF_STAT_DIR)
			*out_kind = DF_KIND_DIR;
		else if (bkind == DF_STAT_CHR)
			*out_kind = DF_KIND_PTY;
		else
			*out_kind = DF_KIND_FILE;
		if (out_ino)
			*out_ino = df_fnv1a64_path(full);
	}
	return sr;
}

/* -------------------------------------------------------------------------
 * I/O Implementations (openat, read, write, readv, writev, pread, pwrite, lseek, getdents)
 * ------------------------------------------------------------------------- */
static long df_sys_openat(int dirfd, const char *path, int flags, int mode)
{
	char full[256];
	int r = df_resolve_at_path(dirfd, path, full);
	if (r < 0) return r;

	int cloexec = !!(flags & O_CLOEXEC);

	if (strcmp(full, "/dev/null") == 0)
		return df_install_fd(0, DF_KIND_DEVNULL, (uint32_t)flags, cloexec, 0, 0, full);
	if (strcmp(full, "/dev/urandom") == 0 || strcmp(full, "/dev/random") == 0)
		return df_install_fd(0, DF_KIND_URANDOM, (uint32_t)flags, cloexec, 0, 0, full);
	if (strcmp(full, "/dev/tty") == 0 || strcmp(full, "/dev/console") == 0)
		return df_install_fd(0, DF_KIND_CONSOLE, (uint32_t)flags, cloexec, 0, 0, full);
	if (strcmp(full, "/dev/ptmx") == 0 ||
	    (strncmp(full, "/dev/pts/", 9) == 0 && full[9] >= '0' && full[9] <= '9')) {
		if (flags & O_DIRECTORY)
			return -ENOTDIR;
		uint32_t df_flags = 0;
		int acc = flags & O_ACCMODE;
		if (acc == O_RDONLY || acc == O_RDWR) df_flags |= DF_O_READ;
		if (acc == O_WRONLY || acc == O_RDWR) df_flags |= DF_O_WRITE;
		if (df_flags == 0) df_flags = DF_O_READ | DF_O_WRITE;
		if (flags & O_NONBLOCK) df_flags |= 0x800U;
		if (flags & O_CLOEXEC) df_flags |= 0x80000U;
		long cap = df_syscall4(
			DF_SYS_FS_OPEN, (long)(uintptr_t)full, (long)strlen(full), (long)df_flags, 0L);
		if (cap < 0)
			return cap;
		int fd = df_install_fd((uint32_t)cap, DF_KIND_PTY, (uint32_t)flags, cloexec, 0, 0, full);
		if (fd < 0) {
			df_syscall1(DF_SYS_FS_CLOSE, cap);
			return fd;
		}
		return fd;
	}

	if (df_is_root_path(full)) {
		if ((flags & O_ACCMODE) != O_RDONLY)
			return -EISDIR;
		return df_install_fd(0, DF_KIND_DIR, (uint32_t)flags, cloexec, 0, 0, "/");
	}

	if ((flags & (O_CREAT | O_EXCL)) != (O_CREAT | O_EXCL)) {
		struct df_file_stat fst;
		long exists = df_syscall3(
			DF_SYS_FS_STAT, (long)(uintptr_t)full, (long)strlen(full), (long)(uintptr_t)&fst);
		if (exists == 0) {
			if (df_stat_base_kind(fst.kind) == DF_STAT_DIR) {
				if ((flags & O_ACCMODE) != O_RDONLY)
					return -EISDIR;
				return df_install_fd(0, DF_KIND_DIR, (uint32_t)flags, cloexec, 0, 0, full);
			}
			if (flags & O_DIRECTORY)
				return -ENOTDIR;
		} else {
			if (!(flags & O_CREAT))
				return exists;
		}
	}

	uint32_t df_flags = 0;
	int acc = flags & O_ACCMODE;
	if (acc == O_RDONLY || acc == O_RDWR) df_flags |= DF_O_READ;
	if (acc == O_WRONLY || acc == O_RDWR) df_flags |= DF_O_WRITE;
	if (flags & O_CREAT) df_flags |= DF_O_CREATE;
	if (flags & O_TRUNC) df_flags |= DF_O_TRUNC;
	if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) df_flags |= DF_O_EXCL;
	if (df_flags == 0) df_flags = DF_O_READ;

	uint32_t um = __atomic_load_n(&g_umask, __ATOMIC_RELAXED) & 0777U;
	long mode_arg = (flags & O_CREAT)
		? (long)(DF_FS_MODE_VALID | (((uint32_t)mode & ~um) & 07777U))
		: 0L;
	long cap = df_syscall4(
		DF_SYS_FS_OPEN, (long)(uintptr_t)full, (long)strlen(full), (long)df_flags, mode_arg);
	if (cap < 0)
		return cap;

	int fd = df_install_fd((uint32_t)cap, DF_KIND_FILE, (uint32_t)flags, cloexec, 0, 0, full);
	if (fd < 0) {
		df_syscall1(DF_SYS_FS_CLOSE, cap);
		return fd;
	}
	return fd;
}

static void df_wait_pipe_cap(uint32_t cap_id, uint32_t events)
{
	long ep = df_syscall1(DF_SYS_EPOLL_CREATE, 0);
	if (ep >= 0) {
		struct epoll_event ev;
		memset(&ev, 0, sizeof(ev));
		ev.events = events;
		ev.data.u64 = (uint64_t)cap_id;
		if (df_syscall4(DF_SYS_EPOLL_CTL, ep, EPOLL_CTL_ADD, (long)cap_id, (long)(uintptr_t)&ev) == 0) {
			struct epoll_event out_ev;
			(void)df_syscall4(DF_SYS_EPOLL_WAIT, ep, (long)(uintptr_t)&out_ev, 1, 50L);
		}
		df_syscall1(DF_SYS_FS_CLOSE, ep);
		return;
	}
	df_syscall1(DF_SYS_SLEEP_NS, 1000000L);
}

static long df_read_desc(const struct df_open_desc *d, void *buf, size_t count)
{
	if (count == 0) return 0;
	if (!buf) return -EFAULT;

	switch (d->kind) {
	case DF_KIND_DEVNULL:
		return 0;
	case DF_KIND_URANDOM: {
		size_t chunk = count > 65536 ? 65536 : count;
		return df_syscall3(DF_SYS_GETRANDOM, (long)(uintptr_t)buf, (long)chunk, 0);
	}
	case DF_KIND_CONSOLE: {
		char *out = (char *)buf;
		size_t max_r = count > 256 ? 256 : count;
		size_t got = 0;
		while (got < max_r) {
			long r = df_syscall3(
				DF_SYS_DEBUG_READ,
				(long)(uintptr_t)(out + got),
				1,
				(got == 0 && !d->nonblock) ? 1L : 0L);
			if (r < 0) return got > 0 ? (long)got : r;
			if (r == 0) break;
			got += (size_t)r;
			if (out[got - 1] == '\n' || out[got - 1] == '\r')
				break;
		}
		if (got == 0 && d->nonblock) return -EAGAIN;
		return (long)got;
	}
	case DF_KIND_DIR:
		return -EISDIR;
	case DF_KIND_SOCKET: {
		size_t chunk = (count > DF_ZC_MAX_CHUNK) ? DF_ZC_MAX_CHUNK : count;
		return df_syscall4(DF_SYS_NET_RECV, (long)d->cap_id, (long)(uintptr_t)buf, (long)chunk, 0L);
	}
	case DF_KIND_PIPE:
	case DF_KIND_PTY: {
		size_t chunk = count > 65536 ? 65536 : count;
		for (;;) {
			long r = df_syscall4(
				DF_SYS_FS_READ, (long)d->cap_id, (long)(uintptr_t)buf, (long)chunk, -1L);
			if (r != -EAGAIN || d->nonblock)
				return r;
			df_wait_pipe_cap(d->cap_id, EPOLLIN | EPOLLHUP | EPOLLERR);
		}
	}
	case DF_KIND_FILE: {
		uint8_t *p = (uint8_t *)buf;
		size_t left = count;
		while (left > 0) {
			size_t chunk;
			size_t mis = (size_t)((uintptr_t)p & 4095UL);
			if (mis != 0 && left >= 8192UL) {
				chunk = 4096UL - mis;
			} else {
				chunk = (left > DF_ZC_MAX_CHUNK) ? DF_ZC_MAX_CHUNK : left;
				if (mis == 0 && chunk > 4096UL && (chunk & 4095UL) != 0)
					chunk &= ~4095UL;
			}
			long r = df_syscall4(
				DF_SYS_FS_READ, (long)d->cap_id, (long)(uintptr_t)p, (long)chunk, -1L);
			if (r == -EINVAL && chunk > 65536UL) {
				chunk = (left > 65536UL) ? 65536UL : left;
				r = df_syscall4(
					DF_SYS_FS_READ, (long)d->cap_id, (long)(uintptr_t)p, (long)chunk, -1L);
			}
			if (r < 0)
				return (left < count) ? (long)(count - left) : r;
			if (r == 0)
				break;
			p += (size_t)r;
			left -= (size_t)r;
			if ((size_t)r < chunk)
				break;
		}
		return (long)(count - left);
	}
	case DF_KIND_EVENTFD: {
		size_t chunk = count > 65536 ? 65536 : count;
		return df_syscall4(
			DF_SYS_FS_READ, (long)d->cap_id, (long)(uintptr_t)buf, (long)chunk, -1L);
	}
	default:
		return -EBADF;
	}
}

static long df_write_desc(const struct df_open_desc *d, const void *buf, size_t count)
{
	if (count == 0) return 0;
	if (!buf) return -EFAULT;

	switch (d->kind) {
	case DF_KIND_DEVNULL:
		return (long)count;
	case DF_KIND_CONSOLE: {
		const uint8_t *p = (const uint8_t *)buf;
		size_t left = count;
		while (left > 0) {
			size_t chunk = left > 4096 ? 4096 : left;
			long r = df_syscall2(DF_SYS_DEBUG_WRITE, (long)(uintptr_t)p, (long)chunk);
			if (r < 0) return (left < count) ? (long)(count - left) : r;
			if (r == 0) break;
			p += (size_t)r;
			left -= (size_t)r;
		}
		return (long)(count - left);
	}
	case DF_KIND_SOCKET: {
		size_t chunk = (count > DF_ZC_MAX_CHUNK) ? DF_ZC_MAX_CHUNK : count;
		long r = df_syscall6(DF_SYS_NET_SEND, (long)d->cap_id, (long)(uintptr_t)buf, (long)chunk, 0L, 0L, 0L);
		return (r == -ENOENT) ? -EPIPE : r;
	}
	case DF_KIND_FILE: {
		if (d->open_flags & O_APPEND)
			df_syscall3(DF_SYS_FS_SEEK, (long)d->cap_id, 0, SEEK_END);
		const uint8_t *p = (const uint8_t *)buf;
		size_t left = count;
		while (left > 0) {
			size_t chunk;
			size_t mis = (size_t)((uintptr_t)p & 4095UL);
			if (mis != 0 && left >= 8192UL) {
				chunk = 4096UL - mis;
			} else {
				chunk = (left > DF_ZC_MAX_CHUNK) ? DF_ZC_MAX_CHUNK : left;
				if (mis == 0 && chunk > 4096UL && (chunk & 4095UL) != 0)
					chunk &= ~4095UL;
			}
			long r = df_syscall3(
				DF_SYS_FS_WRITE, (long)d->cap_id, (long)(uintptr_t)p, (long)chunk);
			if (r == -EINVAL && chunk > 65536UL) {
				chunk = (left > 65536UL) ? 65536UL : left;
				r = df_syscall3(
					DF_SYS_FS_WRITE, (long)d->cap_id, (long)(uintptr_t)p, (long)chunk);
			}
			if (r < 0) return (left < count) ? (long)(count - left) : r;
			if (r == 0) break;
			p += (size_t)r;
			left -= (size_t)r;
		}
		return (long)(count - left);
	}
	case DF_KIND_PIPE:
	case DF_KIND_PTY: {
		const uint8_t *p = (const uint8_t *)buf;
		size_t left = count;
		while (left > 0) {
			size_t chunk = left > 65536 ? 65536 : left;
			long r = df_syscall3(DF_SYS_FS_WRITE, (long)d->cap_id, (long)(uintptr_t)p, (long)chunk);
			if (r == -EAGAIN) {
				if (d->nonblock)
					return (left < count) ? (long)(count - left) : -EAGAIN;
				df_wait_pipe_cap(d->cap_id, EPOLLOUT | EPOLLHUP | EPOLLERR);
				continue;
			}
			if (r == -ENOENT)
				return (left < count) ? (long)(count - left) : -EPIPE;
			if (r < 0)
				return (left < count) ? (long)(count - left) : r;
			if (r == 0)
				break;
			p += (size_t)r;
			left -= (size_t)r;
		}
		return (long)(count - left);
	}
	case DF_KIND_EVENTFD: {
		size_t chunk = count > 65536 ? 65536 : count;
		return df_syscall3(DF_SYS_FS_WRITE, (long)d->cap_id, (long)(uintptr_t)buf, (long)chunk);
	}
	default:
		return -EBADF;
	}
}

static long df_read_file_at(uint32_t cap_id, void *buf, size_t count, off_t offset)
{
	if (offset < 0) return -EINVAL;
	if (count == 0) return 0;
	if (!buf) return -EFAULT;

	uint8_t *p = (uint8_t *)buf;
	size_t left = count;
	off_t cur_off = offset;

	/* Note: kernel handle_fs_read treats a3 == 0 as `use_cursor`, so when reading
	 * starting at offset == 0 we save/seek/restore once for the initial chunk and
	 * then use direct a3 = cur_off (> 0) with zero additional seek traps. */
	if (cur_off == 0) {
		size_t chunk;
		size_t mis = (size_t)((uintptr_t)p & 4095UL);
		if (mis != 0 && left >= 8192UL) {
			chunk = 4096UL - mis;
		} else {
			chunk = (left > DF_ZC_MAX_CHUNK) ? DF_ZC_MAX_CHUNK : left;
			if (mis == 0 && chunk > 4096UL && (chunk & 4095UL) != 0)
				chunk &= ~4095UL;
		}
		long saved = df_syscall3(DF_SYS_FS_SEEK, (long)cap_id, 0, SEEK_CUR);
		if (saved < 0) return saved;
		long sk = df_syscall3(DF_SYS_FS_SEEK, (long)cap_id, 0L, SEEK_SET);
		if (sk < 0) return sk;
		long r = df_syscall4(
			DF_SYS_FS_READ, (long)cap_id, (long)(uintptr_t)p, (long)chunk, -1L);
		if (r == -EINVAL && chunk > 65536UL) {
			chunk = (left > 65536UL) ? 65536UL : left;
			r = df_syscall4(
				DF_SYS_FS_READ, (long)cap_id, (long)(uintptr_t)p, (long)chunk, -1L);
		}
		df_syscall3(DF_SYS_FS_SEEK, (long)cap_id, saved, SEEK_SET);
		if (r <= 0) return r;
		p += (size_t)r;
		left -= (size_t)r;
		cur_off += (off_t)r;
		if ((size_t)r < chunk || left == 0)
			return (long)(count - left);
	}

	while (left > 0) {
		size_t chunk;
		size_t mis = (size_t)((uintptr_t)p & 4095UL);
		if (mis != 0 && left >= 8192UL) {
			chunk = 4096UL - mis;
		} else {
			chunk = (left > DF_ZC_MAX_CHUNK) ? DF_ZC_MAX_CHUNK : left;
			if (mis == 0 && chunk > 4096UL && (chunk & 4095UL) != 0)
				chunk &= ~4095UL;
		}
		long r = df_syscall4(
			DF_SYS_FS_READ, (long)cap_id, (long)(uintptr_t)p, (long)chunk, (long)cur_off);
		if (r == -EINVAL && chunk > 65536UL) {
			chunk = (left > 65536UL) ? 65536UL : left;
			r = df_syscall4(
				DF_SYS_FS_READ, (long)cap_id, (long)(uintptr_t)p, (long)chunk, (long)cur_off);
		}
		if (r < 0)
			return (left < count) ? (long)(count - left) : r;
		if (r == 0)
			break;
		p += (size_t)r;
		left -= (size_t)r;
		cur_off += (off_t)r;
		if ((size_t)r < chunk)
			break;
	}
	return (long)(count - left);
}

static long df_sys_sendfile(int out_fd, int in_fd, off_t *ofs, size_t count)
{
	struct df_open_desc out_d, in_d;
	int ro = df_lookup_fd(out_fd, &out_d, 0);
	if (ro < 0) return ro;
	int ri = df_lookup_fd(in_fd, &in_d, 0);
	if (ri < 0) return ri;
	if (in_d.kind == DF_KIND_DIR || out_d.kind == DF_KIND_DIR)
		return -EINVAL;
	if (ofs && (in_d.kind != DF_KIND_FILE || in_d.cap_id == 0))
		return -ESPIPE;
	if (count == 0)
		return 0;

	if (out_d.cap_id != 0 && in_d.cap_id != 0) {
		long sr = df_syscall4(
			DF_SYS_SENDFILE,
			(long)out_d.cap_id,
			(long)in_d.cap_id,
			(long)(uintptr_t)ofs,
			(long)count);
		if (sr != -ENOSYS)
			return sr;
	}

	__attribute__((aligned(4096))) uint8_t zc_buf[16384];
	size_t total = 0;
	off_t cur_ofs = ofs ? *ofs : 0;
	if (ofs && cur_ofs < 0)
		return -EINVAL;

	while (total < count) {
		size_t want = count - total;
		if (want > sizeof(zc_buf)) want = sizeof(zc_buf);
		long rn = ofs
			? df_read_file_at(in_d.cap_id, zc_buf, want, cur_ofs)
			: df_read_desc(&in_d, zc_buf, want);
		if (rn < 0)
			return (total > 0) ? (long)total : rn;
		if (rn == 0)
			break;
		long wn = df_write_desc(&out_d, zc_buf, (size_t)rn);
		if (wn < 0)
			return (total > 0) ? (long)total : wn;
		total += (size_t)wn;
		if (ofs) {
			cur_ofs += (off_t)wn;
			*ofs = cur_ofs;
		}
		if (wn < rn)
			break;
	}
	return (long)total;
}

static long df_sys_readv(int fd, const struct iovec *iov, int iovcnt)
{
	if (iovcnt < 0) return -EINVAL;
	struct df_open_desc d;
	int r = df_lookup_fd(fd, &d, 0);
	if (r < 0) return r;
	long total = 0;
	for (int i = 0; i < iovcnt; i++) {
		if (iov[i].iov_len == 0) continue;
		long n = df_read_desc(&d, iov[i].iov_base, iov[i].iov_len);
		if (n < 0) return total > 0 ? total : n;
		total += n;
		if ((size_t)n < iov[i].iov_len) break;
	}
	return total;
}

static long df_sys_writev(int fd, const struct iovec *iov, int iovcnt)
{
	if (iovcnt < 0) return -EINVAL;
	struct df_open_desc d;
	int r = df_lookup_fd(fd, &d, 0);
	if (r < 0) return r;
	long total = 0;
	for (int i = 0; i < iovcnt; i++) {
		if (iov[i].iov_len == 0) continue;
		long n = df_write_desc(&d, iov[i].iov_base, iov[i].iov_len);
		if (n < 0) return total > 0 ? total : n;
		total += n;
		if ((size_t)n < iov[i].iov_len) break;
	}
	return total;
}

static long df_sys_getdents64(int fd, void *buf, size_t count)
{
	struct df_open_desc d;
	int r = df_lookup_fd(fd, &d, 0);
	if (r < 0) return r;
	if (d.kind != DF_KIND_DIR) return -ENOTDIR;

	char list_buf[4096];
	const char *dirp = df_is_root_path(d.path) ? "" : d.path;
	size_t dir_len = strlen(dirp);
	long n = df_syscall4(
		DF_SYS_FS_LIST, (long)(uintptr_t)list_buf, sizeof(list_buf),
		(long)(uintptr_t)dirp, (long)dir_len);
	if (n < 0) return n;
	if ((size_t)n >= sizeof(list_buf)) n = sizeof(list_buf) - 1;
	list_buf[n] = '\0';

	size_t out_used = 0;
	uint32_t entry_idx = 0;
	size_t pos = 0;
	while (pos < (size_t)n) {
		size_t start = pos;
		while (pos < (size_t)n && list_buf[pos] != '\n') pos++;
		size_t len = pos - start;
		if (pos < (size_t)n && list_buf[pos] == '\n') pos++;
		if (len == 0) continue;

		if (entry_idx < d.dir_pos) {
			entry_idx++;
			continue;
		}

		int has_slash = (list_buf[start + len - 1] == '/');
		if (has_slash)
			len--;
		if (len == 0) {
			entry_idx++;
			continue;
		}
		if (len > 255) len = 255;

		size_t reclen = (offsetof(struct dirent, d_name) + len + 1 + 7) & ~(size_t)7;
		if (out_used + reclen > count) {
			if (out_used == 0) return -EINVAL;
			break;
		}

		unsigned char dtype = has_slash ? DT_DIR : DT_UNKNOWN;
		ino_t ino_val = (ino_t)(entry_idx + 2);
		char child[256];
		size_t dlen = strlen(dirp);
		if (dlen + 1 + len < sizeof(child)) {
			size_t p = 0;
			if (dlen > 0) {
				memcpy(child, dirp, dlen);
				p = dlen;
				if (child[p - 1] != '/')
					child[p++] = '/';
			} else {
				child[p++] = '/';
			}
			memcpy(child + p, list_buf + start, len);
			p += len;
			child[p] = '\0';
			if (!has_slash) {
				struct df_file_stat fst;
				if (df_syscall3(DF_SYS_FS_STAT, (long)(uintptr_t)child, (long)p,
				                (long)(uintptr_t)&fst) == 0) {
					uint32_t bkind = df_stat_base_kind(fst.kind);
					if (bkind == DF_STAT_DIR) {
						dtype = DT_DIR;
						ino_val = (ino_t)df_fnv1a64_path(child);
					} else if (bkind == DF_STAT_FILE) {
						dtype = DT_REG;
						ino_val = (ino_t)df_fnv1a64_path(child);
					} else if (bkind == DF_STAT_FIFO) {
						dtype = DT_FIFO;
					} else if (bkind == DF_STAT_SOCK) {
						dtype = DT_SOCK;
					} else if (bkind == DF_STAT_CHR) {
						dtype = DT_CHR;
					}
				}
			} else {
				ino_val = (ino_t)df_fnv1a64_path(child);
			}
		}

		struct dirent *de = (struct dirent *)((uint8_t *)buf + out_used);
		memset(de, 0, reclen);
		de->d_ino = ino_val;
		de->d_off = (off_t)(entry_idx + 1);
		de->d_reclen = (unsigned short)reclen;
		de->d_type = dtype;
		memcpy(de->d_name, list_buf + start, len);
		de->d_name[len] = '\0';
		out_used += reclen;
		entry_idx++;
	}

	df_spin_lock(&g_fd_lock);
	if (g_fds[fd].used) {
		g_descs[g_fds[fd].desc_idx].dir_pos = entry_idx;
	}
	df_spin_unlock(&g_fd_lock);
	return (long)out_used;
}

/* -------------------------------------------------------------------------
 * Socket & SCM_RIGHTS Helpers
 * ------------------------------------------------------------------------- */
static int df_extract_ipv4(const struct sockaddr *sa, socklen_t len, uint32_t *ip_out, uint16_t *port_out)
{
	if (!sa) return -EFAULT;
	if (sa->sa_family == AF_INET) {
		if (len < (socklen_t)sizeof(struct sockaddr_in)) return -EINVAL;
		const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
		uint32_t ip_be = sin->sin_addr.s_addr;
		*ip_out = ((ip_be & 0xFFU) << 24) | ((ip_be & 0xFF00U) << 8) |
		          ((ip_be >> 8) & 0xFF00U) | ((ip_be >> 24) & 0xFFU);
		uint16_t port_be = sin->sin_port;
		*port_out = (uint16_t)((port_be >> 8) | (port_be << 8));
		return 0;
	}
	return -EAFNOSUPPORT;
}

static long df_sys_sendmsg(int fd, const struct msghdr *msg, int flags)
{
	if (!msg) return -EFAULT;
	struct df_open_desc d;
	int r = df_lookup_fd(fd, &d, 0);
	if (r < 0) return r;
	if (d.kind != DF_KIND_SOCKET) return -ENOTSOCK;

	if (msg->msg_name && d.sock_domain != AF_UNIX) {
		uint32_t ip_host = 0;
		uint16_t port_host = 0;
		int er = df_extract_ipv4((const struct sockaddr *)msg->msg_name, msg->msg_namelen, &ip_host, &port_host);
		if (er < 0) return er;
		if (ip_host != 0 && port_host != 0) {
			long cr = df_syscall3(DF_SYS_NET_CONNECT, (long)d.cap_id, (long)ip_host, (long)port_host);
			if (cr < 0) return cr;
		}
	}

	uint32_t caps[16];
	size_t nrights = 0;

	if (msg->msg_control && msg->msg_controllen >= sizeof(struct cmsghdr)) {
		for (struct cmsghdr *cmsg = CMSG_FIRSTHDR((struct msghdr *)msg);
		     cmsg != 0;
		     cmsg = CMSG_NXTHDR((struct msghdr *)msg, cmsg)) {
			if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
				if (cmsg->cmsg_len < CMSG_LEN(0))
					return -EINVAL;
				size_t payload_bytes = (size_t)(cmsg->cmsg_len - CMSG_LEN(0));
				size_t nfds = payload_bytes / sizeof(int);
				if (nrights + nfds > 16)
					return -EINVAL;
				const int *fds = (const int *)CMSG_DATA(cmsg);
				for (size_t i = 0; i < nfds; i++) {
					struct df_open_desc rd;
					if (df_lookup_fd(fds[i], &rd, 0) < 0 || rd.cap_id == 0)
						return -EBADF;
					caps[nrights++] = rd.cap_id;
				}
			}
		}
	}

	struct df_socket_msg_desc desc;
	desc.iov_ptr = (uint64_t)(uintptr_t)msg->msg_iov;
	desc.iov_count = (size_t)msg->msg_iovlen;
	desc.rights_caps_ptr = (uint64_t)(uintptr_t)caps;
	desc.rights_count = nrights;
	desc.flags = (uint32_t)flags;
	desc._pad = 0;

	long sr = df_syscall3(DF_SYS_SOCKET_SENDMSG, (long)d.cap_id, (long)(uintptr_t)&desc, (long)flags);
	return (sr == -ENOENT) ? -EPIPE : sr;
}

static long df_sys_recvmsg(int fd, struct msghdr *msg, int flags)
{
	if (!msg) return -EFAULT;
	struct df_open_desc d;
	int r = df_lookup_fd(fd, &d, 0);
	if (r < 0) return r;
	if (d.kind != DF_KIND_SOCKET) return -ENOTSOCK;

	uint32_t caps[16];
	size_t max_caps = 0;
	if (msg->msg_control && msg->msg_controllen > CMSG_SPACE(0)) {
		size_t avail = (size_t)msg->msg_controllen - CMSG_SPACE(0);
		max_caps = avail / sizeof(int);
		if (max_caps > 16) max_caps = 16;
	}

	struct df_socket_msg_desc desc;
	desc.iov_ptr = (uint64_t)(uintptr_t)msg->msg_iov;
	desc.iov_count = (size_t)msg->msg_iovlen;
	desc.rights_caps_ptr = (uint64_t)(uintptr_t)caps;
	desc.rights_count = max_caps;
	desc.flags = (uint32_t)flags;
	desc._pad = 0;

	long n = df_syscall3(DF_SYS_SOCKET_RECVMSG, (long)d.cap_id, (long)(uintptr_t)&desc, (long)flags);
	if (n < 0) return n;

	if (desc.rights_count > 0 && msg->msg_control &&
	    msg->msg_controllen >= CMSG_SPACE(desc.rights_count * sizeof(int))) {
		struct cmsghdr *cmsg = (struct cmsghdr *)msg->msg_control;
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = (socklen_t)CMSG_LEN(desc.rights_count * sizeof(int));
		int *out_fds = (int *)CMSG_DATA(cmsg);
		for (size_t i = 0; i < desc.rights_count; i++) {
			struct df_file_stat fst;
			uint8_t kind = DF_KIND_FILE;
			if (df_syscall3(DF_SYS_FS_STAT, (long)caps[i], 0, (long)(uintptr_t)&fst) == 0) {
				uint32_t bkind = df_stat_base_kind(fst.kind);
				if (bkind == DF_STAT_FIFO) kind = DF_KIND_PIPE;
				else if (bkind == DF_STAT_SOCK) kind = DF_KIND_SOCKET;
				else if (bkind == DF_STAT_DIR) kind = DF_KIND_DIR;
				else if (bkind == DF_STAT_CHR) kind = DF_KIND_PTY;
			}
			uint16_t sdom = 0, styp = 0;
			if (kind == DF_KIND_SOCKET)
				df_probe_socket_meta(caps[i], &sdom, &styp);
			int nfd = df_install_fd(
				caps[i], kind, O_RDWR, !!(flags & MSG_CMSG_CLOEXEC), sdom, styp, "");
			if (nfd < 0) {
				df_syscall1(DF_SYS_FS_CLOSE, (long)caps[i]);
				out_fds[i] = -1;
			} else {
				out_fds[i] = nfd;
			}
		}
		msg->msg_controllen = (socklen_t)CMSG_SPACE(desc.rights_count * sizeof(int));
	} else {
		msg->msg_controllen = 0;
	}
	msg->msg_flags = 0;
	if (msg->msg_name && msg->msg_namelen > 0) {
		socklen_t namelen = msg->msg_namelen;
		if (df_syscall4(DF_SYS_SOCKET_GETNAME, (long)d.cap_id, 1L,
		                (long)(uintptr_t)msg->msg_name, (long)(uintptr_t)&namelen) == 0) {
			msg->msg_namelen = namelen;
		}
	}
	return n;
}

static long df_sys_ppoll(struct pollfd *fds, nfds_t nfds, int timeout_ms)
{
	if (nfds == 0) {
		if (timeout_ms > 0)
			df_syscall1(DF_SYS_SLEEP_NS, (long)timeout_ms * 1000000L);
		return 0;
	}
	if (!fds) return -EFAULT;

	int immediate_ready = 0;
	uint8_t is_epollable[256];
	uint32_t caps[256];
	if (nfds > 256) return -EINVAL;

	for (nfds_t i = 0; i < nfds; i++) {
		fds[i].revents = 0;
		is_epollable[i] = 0;
		caps[i] = 0;
		if (fds[i].fd < 0) continue;
		struct df_open_desc d;
		if (df_lookup_fd(fds[i].fd, &d, 0) < 0) {
			fds[i].revents = POLLNVAL;
			immediate_ready++;
			continue;
		}
		if (d.kind == DF_KIND_FILE || d.kind == DF_KIND_DEVNULL || d.kind == DF_KIND_URANDOM) {
			fds[i].revents = fds[i].events & (POLLIN | POLLOUT);
			if (fds[i].revents) immediate_ready++;
		} else if (d.kind == DF_KIND_CONSOLE) {
			fds[i].revents = fds[i].events & POLLOUT;
			if (fds[i].revents) immediate_ready++;
		} else if (d.cap_id != 0) {
			is_epollable[i] = 1;
			caps[i] = d.cap_id;
		}
	}

	if (immediate_ready > 0)
		return immediate_ready;

	uint32_t uniq_caps[256];
	uint32_t uniq_events[256];
	nfds_t n_uniq = 0;
	for (nfds_t i = 0; i < nfds; i++) {
		if (!is_epollable[i]) continue;
		uint32_t ev_mask = 0;
		if (fds[i].events & POLLIN) ev_mask |= EPOLLIN;
		if (fds[i].events & POLLOUT) ev_mask |= EPOLLOUT;
		if (fds[i].events & POLLPRI) ev_mask |= EPOLLPRI;
		nfds_t k = 0;
		for (; k < n_uniq; k++) {
			if (uniq_caps[k] == caps[i])
				break;
		}
		if (k == n_uniq) {
			uniq_caps[k] = caps[i];
			uniq_events[k] = 0;
			n_uniq++;
		}
		uniq_events[k] |= ev_mask;
	}

	if (n_uniq == 0) {
		if (timeout_ms > 0)
			df_syscall1(DF_SYS_SLEEP_NS, (long)timeout_ms * 1000000L);
		return 0;
	}

	long ep = df_syscall1(DF_SYS_EPOLL_CREATE, 0);
	if (ep < 0) return ep;

	for (nfds_t k = 0; k < n_uniq; k++) {
		struct epoll_event ev;
		memset(&ev, 0, sizeof(ev));
		ev.events = uniq_events[k];
		ev.data.u64 = (uint64_t)k;
		df_syscall4(DF_SYS_EPOLL_CTL, ep, EPOLL_CTL_ADD, (long)uniq_caps[k], (long)(uintptr_t)&ev);
	}

	struct epoll_event out[256];
	long n = df_syscall4(DF_SYS_EPOLL_WAIT, ep, (long)(uintptr_t)out, (long)n_uniq, (long)timeout_ms);
	df_syscall1(DF_SYS_FS_CLOSE, ep);
	if (n < 0) return n;

	long ready = 0;
	for (long j = 0; j < n; j++) {
		uint64_t k = out[j].data.u64;
		if (k >= n_uniq)
			continue;
		short rev = 0;
		if (out[j].events & EPOLLIN) rev |= POLLIN;
		if (out[j].events & EPOLLOUT) rev |= POLLOUT;
		if (out[j].events & EPOLLERR) rev |= POLLERR;
		if (out[j].events & EPOLLHUP) rev |= POLLHUP;
		if (out[j].events & EPOLLPRI) rev |= POLLPRI;
		for (nfds_t i = 0; i < nfds; i++) {
			if (!is_epollable[i] || caps[i] != uniq_caps[k])
				continue;
			short masked = rev & (fds[i].events | POLLERR | POLLHUP);
			if (masked) {
				fds[i].revents = masked;
				ready++;
			}
		}
	}
	return ready;
}

/* -------------------------------------------------------------------------
 * Central Syscall Dispatcher (`__dinoforge_syscall`)
 * ------------------------------------------------------------------------- */
__attribute__((__visibility__("hidden")))
long __dinoforge_syscall(long n, long a1, long a2, long a3, long a4, long a5, long a6)
{
	switch (n) {
	/* --- Process / Identity / Lifecycle --- */
	case SYS_getpid:
		return df_syscall1(DF_SYS_GETPID_TID, 0);
	case SYS_gettid:
		return df_syscall1(DF_SYS_GETPID_TID, 1);
	case SYS_getppid:
		return df_syscall1(DF_SYS_GETPID_TID, 2);
	case SYS_getuid: {
		df_spin_lock(&g_cred_lock);
		uid_t u = g_ruid;
		df_spin_unlock(&g_cred_lock);
		return (long)(uint32_t)u;
	}
	case SYS_geteuid: {
		df_spin_lock(&g_cred_lock);
		uid_t u = g_euid;
		df_spin_unlock(&g_cred_lock);
		return (long)(uint32_t)u;
	}
	case SYS_getgid: {
		df_spin_lock(&g_cred_lock);
		gid_t g = g_rgid;
		df_spin_unlock(&g_cred_lock);
		return (long)(uint32_t)g;
	}
	case SYS_getegid: {
		df_spin_lock(&g_cred_lock);
		gid_t g = g_egid;
		df_spin_unlock(&g_cred_lock);
		return (long)(uint32_t)g;
	}
	case SYS_getresuid: {
		uid_t *ruid = (uid_t *)(uintptr_t)a1;
		uid_t *euid = (uid_t *)(uintptr_t)a2;
		uid_t *suid = (uid_t *)(uintptr_t)a3;
		if (!ruid || !euid || !suid) return -EFAULT;
		df_spin_lock(&g_cred_lock);
		*ruid = g_ruid;
		*euid = g_euid;
		*suid = g_suid;
		df_spin_unlock(&g_cred_lock);
		return 0;
	}
	case SYS_getresgid: {
		gid_t *rgid = (gid_t *)(uintptr_t)a1;
		gid_t *egid = (gid_t *)(uintptr_t)a2;
		gid_t *sgid = (gid_t *)(uintptr_t)a3;
		if (!rgid || !egid || !sgid) return -EFAULT;
		df_spin_lock(&g_cred_lock);
		*rgid = g_rgid;
		*egid = g_egid;
		*sgid = g_sgid;
		df_spin_unlock(&g_cred_lock);
		return 0;
	}
	case SYS_setuid: {
		uid_t uid = (uid_t)(uint32_t)a1;
		if (uid == (uid_t)-1) return -EINVAL;
		df_spin_lock(&g_cred_lock);
		if (g_euid == 0) {
			g_ruid = uid;
			g_euid = uid;
			g_suid = uid;
			df_spin_unlock(&g_cred_lock);
			return 0;
		}
		if (uid == g_ruid || uid == g_euid || uid == g_suid) {
			g_euid = uid;
			df_spin_unlock(&g_cred_lock);
			return 0;
		}
		df_spin_unlock(&g_cred_lock);
		return -EPERM;
	}
	case SYS_setgid: {
		gid_t gid = (gid_t)(uint32_t)a1;
		if (gid == (gid_t)-1) return -EINVAL;
		df_spin_lock(&g_cred_lock);
		if (g_euid == 0) {
			g_rgid = gid;
			g_egid = gid;
			g_sgid = gid;
			df_spin_unlock(&g_cred_lock);
			return 0;
		}
		if (gid == g_rgid || gid == g_egid || gid == g_sgid) {
			g_egid = gid;
			df_spin_unlock(&g_cred_lock);
			return 0;
		}
		df_spin_unlock(&g_cred_lock);
		return -EPERM;
	}
#ifdef SYS_seteuid
	case SYS_seteuid: {
		uid_t uid = (uid_t)(uint32_t)a1;
		if (uid == (uid_t)-1) return -EINVAL;
		df_spin_lock(&g_cred_lock);
		if (g_euid != 0 && uid != g_ruid && uid != g_euid && uid != g_suid) {
			df_spin_unlock(&g_cred_lock);
			return -EPERM;
		}
		g_euid = uid;
		df_spin_unlock(&g_cred_lock);
		return 0;
	}
#endif
#ifdef SYS_setegid
	case SYS_setegid: {
		gid_t gid = (gid_t)(uint32_t)a1;
		if (gid == (gid_t)-1) return -EINVAL;
		df_spin_lock(&g_cred_lock);
		if (g_euid != 0 && gid != g_rgid && gid != g_egid && gid != g_sgid) {
			df_spin_unlock(&g_cred_lock);
			return -EPERM;
		}
		g_egid = gid;
		df_spin_unlock(&g_cred_lock);
		return 0;
	}
#endif
	case SYS_setreuid: {
		uid_t r = (uid_t)(uint32_t)a1;
		uid_t e = (uid_t)(uint32_t)a2;
		df_spin_lock(&g_cred_lock);
		if (g_euid != 0) {
			if ((r != (uid_t)-1 && r != g_ruid && r != g_euid && r != g_suid) ||
			    (e != (uid_t)-1 && e != g_ruid && e != g_euid && e != g_suid)) {
				df_spin_unlock(&g_cred_lock);
				return -EPERM;
			}
		}
		uid_t old_r = g_ruid;
		if (r != (uid_t)-1) g_ruid = r;
		if (e != (uid_t)-1) g_euid = e;
		if (r != (uid_t)-1 || (e != (uid_t)-1 && e != old_r))
			g_suid = g_euid;
		df_spin_unlock(&g_cred_lock);
		return 0;
	}
	case SYS_setregid: {
		gid_t r = (gid_t)(uint32_t)a1;
		gid_t e = (gid_t)(uint32_t)a2;
		df_spin_lock(&g_cred_lock);
		if (g_euid != 0) {
			if ((r != (gid_t)-1 && r != g_rgid && r != g_egid && r != g_sgid) ||
			    (e != (gid_t)-1 && e != g_rgid && e != g_egid && e != g_sgid)) {
				df_spin_unlock(&g_cred_lock);
				return -EPERM;
			}
		}
		gid_t old_r = g_rgid;
		if (r != (gid_t)-1) g_rgid = r;
		if (e != (gid_t)-1) g_egid = e;
		if (r != (gid_t)-1 || (e != (gid_t)-1 && e != old_r))
			g_sgid = g_egid;
		df_spin_unlock(&g_cred_lock);
		return 0;
	}
	case SYS_setresuid: {
		uid_t r = (uid_t)(uint32_t)a1;
		uid_t e = (uid_t)(uint32_t)a2;
		uid_t s = (uid_t)(uint32_t)a3;
		df_spin_lock(&g_cred_lock);
		if (g_euid != 0) {
			if ((r != (uid_t)-1 && r != g_ruid && r != g_euid && r != g_suid) ||
			    (e != (uid_t)-1 && e != g_ruid && e != g_euid && e != g_suid) ||
			    (s != (uid_t)-1 && s != g_ruid && s != g_euid && s != g_suid)) {
				df_spin_unlock(&g_cred_lock);
				return -EPERM;
			}
		}
		if (r != (uid_t)-1) g_ruid = r;
		if (e != (uid_t)-1) g_euid = e;
		if (s != (uid_t)-1) g_suid = s;
		df_spin_unlock(&g_cred_lock);
		return 0;
	}
	case SYS_setresgid: {
		gid_t r = (gid_t)(uint32_t)a1;
		gid_t e = (gid_t)(uint32_t)a2;
		gid_t s = (gid_t)(uint32_t)a3;
		df_spin_lock(&g_cred_lock);
		if (g_euid != 0) {
			if ((r != (gid_t)-1 && r != g_rgid && r != g_egid && r != g_sgid) ||
			    (e != (gid_t)-1 && e != g_rgid && e != g_egid && e != g_sgid) ||
			    (s != (gid_t)-1 && s != g_rgid && s != g_egid && s != g_sgid)) {
				df_spin_unlock(&g_cred_lock);
				return -EPERM;
			}
		}
		if (r != (gid_t)-1) g_rgid = r;
		if (e != (gid_t)-1) g_egid = e;
		if (s != (gid_t)-1) g_sgid = s;
		df_spin_unlock(&g_cred_lock);
		return 0;
	}
	case SYS_setgroups: {
		size_t sz = (size_t)a1;
		const gid_t *list = (const gid_t *)(uintptr_t)a2;
		if (sz > 32) return -EINVAL;
		if (sz > 0 && !list) return -EFAULT;
		df_spin_lock(&g_cred_lock);
		if (g_euid != 0) {
			df_spin_unlock(&g_cred_lock);
			return -EPERM;
		}
		for (size_t i = 0; i < sz; i++)
			g_groups[i] = list[i];
		g_ngroups = (int)sz;
		df_spin_unlock(&g_cred_lock);
		return 0;
	}
	case SYS_getgroups: {
		int sz = (int)a1;
		gid_t *list = (gid_t *)(uintptr_t)a2;
		if (sz < 0) return -EINVAL;
		df_spin_lock(&g_cred_lock);
		int n = g_ngroups;
		if (sz == 0) {
			df_spin_unlock(&g_cred_lock);
			return (long)n;
		}
		if (sz < n) {
			df_spin_unlock(&g_cred_lock);
			return -EINVAL;
		}
		if (n > 0 && !list) {
			df_spin_unlock(&g_cred_lock);
			return -EFAULT;
		}
		for (int i = 0; i < n; i++)
			list[i] = g_groups[i];
		df_spin_unlock(&g_cred_lock);
		return (long)n;
	}
	case SYS_setpgid:
	case SYS_setsid:
		return 0;
	case SYS_umask:
		return (long)__atomic_exchange_n(&g_umask, (unsigned int)(a1 & 0777U), __ATOMIC_ACQ_REL);
	case SYS_set_tid_address:
		return df_set_current_tid_address((int *)(uintptr_t)a1);
	case SYS_exit:
		df_exit_current_thread((int)a1);
		return 0;
	case SYS_exit_group:
		df_syscall1(DF_SYS_TASK_EXIT, a1);
		return 0;
	case SYS_wait4: {
		pid_t pid = (pid_t)a1;
		int *wstatus = (int *)(uintptr_t)a2;
		int options = (int)a3;
		(void)a4;
		long flags = (options & 1 /* WNOHANG */) ? 1L : 0L;
		long rc = df_syscall2(DF_SYS_TASK_WAIT, pid > 0 ? (long)pid : 0L, flags);
		if (flags != 0 && rc == -EAGAIN)
			return 0;
		if (rc < 0)
			return -ECHILD;
		if (wstatus)
			*wstatus = (((int)rc & 0xff) << 8);
		return pid > 0 ? (long)pid : 1L;
	}
	case SYS_kill:
		return df_syscall3(DF_SYS_KILL_SIGNAL, a1, 0, a2);
	case SYS_tkill:
		return df_syscall3(DF_SYS_KILL_SIGNAL, 0, a1, a2);
	case SYS_tgkill:
		return df_syscall3(DF_SYS_KILL_SIGNAL, a1, a2, a3);
	case SYS_sched_yield:
		return df_syscall0(DF_SYS_TASK_YIELD);
	case SYS_sched_getscheduler:
		return 0; /* SCHED_OTHER */
	case SYS_sched_getparam: {
		int *prio = (int *)(uintptr_t)a2;
		if (!prio) return -EINVAL;
		*prio = 0;
		return 0;
	}
	case SYS_sched_setparam: {
		const int *prio = (const int *)(uintptr_t)a2;
		if (!prio) return -EINVAL;
		return (*prio == 0) ? 0 : -EPERM;
	}
	case SYS_sched_setscheduler: {
		int pol = (int)a2 & ~0x40000000 /* SCHED_RESET_ON_FORK */;
		const int *prio = (const int *)(uintptr_t)a3;
		if (!prio) return -EINVAL;
		if ((pol == 0 /* SCHED_OTHER */ || pol == 3 /* SCHED_BATCH */ || pol == 5 /* SCHED_IDLE */) &&
		    *prio == 0)
			return 0;
		if (pol != 0 && pol != 1 && pol != 2 && pol != 3 && pol != 5)
			return -EINVAL;
		return -EPERM;
	}
	case SYS_sched_get_priority_max: {
		int pol = (int)a1;
		return (pol == 1 || pol == 2) ? 99 : 0;
	}
	case SYS_sched_get_priority_min: {
		int pol = (int)a1;
		return (pol == 1 || pol == 2) ? 1 : 0;
	}
	case SYS_uname: {
		struct utsname *u = (struct utsname *)(uintptr_t)a1;
		if (!u) return -EFAULT;
		memset(u, 0, sizeof(*u));
		strcpy(u->sysname, "DinoForgeOS");
		strcpy(u->nodename, "dinoforge");
		strcpy(u->release, "1.0.0");
		strcpy(u->version, "#1 SMP");
#if defined(__aarch64__)
		strcpy(u->machine, "aarch64");
#else
		strcpy(u->machine, "x86_64");
#endif
		return 0;
	}
	case SYS_sysinfo: {
		struct sysinfo *si = (struct sysinfo *)(uintptr_t)a1;
		if (!si) return -EFAULT;
		memset(si, 0, sizeof(*si));
		long ns = df_syscall0(DF_SYS_CLOCK_NOW_NS);
		si->uptime = ns > 0 ? ns / 1000000000L : 1;
		si->totalram = 256UL * 1024 * 1024;
		si->freeram = 128UL * 1024 * 1024;
		si->mem_unit = 1;
		si->procs = 1;
		return 0;
	}

	/* --- Time / Random / Futex / Signals --- */
	case SYS_clock_gettime: {
		struct timespec *ts = (struct timespec *)(uintptr_t)a2;
		if (!ts) return -EFAULT;
		long ns = df_syscall0(DF_SYS_CLOCK_NOW_NS);
		if (ns < 0) ns = 0;
		ts->tv_sec = ns / 1000000000L;
		ts->tv_nsec = ns % 1000000000L;
		if (a1 == CLOCK_REALTIME) {
			/* Anchor CLOCK_REALTIME to 2026-12-28T15:00:00Z for live TLS/OCSP validation */
			ts->tv_sec += 1798470000L;
		}
		return 0;
	}
	case SYS_clock_getres: {
		struct timespec *res = (struct timespec *)(uintptr_t)a2;
		if (res) {
			res->tv_sec = 0;
			res->tv_nsec = 10000000L; /* 10ms tick granularity */
		}
		return 0;
	}
	case SYS_nanosleep: {
		const struct timespec *req = (const struct timespec *)(uintptr_t)a1;
		struct timespec *rem = (struct timespec *)(uintptr_t)a2;
		if (!req || req->tv_sec < 0 || req->tv_nsec < 0 || req->tv_nsec >= 1000000000L)
			return -EINVAL;
		uint64_t total_ns = (uint64_t)req->tv_sec * 1000000000ULL + (uint64_t)req->tv_nsec;
		long r = df_syscall1(DF_SYS_SLEEP_NS, (long)total_ns);
		if (r == 0 && rem) { rem->tv_sec = 0; rem->tv_nsec = 0; }
		return r;
	}
	case SYS_clock_nanosleep: {
		int flags = (int)a2;
		const struct timespec *req = (const struct timespec *)(uintptr_t)a3;
		struct timespec *rem = (struct timespec *)(uintptr_t)a4;
		if (!req || req->tv_sec < 0 || req->tv_nsec < 0 || req->tv_nsec >= 1000000000L)
			return -EINVAL;
		uint64_t target_ns = (uint64_t)req->tv_sec * 1000000000ULL + (uint64_t)req->tv_nsec;
		if (flags & TIMER_ABSTIME) {
			uint64_t now_ns = (uint64_t)df_syscall0(DF_SYS_CLOCK_NOW_NS);
			if (a1 == CLOCK_REALTIME)
				now_ns += 1798470000ULL * 1000000000ULL;
			if (target_ns <= now_ns)
				return 0;
			target_ns -= now_ns;
		}
		long r = df_syscall1(DF_SYS_SLEEP_NS, (long)target_ns);
		if (r == 0 && rem && !(flags & TIMER_ABSTIME)) {
			rem->tv_sec = 0;
			rem->tv_nsec = 0;
		}
		return r;
	}
	case SYS_getrandom:
		return df_syscall3(DF_SYS_GETRANDOM, a1, a2, a3);
	case SYS_futex: {
		int op = (int)(a2 & 0x7F /* FUTEX_CMD_MASK */);
		if (op == 0 /* FUTEX_WAIT */ || op == 9 /* FUTEX_WAIT_BITSET */) {
			if (!a4)
				return df_syscall2(DF_SYS_FUTEX_WAIT, a1, a3);
			const struct timespec *to = (const struct timespec *)(uintptr_t)a4;
			if (to->tv_sec < 0 || to->tv_nsec < 0 || to->tv_nsec >= 1000000000L)
				return -EINVAL;
			uint64_t val_ns = (to->tv_sec >= 9223372036LL)
				? 0x7FFFFFFFFFFFFFFFULL
				: ((uint64_t)to->tv_sec * 1000000000ULL + (uint64_t)to->tv_nsec);
			if (val_ns > 0x7FFFFFFFFFFFFFFFULL)
				val_ns = 0x7FFFFFFFFFFFFFFFULL;
			uint64_t rel_ns = val_ns;
			if (op == 9 /* FUTEX_WAIT_BITSET */) {
				uint64_t now_ns = (uint64_t)df_syscall0(DF_SYS_CLOCK_NOW_NS);
				if (a2 & 0x100 /* FUTEX_CLOCK_REALTIME */)
					now_ns += 1798470000ULL * 1000000000ULL;
				rel_ns = (val_ns <= now_ns) ? 0ULL : (val_ns - now_ns);
			}
			return df_syscall3(DF_SYS_FUTEX_WAIT_TIMEOUT, a1, a3, (long)rel_ns);
		}
		if (op == 1 /* FUTEX_WAKE */ || op == 10 /* FUTEX_WAKE_BITSET */)
			return df_syscall2(DF_SYS_FUTEX_WAKE, a1, a3);
		if (op == 3 /* FUTEX_REQUEUE */ || op == 4 /* FUTEX_CMP_REQUEUE */ || op == 5 /* FUTEX_WAKE_OP */)
			return df_syscall2(DF_SYS_FUTEX_WAKE, a1, 0x7FFFFFFFL);
		return -ENOSYS;
	}
	case SYS_rt_sigprocmask: {
		int how = (int)a1;
		const void *set = (const void *)(uintptr_t)a2;
		void *oldset = (void *)(uintptr_t)a3;
		size_t sigsetsize = (size_t)a4;
		/* Check user readability BEFORE rejecting invalid `how` (required by
		 * LLVM libunwind `UnwindCursor::isReadableAddr`, which passes `how=~0`
		 * and asserts `Result == -1` with `EFAULT` vs `EINVAL`). */
		if (set) {
			uintptr_t sv = (uintptr_t)set;
			if (sv < 0x1000UL || sv >= 0x00007FFF00000000ULL)
				return -EFAULT;
			struct df_file_stat probe_fst;
			size_t plen = (sigsetsize > 0 && sigsetsize <= 16) ? sigsetsize : 8;
			if (df_syscall3(DF_SYS_FS_STAT, (long)sv, (long)plen, (long)(uintptr_t)&probe_fst) == -EFAULT)
				return -EFAULT;
		}
		if (sigsetsize != 8)
			return -EINVAL;
		if (how != SIG_BLOCK && how != SIG_UNBLOCK && how != SIG_SETMASK)
			return -EINVAL;
		if (oldset) {
			uintptr_t ov = (uintptr_t)oldset;
			if (ov < 0x1000UL || ov >= 0x00007FFF00000000ULL)
				return -EFAULT;
			memset(oldset, 0, 8);
		}
		return 0;
	}
	case SYS_rt_sigaction:
	case SYS_sigaltstack:
		return 0;
	case SYS_set_robust_list:
	case SYS_get_robust_list:
	case SYS_membarrier:
		return 0;
	case SYS_prlimit64: {
		if ((int)a2 == 3 /* RLIMIT_STACK */ && a4) {
			uint64_t *rlim = (uint64_t *)(uintptr_t)a4;
			rlim[0] = 64UL * 4096;
			rlim[1] = 64UL * 4096;
		} else if ((int)a2 == 7 /* RLIMIT_NOFILE */ && a4) {
			uint64_t *rlim = (uint64_t *)(uintptr_t)a4;
			rlim[0] = DF_MAX_FDS;
			rlim[1] = DF_MAX_FDS;
		} else if (a4) {
			uint64_t *rlim = (uint64_t *)(uintptr_t)a4;
			rlim[0] = 0xFFFFFFFFFFFFFFFFULL;
			rlim[1] = 0xFFFFFFFFFFFFFFFFULL;
		}
		return 0;
	}

	/* --- Memory Management --- */
	case SYS_brk:
		return -ENOMEM;
	case SYS_mmap: {
		unsigned long prot = (unsigned long)a3;
		unsigned long flags = (unsigned long)a4;
		int fd = (int)a5;
		off_t off = (off_t)a6;
		if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))
			return -EPERM;
		if ((flags & MAP_ANONYMOUS) || fd < 0) {
			return df_syscall6(DF_SYS_MMAP_ANON, a1, a2, (long)prot, (long)flags, -1L, (long)off);
		}
		struct df_open_desc d;
		int r = df_lookup_fd(fd, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_FILE || d.cap_id == 0)
			return -EINVAL;
		return df_syscall6(
			DF_SYS_VMO_MAP_FILE,
			(long)d.cap_id, (long)off, a2, (long)prot, a1, (long)flags);
	}
	case SYS_memfd_create: {
		unsigned long mflags = (unsigned long)a2;
		long cap = df_syscall2(DF_SYS_MEMFD_CREATE, a1, (long)mflags);
		if (cap < 0)
			return cap;
		int cloexec = !!(mflags & MFD_CLOEXEC);
		uint32_t open_flags = cloexec ? (uint32_t)(O_RDWR | O_CLOEXEC) : (uint32_t)O_RDWR;
		int fd = df_install_fd((uint32_t)cap, DF_KIND_FILE, open_flags, cloexec, 0, 0, "");
		if (fd < 0) {
			df_syscall1(DF_SYS_FS_CLOSE, cap);
			return fd;
		}
		return (long)fd;
	}
	case SYS_munmap:
		return df_syscall2(DF_SYS_VMO_UNMAP, a1, a2);
	case SYS_mremap: {
		uintptr_t old_addr = (uintptr_t)a1;
		size_t old_size = (size_t)a2;
		size_t new_size = (size_t)a3;
		int flags = (int)a4;
		if (!old_addr || new_size == 0 || (old_addr & 4095UL) != 0)
			return -EINVAL;
		if (old_size > SIZE_MAX - 4095UL || new_size > SIZE_MAX - 4095UL)
			return -ENOMEM;
		size_t aligned_old = (old_size + 4095UL) & ~4095UL;
		size_t aligned_new = (new_size + 4095UL) & ~4095UL;
		if (aligned_old == 0 || aligned_new == 0)
			return -EINVAL;
		if (aligned_new <= aligned_old) {
			if (aligned_new < aligned_old) {
				long ur = df_syscall2(
					DF_SYS_VMO_UNMAP,
					(long)(old_addr + aligned_new),
					(long)(aligned_old - aligned_new));
				if (ur < 0) return ur;
			}
			return (long)old_addr;
		}
		if (!(flags & 1 /* MREMAP_MAYMOVE */)) return -ENOMEM;
		long new_va = df_syscall6(
			DF_SYS_MMAP_ANON, 0L, (long)aligned_new,
			PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1L, 0L);
		if (new_va < 0) return new_va;
		memcpy((void *)(uintptr_t)new_va, (const void *)old_addr, old_size);
		df_syscall2(DF_SYS_VMO_UNMAP, (long)old_addr, (long)aligned_old);
		return new_va;
	}
	case SYS_mprotect:
		return df_syscall4(DF_SYS_VMO_PROTECT, a1, a2, a3, 1L);
	case SYS_madvise: {
		long r = df_syscall3(DF_SYS_VMO_MADVISE, a1, a2, a3);
		return (r == -ENOSYS) ? 0 : r;
	}

	/* --- Filesystem & File Descriptors --- */
	case SYS_openat:
		return df_sys_openat((int)a1, (const char *)(uintptr_t)a2, (int)a3, (int)a4);
#ifdef SYS_open
	case SYS_open:
		return df_sys_openat(AT_FDCWD, (const char *)(uintptr_t)a1, (int)a2, (int)a3);
#endif
	case SYS_close:
		return df_close_fd((int)a1);
	case SYS_read: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		return df_read_desc(&d, (void *)(uintptr_t)a2, (size_t)a3);
	}
	case SYS_write: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		return df_write_desc(&d, (const void *)(uintptr_t)a2, (size_t)a3);
	}
	case SYS_readv:
		return df_sys_readv((int)a1, (const struct iovec *)(uintptr_t)a2, (int)a3);
	case SYS_writev:
		return df_sys_writev((int)a1, (const struct iovec *)(uintptr_t)a2, (int)a3);
	case SYS_pread64: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_FILE || d.cap_id == 0) return -ESPIPE;
		return df_read_file_at(d.cap_id, (void *)(uintptr_t)a2, (size_t)a3, (off_t)a4);
	}
	case SYS_pwrite64: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_FILE || d.cap_id == 0) return -ESPIPE;
		if ((off_t)a4 < 0) return -EINVAL;
		long saved = df_syscall3(DF_SYS_FS_SEEK, (long)d.cap_id, 0, SEEK_CUR);
		if (saved < 0) return saved;
		long sk = df_syscall3(DF_SYS_FS_SEEK, (long)d.cap_id, a4, SEEK_SET);
		if (sk < 0) return sk;
		long n = df_write_desc(&d, (const void *)(uintptr_t)a2, (size_t)a3);
		df_syscall3(DF_SYS_FS_SEEK, (long)d.cap_id, saved, SEEK_SET);
		return n;
	}
#ifdef SYS_sendfile
	case SYS_sendfile:
		return df_sys_sendfile((int)a1, (int)a2, (off_t *)(uintptr_t)a3, (size_t)a4);
#endif
#ifdef SYS_sendfile64
	case SYS_sendfile64:
		return df_sys_sendfile((int)a1, (int)a2, (off_t *)(uintptr_t)a3, (size_t)a4);
#endif
	case SYS_lseek: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind == DF_KIND_DIR) {
			if (a3 == SEEK_SET && a2 >= 0) {
				df_spin_lock(&g_fd_lock);
				if (g_fds[(int)a1].used) g_descs[g_fds[(int)a1].desc_idx].dir_pos = (uint32_t)a2;
				df_spin_unlock(&g_fd_lock);
				return a2;
			}
			return -EINVAL;
		}
		if (d.kind != DF_KIND_FILE || d.cap_id == 0) return -ESPIPE;
		return df_syscall3(DF_SYS_FS_SEEK, (long)d.cap_id, a2, a3);
	}
	case SYS_ftruncate: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_FILE || d.cap_id == 0) return -EINVAL;
		return df_syscall2(DF_SYS_FS_TRUNCATE, (long)d.cap_id, a2);
	}
	case SYS_fsync:
	case SYS_fdatasync:
		return 0;
	case SYS_fstat: {
		struct kstat *kst = (struct kstat *)(uintptr_t)a2;
		if (!kst) return -EFAULT;
		struct df_file_stat fst;
		uint8_t kind = 0;
		uint64_t dir_ino = 0;
		long r = df_stat_resolved((int)a1, "", &fst, &kind, &dir_ino);
		if (r < 0) return r;
		df_fill_kstat(kst, &fst, kind, dir_ino);
		return 0;
	}
#ifdef SYS_newfstatat
	case SYS_newfstatat:
#elif defined(SYS_fstatat)
	case SYS_fstatat:
#endif
	{
		struct kstat *kst = (struct kstat *)(uintptr_t)a3;
		if (!kst) return -EFAULT;
		struct df_file_stat fst;
		uint8_t kind = 0;
		uint64_t dir_ino = 0;
		long r = df_stat_resolved((int)a1, (const char *)(uintptr_t)a2, &fst, &kind, &dir_ino);
		if (r < 0) return r;
		df_fill_kstat(kst, &fst, kind, dir_ino);
		return 0;
	}
#ifdef SYS_stat
	case SYS_stat:
	case SYS_lstat: {
		struct kstat *kst = (struct kstat *)(uintptr_t)a2;
		if (!kst) return -EFAULT;
		struct df_file_stat fst;
		uint8_t kind = 0;
		uint64_t dir_ino = 0;
		long r = df_stat_resolved(AT_FDCWD, (const char *)(uintptr_t)a1, &fst, &kind, &dir_ino);
		if (r < 0) return r;
		df_fill_kstat(kst, &fst, kind, dir_ino);
		return 0;
	}
#endif
	case SYS_statx: {
		struct df_linux_statx *stx = (struct df_linux_statx *)(uintptr_t)a5;
		if (!stx) return -EFAULT;
		struct df_file_stat fst;
		uint8_t kind = 0;
		uint64_t dir_ino = 0;
		long r = df_stat_resolved((int)a1, (const char *)(uintptr_t)a2, &fst, &kind, &dir_ino);
		if (r < 0) return r;
		df_fill_statx(stx, &fst, kind, dir_ino);
		return 0;
	}
#ifdef SYS_statfs
	case SYS_statfs: {
		const char *p = (const char *)(uintptr_t)a1;
		struct statfs *sfs = (struct statfs *)(uintptr_t)a2;
		if (!p || !sfs) return -EFAULT;
		struct df_file_stat fst;
		uint8_t kind = 0;
		uint64_t ino = 0;
		long r = df_stat_resolved(AT_FDCWD, p, &fst, &kind, &ino);
		if (r < 0) return r;
		df_fill_statfs(sfs);
		return 0;
	}
#endif
#ifdef SYS_statfs64
	case SYS_statfs64: {
		const char *p = (const char *)(uintptr_t)a1;
		size_t sz = (size_t)a2;
		struct statfs *sfs = (struct statfs *)(uintptr_t)a3;
		if (sz != sizeof(struct statfs)) return -EINVAL;
		if (!p || !sfs) return -EFAULT;
		struct df_file_stat fst;
		uint8_t kind = 0;
		uint64_t ino = 0;
		long r = df_stat_resolved(AT_FDCWD, p, &fst, &kind, &ino);
		if (r < 0) return r;
		df_fill_statfs(sfs);
		return 0;
	}
#endif
#ifdef SYS_fstatfs
	case SYS_fstatfs: {
		struct statfs *sfs = (struct statfs *)(uintptr_t)a2;
		if (!sfs) return -EFAULT;
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		df_fill_statfs(sfs);
		return 0;
	}
#endif
#ifdef SYS_fstatfs64
	case SYS_fstatfs64: {
		size_t sz = (size_t)a2;
		struct statfs *sfs = (struct statfs *)(uintptr_t)a3;
		if (sz != sizeof(struct statfs)) return -EINVAL;
		if (!sfs) return -EFAULT;
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		df_fill_statfs(sfs);
		return 0;
	}
#endif
	case SYS_faccessat: {
		struct df_file_stat fst;
		uint8_t kind = 0;
		return df_stat_resolved((int)a1, (const char *)(uintptr_t)a2, &fst, &kind, 0);
	}
#ifdef SYS_access
	case SYS_access: {
		struct df_file_stat fst;
		uint8_t kind = 0;
		return df_stat_resolved(AT_FDCWD, (const char *)(uintptr_t)a1, &fst, &kind, 0);
	}
#endif
	case SYS_getdents64:
		return df_sys_getdents64((int)a1, (void *)(uintptr_t)a2, (size_t)a3);
#ifdef SYS_getdents
	case SYS_getdents:
		return df_sys_getdents64((int)a1, (void *)(uintptr_t)a2, (size_t)a3);
#endif
	case SYS_getcwd: {
		char *buf = (char *)(uintptr_t)a1;
		size_t sz = (size_t)a2;
		if (!buf || sz < 2) return -EINVAL;
		long n = df_syscall2(DF_SYS_FS_GETCWD, (long)a1, (long)(sz - 1));
		if (n < 0) return n;
		buf[n] = '\0';
		return n + 1;
	}
	case SYS_chdir: {
		const char *p = (const char *)(uintptr_t)a1;
		if (!p) return -EFAULT;
		return df_syscall2(DF_SYS_FS_CHDIR, (long)a1, (long)strlen(p));
	}
	case SYS_fchdir: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_DIR) return -ENOTDIR;
		return df_syscall2(DF_SYS_FS_CHDIR, (long)(uintptr_t)d.path, (long)strlen(d.path));
	}
	case SYS_mkdirat: {
		char full[256];
		int r = df_resolve_at_path((int)a1, (const char *)(uintptr_t)a2, full);
		if (r < 0) return r;
		return df_syscall2(DF_SYS_FS_MKDIR, (long)(uintptr_t)full, (long)strlen(full));
	}
#ifdef SYS_mkdir
	case SYS_mkdir: {
		const char *p = (const char *)(uintptr_t)a1;
		if (!p) return -EFAULT;
		return df_syscall2(DF_SYS_FS_MKDIR, (long)a1, (long)strlen(p));
	}
#endif
	case SYS_unlinkat: {
		char full[256];
		int r = df_resolve_at_path((int)a1, (const char *)(uintptr_t)a2, full);
		if (r < 0) return r;
		return df_syscall2(DF_SYS_FS_UNLINK, (long)(uintptr_t)full, (long)strlen(full));
	}
#ifdef SYS_unlink
	case SYS_unlink:
	case SYS_rmdir: {
		const char *p = (const char *)(uintptr_t)a1;
		if (!p) return -EFAULT;
		return df_syscall2(DF_SYS_FS_UNLINK, (long)a1, (long)strlen(p));
	}
#endif
	case SYS_renameat:
	case SYS_renameat2: {
		char oldp[256], newp[256];
		int r1 = df_resolve_at_path((int)a1, (const char *)(uintptr_t)a2, oldp);
		if (r1 < 0) return r1;
		int r2 = df_resolve_at_path((int)a3, (const char *)(uintptr_t)a4, newp);
		if (r2 < 0) return r2;
		return df_syscall4(
			DF_SYS_FS_RENAME, (long)(uintptr_t)oldp, (long)strlen(oldp),
			(long)(uintptr_t)newp, (long)strlen(newp));
	}
#ifdef SYS_rename
	case SYS_rename: {
		const char *o = (const char *)(uintptr_t)a1;
		const char *nw = (const char *)(uintptr_t)a2;
		if (!o || !nw) return -EFAULT;
		return df_syscall4(DF_SYS_FS_RENAME, (long)o, (long)strlen(o), (long)nw, (long)strlen(nw));
	}
#endif
	case SYS_linkat: {
		int flags = (int)a5;
		if (flags != 0 && flags != AT_SYMLINK_FOLLOW)
			return -EINVAL;
		char oldp[256], newp[256];
		int r1 = df_resolve_at_path((int)a1, (const char *)(uintptr_t)a2, oldp);
		if (r1 < 0) return r1;
		int r2 = df_resolve_at_path((int)a3, (const char *)(uintptr_t)a4, newp);
		if (r2 < 0) return r2;
		return df_syscall4(
			DF_SYS_FS_LINK, (long)(uintptr_t)oldp, (long)strlen(oldp),
			(long)(uintptr_t)newp, (long)strlen(newp));
	}
#ifdef SYS_link
	case SYS_link: {
		const char *o = (const char *)(uintptr_t)a1;
		const char *nw = (const char *)(uintptr_t)a2;
		if (!o || !nw) return -EFAULT;
		return df_syscall4(DF_SYS_FS_LINK, (long)o, (long)strlen(o), (long)nw, (long)strlen(nw));
	}
#endif
	case SYS_readlinkat:
		return -EINVAL;
#ifdef SYS_readlink
	case SYS_readlink:
		return -EINVAL;
#endif
	case SYS_fchmod: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind == DF_KIND_DEVNULL || d.kind == DF_KIND_URANDOM ||
		    d.kind == DF_KIND_CONSOLE || d.kind == DF_KIND_PIPE ||
		    d.kind == DF_KIND_SOCKET || d.kind == DF_KIND_PTY)
			return 0;
		if (d.cap_id != 0)
			return df_syscall3(DF_SYS_FS_CHMOD, (long)d.cap_id, 0L, (long)(a2 & 07777L));
		if (d.kind == DF_KIND_DIR) {
			if (df_is_root_path(d.path)) return 0;
			return df_syscall3(DF_SYS_FS_CHMOD, (long)(uintptr_t)d.path, (long)strlen(d.path), (long)(a2 & 07777L));
		}
		return -EBADF;
	}
	case SYS_fchmodat:
#ifdef SYS_fchmodat2
	case SYS_fchmodat2:
#endif
	{
		const char *p = (const char *)(uintptr_t)a2;
		int cflags = (int)a4;
		if ((!p || !*p) && (cflags & AT_EMPTY_PATH)) {
			return __dinoforge_syscall(SYS_fchmod, a1, a3, 0, 0, 0, 0);
		}
		char full[256];
		int r = df_resolve_at_path((int)a1, p, full);
		if (r < 0) return r;
		if (strcmp(full, "/dev/null") == 0 || strcmp(full, "/dev/urandom") == 0 ||
		    strcmp(full, "/dev/random") == 0 || strcmp(full, "/dev/tty") == 0 ||
		    strcmp(full, "/dev/console") == 0 || strcmp(full, "/dev/ptmx") == 0 ||
		    strncmp(full, "/dev/pts/", 9) == 0 || df_is_root_path(full))
			return 0;
		return df_syscall3(DF_SYS_FS_CHMOD, (long)(uintptr_t)full, (long)strlen(full), (long)(a3 & 07777L));
	}
#ifdef SYS_chmod
	case SYS_chmod: {
		char full[256];
		int r = df_resolve_at_path(AT_FDCWD, (const char *)(uintptr_t)a1, full);
		if (r < 0) return r;
		if (strcmp(full, "/dev/null") == 0 || strcmp(full, "/dev/urandom") == 0 ||
		    strcmp(full, "/dev/random") == 0 || strcmp(full, "/dev/tty") == 0 ||
		    strcmp(full, "/dev/console") == 0 || strcmp(full, "/dev/ptmx") == 0 ||
		    strncmp(full, "/dev/pts/", 9) == 0 || df_is_root_path(full))
			return 0;
		return df_syscall3(DF_SYS_FS_CHMOD, (long)(uintptr_t)full, (long)strlen(full), (long)(a2 & 07777L));
	}
#endif
	case SYS_dup:
		return df_dup_fd((int)a1, 0, 0, 0);
#ifdef SYS_dup2
	case SYS_dup2:
		return df_dup_fd((int)a1, (int)a2, 1, 0);
#endif
	case SYS_dup3:
		if ((int)a1 == (int)a2) return -EINVAL;
		return df_dup_fd((int)a1, (int)a2, 1, !!(a3 & O_CLOEXEC));
	case SYS_fcntl: {
		int fd = (int)a1;
		int cmd = (int)a2;
		struct df_open_desc d;
		uint8_t clo = 0;
		int r = df_lookup_fd(fd, &d, &clo);
		if (r < 0) return r;
		switch (cmd) {
		case F_DUPFD:
			return df_dup_fd(fd, (int)a3, 0, 0);
		case F_DUPFD_CLOEXEC:
			return df_dup_fd(fd, (int)a3, 0, 1);
		case F_ADD_SEALS:
		case F_GET_SEALS:
			if (d.kind != DF_KIND_FILE || d.cap_id == 0)
				return -EINVAL;
			return df_syscall3(DF_SYS_FS_FCNTL, (long)d.cap_id, (long)cmd, a3);
		case DF_F_DUPFD_CLOEXEC_RO: {
			int min_fd = (int)a3;
			if (min_fd < 0 || min_fd >= DF_MAX_FDS)
				return -EINVAL;
			if (d.kind != DF_KIND_FILE || d.cap_id == 0)
				return -EBADF;
			long ro_cap = df_syscall3(
				DF_SYS_FS_FCNTL,
				(long)d.cap_id,
				(long)DF_F_DUPFD_CLOEXEC_RO,
				(long)min_fd);
			if (ro_cap < 0)
				return ro_cap;
			int new_fd = df_install_fd_at(
				min_fd,
				(uint32_t)ro_cap,
				DF_KIND_FILE,
				(uint32_t)(O_RDONLY | O_CLOEXEC),
				1,
				0,
				0,
				d.path);
			if (new_fd < 0) {
				df_syscall1(DF_SYS_FS_CLOSE, ro_cap);
				return new_fd;
			}
			return (long)new_fd;
		}
		case F_GETFD:
			return clo ? FD_CLOEXEC : 0;
		case F_SETFD:
			df_spin_lock(&g_fd_lock);
			if (g_fds[fd].used) g_fds[fd].cloexec = !!(a3 & FD_CLOEXEC);
			df_spin_unlock(&g_fd_lock);
			return 0;
		case F_GETFL:
			return (long)(d.open_flags | (d.nonblock ? O_NONBLOCK : 0));
		case F_SETFL: {
			uint8_t nb = !!(a3 & O_NONBLOCK);
			df_spin_lock(&g_fd_lock);
			if (g_fds[fd].used) {
				struct df_open_desc *dp = &g_descs[g_fds[fd].desc_idx];
				dp->nonblock = nb;
				if (nb) dp->open_flags |= O_NONBLOCK;
				else dp->open_flags &= ~(uint32_t)O_NONBLOCK;
			}
			df_spin_unlock(&g_fd_lock);
			if (d.kind == DF_KIND_SOCKET && d.cap_id != 0) {
				uint32_t v = nb;
				df_syscall5(DF_SYS_SOCKET_SETOPT, (long)d.cap_id, SOL_SOCKET, SOCK_NONBLOCK, (long)(uintptr_t)&v, 4);
			}
			return 0;
		}
		case F_SETLK:
		case F_SETLKW:
		case F_OFD_SETLK:
		case F_OFD_SETLKW: {
			const struct flock *fl = (const struct flock *)(uintptr_t)a3;
			if (!fl) return -EFAULT;
			int op = 0;
			if (fl->l_type == F_RDLCK) op = LOCK_SH;
			else if (fl->l_type == F_WRLCK) op = LOCK_EX;
			else if (fl->l_type == F_UNLCK) op = LOCK_UN;
			else return -EINVAL;
			if ((cmd == F_SETLK || cmd == F_OFD_SETLK) && op != LOCK_UN)
				op |= LOCK_NB;
			if ((op & ~(LOCK_SH | LOCK_EX | LOCK_NB | LOCK_UN)) != 0)
				return -EINVAL;
			if (d.kind != DF_KIND_FILE || d.cap_id == 0)
				return -EBADF;
			int base_op = op & ~LOCK_NB;
			for (;;) {
				long fr = df_syscall2(DF_SYS_FS_FLOCK, (long)d.cap_id, (long)op);
				if (fr == -EAGAIN && !(op & LOCK_NB) && base_op != LOCK_UN) {
					df_syscall1(DF_SYS_SLEEP_NS, 1000000L);
					continue;
				}
				if (fr == 0) {
					df_spin_lock(&g_fd_lock);
					if (g_fds[fd].used)
						g_descs[g_fds[fd].desc_idx].flock_held =
							(base_op == LOCK_UN) ? 0 : (uint8_t)base_op;
					df_spin_unlock(&g_fd_lock);
				}
				return fr;
			}
		}
		case F_GETLK:
		case F_OFD_GETLK: {
			struct flock *fl = (struct flock *)(uintptr_t)a3;
			if (!fl) return -EFAULT;
			if (fl->l_type != F_RDLCK && fl->l_type != F_WRLCK && fl->l_type != F_UNLCK)
				return -EINVAL;
			if (fl->l_type == F_UNLCK || d.flock_held != 0 ||
			    d.kind != DF_KIND_FILE || d.cap_id == 0) {
				fl->l_type = F_UNLCK;
				return 0;
			}
			int probe_op = ((fl->l_type == F_RDLCK) ? LOCK_SH : LOCK_EX) | LOCK_NB;
			long pr = df_syscall2(DF_SYS_FS_FLOCK, (long)d.cap_id, (long)probe_op);
			if (pr == 0) {
				(void)df_syscall2(DF_SYS_FS_FLOCK, (long)d.cap_id, (long)LOCK_UN);
				fl->l_type = F_UNLCK;
				return 0;
			}
			if (pr == -EAGAIN) {
				fl->l_type = F_WRLCK;
				fl->l_whence = SEEK_SET;
				fl->l_start = 0;
				fl->l_len = 0;
				fl->l_pid = 1;
				return 0;
			}
			return pr;
		}
		default:
			return -EINVAL;
		}
	}
	case SYS_flock: {
		int fd = (int)a1;
		int op = (int)a2;
		struct df_open_desc d;
		int r = df_lookup_fd(fd, &d, 0);
		if (r < 0) return r;
		if ((op & ~(LOCK_SH | LOCK_EX | LOCK_NB | LOCK_UN)) != 0)
			return -EINVAL;
		int base_op = op & ~LOCK_NB;
		if (base_op != LOCK_SH && base_op != LOCK_EX && base_op != LOCK_UN)
			return -EINVAL;
		if (d.kind != DF_KIND_FILE || d.cap_id == 0)
			return -EBADF;
		for (;;) {
			long fr = df_syscall2(DF_SYS_FS_FLOCK, (long)d.cap_id, (long)op);
			if (fr == -EAGAIN && !(op & LOCK_NB) && base_op != LOCK_UN) {
				df_syscall1(DF_SYS_SLEEP_NS, 1000000L);
				continue;
			}
			if (fr == 0) {
				df_spin_lock(&g_fd_lock);
				if (g_fds[fd].used)
					g_descs[g_fds[fd].desc_idx].flock_held =
						(base_op == LOCK_UN) ? 0 : (uint8_t)base_op;
				df_spin_unlock(&g_fd_lock);
			}
			return fr;
		}
	}
	case SYS_ioctl: {
		int fd = (int)a1;
		unsigned long req = (unsigned long)a2;
		struct df_open_desc d;
		int r = df_lookup_fd(fd, &d, 0);
		if (r < 0) return r;
		if (req == FIONBIO && a3) {
			int val = *(const int *)(uintptr_t)a3;
			return __dinoforge_syscall(SYS_fcntl, fd, F_SETFL, val ? O_NONBLOCK : 0, 0, 0, 0);
		}
		if (d.kind == DF_KIND_PTY) {
			long ir = df_syscall3(DF_SYS_FS_IOCTL, (long)d.cap_id, (long)(uint32_t)req, a3);
			return (ir == -ENOSYS) ? -ENOTTY : ir;
		}
		if (d.kind != DF_KIND_CONSOLE)
			return -ENOTTY;
		if (req == TIOCGWINSZ) {
			if (!a3) return -EFAULT;
			unsigned short *ws = (unsigned short *)(uintptr_t)a3;
			ws[0] = 24; ws[1] = 80; ws[2] = 0; ws[3] = 0;
			return 0;
		}
		return 0;
	}
	case SYS_pipe2: {
		int *out = (int *)(uintptr_t)a1;
		int flags = (int)a2;
		if (!out) return -EFAULT;
		uint32_t caps[2] = {0, 0};
		long r = df_syscall1(DF_SYS_PIPE_CREATE, (long)(uintptr_t)caps);
		if (r < 0) return r;
		int rfd = df_install_fd(caps[0], DF_KIND_PIPE, O_RDONLY | (uint32_t)flags, !!(flags & O_CLOEXEC), 0, 0, "");
		if (rfd < 0) {
			df_syscall1(DF_SYS_FS_CLOSE, (long)caps[0]);
			df_syscall1(DF_SYS_FS_CLOSE, (long)caps[1]);
			return rfd;
		}
		int wfd = df_install_fd(caps[1], DF_KIND_PIPE, O_WRONLY | (uint32_t)flags, !!(flags & O_CLOEXEC), 0, 0, "");
		if (wfd < 0) {
			df_close_fd(rfd);
			df_syscall1(DF_SYS_FS_CLOSE, (long)caps[1]);
			return wfd;
		}
		out[0] = rfd;
		out[1] = wfd;
		return 0;
	}
#ifdef SYS_pipe
	case SYS_pipe:
		return __dinoforge_syscall(SYS_pipe2, a1, 0, 0, 0, 0, 0);
#endif

	/* --- Epoll / EventFd / Poll --- */
	case SYS_epoll_create1: {
		long cap = df_syscall1(DF_SYS_EPOLL_CREATE, a1);
		if (cap < 0) return cap;
		int fd = df_install_fd((uint32_t)cap, DF_KIND_EPOLL, (uint32_t)a1, !!(a1 & EPOLL_CLOEXEC), 0, 0, "");
		if (fd < 0) df_syscall1(DF_SYS_FS_CLOSE, cap);
		return fd;
	}
	case SYS_epoll_ctl: {
		struct df_open_desc ep, tg;
		int r1 = df_lookup_fd((int)a1, &ep, 0);
		if (r1 < 0) return r1;
		int r2 = df_lookup_fd((int)a3, &tg, 0);
		if (r2 < 0) return r2;
		if (ep.kind != DF_KIND_EPOLL || ep.cap_id == 0 || tg.cap_id == 0)
			return -EINVAL;
		return df_syscall4(DF_SYS_EPOLL_CTL, (long)ep.cap_id, a2, (long)tg.cap_id, a4);
	}
	case SYS_epoll_pwait: {
		struct df_open_desc ep;
		int r = df_lookup_fd((int)a1, &ep, 0);
		if (r < 0) return r;
		if (ep.kind != DF_KIND_EPOLL || ep.cap_id == 0) return -EINVAL;
		return df_syscall4(DF_SYS_EPOLL_WAIT, (long)ep.cap_id, a2, a3, a4);
	}
#ifdef SYS_epoll_wait
	case SYS_epoll_wait:
		return __dinoforge_syscall(SYS_epoll_pwait, a1, a2, a3, a4, 0, 0);
#endif
	case SYS_eventfd2: {
		long cap = df_syscall2(DF_SYS_EVENTFD, a1, a2);
		if (cap < 0) return cap;
		int fd = df_install_fd((uint32_t)cap, DF_KIND_EVENTFD, (uint32_t)a2, !!(a2 & EFD_CLOEXEC), 0, 0, "");
		if (fd < 0) df_syscall1(DF_SYS_FS_CLOSE, cap);
		return fd;
	}
#ifdef SYS_eventfd
	case SYS_eventfd:
		return __dinoforge_syscall(SYS_eventfd2, a1, 0, 0, 0, 0, 0);
#endif
	case SYS_ppoll: {
		const struct timespec *ts = (const struct timespec *)(uintptr_t)a3;
		int tmo = -1;
		if (ts) tmo = (int)(ts->tv_sec * 1000L + ts->tv_nsec / 1000000L);
		return df_sys_ppoll((struct pollfd *)(uintptr_t)a1, (nfds_t)a2, tmo);
	}
#ifdef SYS_poll
	case SYS_poll:
		return df_sys_ppoll((struct pollfd *)(uintptr_t)a1, (nfds_t)a2, (int)a3);
#endif

	/* --- Sockets (AF_UNIX, AF_INET, SCM_RIGHTS) --- */
	case SYS_socket: {
		long cap = df_syscall3(DF_SYS_NET_SOCKET, a1, a2, a3);
		if (cap < 0) return cap;
		int fd = df_install_fd(
			(uint32_t)cap, DF_KIND_SOCKET, (uint32_t)a2, !!(a2 & SOCK_CLOEXEC),
			(uint16_t)a1, (uint16_t)(a2 & 0xF), "");
		if (fd < 0) df_syscall1(DF_SYS_NET_CLOSE, cap);
		return fd;
	}
	case SYS_socketpair: {
		int *sv = (int *)(uintptr_t)a4;
		if (!sv) return -EFAULT;
		uint32_t caps[2] = {0, 0};
		long r = df_syscall4(DF_SYS_SOCKETPAIR, a1, a2, a3, (long)(uintptr_t)caps);
		if (r < 0) return r;
		int fd0 = df_install_fd(caps[0], DF_KIND_SOCKET, (uint32_t)a2, !!(a2 & SOCK_CLOEXEC), (uint16_t)a1, (uint16_t)(a2 & 0xF), "");
		if (fd0 < 0) {
			df_syscall1(DF_SYS_NET_CLOSE, (long)caps[0]);
			df_syscall1(DF_SYS_NET_CLOSE, (long)caps[1]);
			return fd0;
		}
		int fd1 = df_install_fd(caps[1], DF_KIND_SOCKET, (uint32_t)a2, !!(a2 & SOCK_CLOEXEC), (uint16_t)a1, (uint16_t)(a2 & 0xF), "");
		if (fd1 < 0) {
			df_close_fd(fd0);
			df_syscall1(DF_SYS_NET_CLOSE, (long)caps[1]);
			return fd1;
		}
		sv[0] = fd0;
		sv[1] = fd1;
		return 0;
	}
	case SYS_bind: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_SOCKET) return -ENOTSOCK;
		return df_syscall3(DF_SYS_SOCKET_BIND, (long)d.cap_id, a2, a3);
	}
	case SYS_listen: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_SOCKET) return -ENOTSOCK;
		return df_syscall2(DF_SYS_SOCKET_LISTEN, (long)d.cap_id, a2);
	}
	case SYS_accept:
	case SYS_accept4: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_SOCKET) return -ENOTSOCK;
		long flags = (n == SYS_accept4) ? a4 : 0L;
		long cap = df_syscall4(DF_SYS_SOCKET_ACCEPT, (long)d.cap_id, a2, a3, flags);
		if (cap < 0) return cap;
		int nfd = df_install_fd(
			(uint32_t)cap, DF_KIND_SOCKET, (uint32_t)flags, !!(flags & SOCK_CLOEXEC),
			d.sock_domain, d.sock_type, "");
		if (nfd < 0) df_syscall1(DF_SYS_NET_CLOSE, cap);
		return nfd;
	}
	case SYS_connect: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_SOCKET) return -ENOTSOCK;
		const struct sockaddr *sa = (const struct sockaddr *)(uintptr_t)a2;
		if (!sa) return -EFAULT;
		if (sa->sa_family == AF_INET) {
			if ((size_t)a3 < sizeof(struct sockaddr_in)) return -EINVAL;
			const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
			uint32_t ip_be = sin->sin_addr.s_addr;
			uint32_t ip_host =
				((ip_be & 0xFFU) << 24) | ((ip_be & 0xFF00U) << 8) |
				((ip_be >> 8) & 0xFF00U) | ((ip_be >> 24) & 0xFFU);
			uint16_t port_be = sin->sin_port;
			uint16_t port_host = (uint16_t)((port_be >> 8) | (port_be << 8));
			return df_syscall3(DF_SYS_NET_CONNECT, (long)d.cap_id, (long)ip_host, (long)port_host);
		}
		return df_syscall3(DF_SYS_NET_CONNECT, (long)d.cap_id, a2, a3);
	}
	case SYS_sendto: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_SOCKET) return -ENOTSOCK;
		uint32_t ip_host = 0;
		uint16_t port_host = 0;
		if (a5 != 0) {
			const struct sockaddr *sa = (const struct sockaddr *)(uintptr_t)a5;
			if (sa->sa_family == AF_INET) {
				int er = df_extract_ipv4(sa, (socklen_t)a6, &ip_host, &port_host);
				if (er < 0) return er;
			} else if (sa->sa_family != AF_UNIX) {
				return -EAFNOSUPPORT;
			}
		}
		long sr = df_syscall6(DF_SYS_NET_SEND, (long)d.cap_id, a2, a3, a4, (long)ip_host, (long)port_host);
		return (sr == -ENOENT) ? -EPIPE : sr;
	}
	case SYS_recvfrom: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_SOCKET) return -ENOTSOCK;
		long rn = df_syscall4(DF_SYS_NET_RECV, (long)d.cap_id, a2, a3, a4);
		if (rn >= 0 && a5 != 0 && a6 != 0) {
			socklen_t *alen = (socklen_t *)(uintptr_t)a6;
			socklen_t cap_len = *alen;
			if (df_syscall4(DF_SYS_SOCKET_GETNAME, (long)d.cap_id, 1L, a5, (long)(uintptr_t)&cap_len) == 0) {
				*alen = cap_len;
			}
		}
		return rn;
	}
	case SYS_sendmsg:
		return df_sys_sendmsg((int)a1, (const struct msghdr *)(uintptr_t)a2, (int)a3);
	case SYS_recvmsg:
		return df_sys_recvmsg((int)a1, (struct msghdr *)(uintptr_t)a2, (int)a3);
	case SYS_setsockopt:
	case SYS_getsockopt: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_SOCKET) return -ENOTSOCK;
		int level = (int)a2;
		int optname = (int)a3;
		if (n == SYS_getsockopt) {
			socklen_t *olen = (socklen_t *)(uintptr_t)a5;
			if (!olen) return -EFAULT;
			socklen_t len_val = *olen;
			if (len_val > 0 && !a4) return -EFAULT;
			if (level == SOL_SOCKET && optname == SO_ERROR) {
				long rc = df_syscall5(
					DF_SYS_SOCKET_SETOPT, (long)d.cap_id,
					SOL_SOCKET, SO_ERROR, a4, (long)len_val);
				if (rc >= 0 && len_val >= 4) *olen = 4;
				return rc < 0 ? rc : 0;
			}
			if (level == IPPROTO_IP && optname == IP_OPTIONS) {
				*olen = 0;
				return 0;
			}
			if (level == IPPROTO_IP) {
				if (optname == IP_TTL || optname == IP_TOS) {
					if (len_val < 4) return -EINVAL;
					*(int *)(uintptr_t)a4 = (optname == IP_TTL) ? 64 : 0;
					*olen = 4;
					return 0;
				}
				return -ENOPROTOOPT;
			}
			if (level == IPPROTO_TCP) {
				if (optname == TCP_NODELAY || optname == TCP_MAXSEG) {
					if (len_val < 4) return -EINVAL;
					*(int *)(uintptr_t)a4 = (optname == TCP_MAXSEG) ? 1460 : 0;
					*olen = 4;
					return 0;
				}
				return -ENOPROTOOPT;
			}
			if (level == SOL_SOCKET) {
				if (optname == SO_LINGER) {
					if (len_val < (socklen_t)sizeof(struct linger)) return -EINVAL;
					memset((void *)(uintptr_t)a4, 0, sizeof(struct linger));
					*olen = (socklen_t)sizeof(struct linger);
					return 0;
				}
				if (optname == SO_TYPE || optname == SO_DOMAIN || optname == SO_PROTOCOL ||
				    optname == SO_SNDBUF || optname == SO_RCVBUF ||
				    optname == SO_REUSEADDR || optname == SO_REUSEPORT ||
				    optname == SO_KEEPALIVE || optname == SO_BROADCAST ||
				    optname == SO_OOBINLINE || optname == SO_ACCEPTCONN) {
					if (len_val < 4) return -EINVAL;
					int val = 0;
					if (optname == SO_TYPE) {
						if (d.sock_type) {
							val = (int)d.sock_type;
						} else {
							uint16_t sdom = 0, styp = 0;
							df_probe_socket_meta(d.cap_id, &sdom, &styp);
							val = (int)styp;
						}
					} else if (optname == SO_DOMAIN) {
						if (d.sock_domain) {
							val = (int)d.sock_domain;
						} else {
							uint16_t sdom = 0, styp = 0;
							df_probe_socket_meta(d.cap_id, &sdom, &styp);
							val = (int)sdom;
						}
					} else if (optname == SO_SNDBUF || optname == SO_RCVBUF)
						val = 65536;
					*(int *)(uintptr_t)a4 = val;
					*olen = 4;
					return 0;
				}
				return -ENOPROTOOPT;
			}
			return -ENOPROTOOPT;
		}
		return df_syscall5(DF_SYS_SOCKET_SETOPT, (long)d.cap_id, a2, a3, a4, a5);
	}
	case SYS_getsockname:
	case SYS_getpeername: {
		struct df_open_desc d;
		int r = df_lookup_fd((int)a1, &d, 0);
		if (r < 0) return r;
		if (d.kind != DF_KIND_SOCKET) return -ENOTSOCK;
		return df_syscall4(DF_SYS_SOCKET_GETNAME, (long)d.cap_id, (n == SYS_getpeername) ? 1L : 0L, a2, a3);
	}
	case SYS_shutdown:
		return 0;

	default:
		return -ENOSYS;
	}
}
