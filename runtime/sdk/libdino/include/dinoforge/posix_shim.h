#pragma once
/*
 * dinoforge/posix_shim.h — Optimal DinoForge-Native POSIX / C++23 Compatibility Layer.
 *
 * Bridges Clang/LLVM/lld/libc++/Firefox POSIX interfaces directly onto DinoForgeOS's
 * 11 modern capability-native syscalls without POSIX fork() bloat:
 *  - Unified 256-entry FD table (0=stdin, 1=stdout, 2=stderr, 3..=255) with dup/dup2 refcounting
 *  - DinoFS file/dir ops (`FsOpen`/`Read`/`Write`/`Close`/`Seek`/`Truncate`/`Stat`/`List`/`GetCwd`/`Chdir`)
 *  - Kernel ring-buffer pipes (`PipeCreate = 38`)
 *  - Zero-copy file-backed `mmap(fd)` (`VmoMapFile = 23`) with W^X enforcement
 *  - Fast `posix_spawn` + `waitpid` (`TaskSpawnEx = 27`, `TaskWait = 14`)
 *  - Shared-address-space threads (`ThreadCreate = 15`, `ThreadJoin = 26`) with VMO stacks & TLS blocks
 *  - Structured crash/signal bridge (`FaultHandlerRegister = 28`)
 *  - Thread-local `df_errno()` + LIFO `df_atexit(fn)` registry
 *
 * Compiles cleanly both freestanding on DinoForgeOS and in host unit-test mode (`-DDINOFORGE_HOST_TEST`).
 */
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef DF_ABI_TYPES_DEFINED
#define DF_ABI_TYPES_DEFINED 1
typedef uint32_t df_cap_t;
typedef intptr_t df_ssize_t;
#endif

#ifndef DF_OFF_T_DEFINED
#define DF_OFF_T_DEFINED 1
typedef int64_t df_off_t;
#endif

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

/* --- Canonical DinoForge POSIX Constants (collision-free on host builds) --- */
#define DF_MAX_FDS           256
#define DF_STDIN_FILENO      0
#define DF_STDOUT_FILENO     1
#define DF_STDERR_FILENO     2

/* POSIX Open flags (distinct from kernel abi.h DF_O_READ/WRITE/CREATE/TRUNC) */
#define DF_POSIX_O_RDONLY    0x00000
#define DF_POSIX_O_WRONLY    0x00001
#define DF_POSIX_O_RDWR      0x00002
#define DF_POSIX_O_ACCMODE   0x00003
#define DF_POSIX_O_CREAT     0x00040
#define DF_POSIX_O_EXCL      0x00080
#define DF_POSIX_O_TRUNC     0x00200
#define DF_POSIX_O_APPEND    0x00400
#define DF_POSIX_O_NONBLOCK  0x00800
#define DF_POSIX_O_CLOEXEC   0x80000

/* Seek origins */
#define DF_POSIX_SEEK_SET    0
#define DF_POSIX_SEEK_CUR    1
#define DF_POSIX_SEEK_END    2

/* Memory protection & mapping flags */
#define DF_MMAP_PROT_NONE    0x0
#define DF_MMAP_PROT_READ    0x1
#define DF_MMAP_PROT_WRITE   0x2
#define DF_MMAP_PROT_EXEC    0x4

#define DF_MMAP_SHARED       0x01
#define DF_MMAP_PRIVATE      0x02
#define DF_MMAP_FIXED        0x10
#define DF_MMAP_ANONYMOUS    0x20
#define DF_MMAP_FAILED       ((void*)(intptr_t)-1)

/* Error numbers */
#define DF_EPERM             1
#define DF_ENOENT            2
#define DF_ESRCH             3
#define DF_EINTR             4
#define DF_EIO               5
#define DF_EBADF             9
#define DF_ECHILD            10
#define DF_EAGAIN            11
#define DF_ENOMEM            12
#define DF_EACCES            13
#define DF_EFAULT            14
#define DF_EBUSY             16
#define DF_EEXIST            17
#define DF_ENOTDIR           20
#define DF_EISDIR            21
#define DF_EINVAL            22
#define DF_EMFILE            24
#define DF_ESPIPE            29
#define DF_EPIPE             32
#define DF_ERANGE            34
#define DF_ENOSYS            38

/* File mode bits (POSIX stat) */
#define DF_S_IFMT            0170000u
#define DF_S_IFIFO           0010000u
#define DF_S_IFCHR           0020000u
#define DF_S_IFDIR           0040000u
#define DF_S_IFREG           0100000u
#define DF_S_IFSOCK          0140000u

#define DF_S_ISREG(m)        (((m) & DF_S_IFMT) == DF_S_IFREG)
#define DF_S_ISDIR(m)        (((m) & DF_S_IFMT) == DF_S_IFDIR)
#define DF_S_ISFIFO(m)       (((m) & DF_S_IFMT) == DF_S_IFIFO)
#define DF_S_ISCHR(m)        (((m) & DF_S_IFMT) == DF_S_IFCHR)
#define DF_S_ISSOCK(m)       (((m) & DF_S_IFMT) == DF_S_IFSOCK)

/* Directory entry types */
#define DF_DT_UNKNOWN        0u
#define DF_DT_FIFO           1u
#define DF_DT_CHR            2u
#define DF_DT_DIR            4u
#define DF_DT_REG            8u
#define DF_DT_SOCK           12u

/* Wait options & status macros */
#define DF_WNOHANG           1
#define DF_WUNTRACED         2
#define DF_WIFEXITED(st)     (((st) & 0x7F) == 0)
#define DF_WEXITSTATUS(st)   (((st) >> 8) & 0xFF)
#define DF_WIFSIGNALED(st)   (((st) & 0x7F) != 0 && ((st) & 0x7F) != 0x7F)
#define DF_WTERMSIG(st)      ((st) & 0x7F)

/* Signal numbers */
#define DF_SIGHUP            1
#define DF_SIGINT            2
#define DF_SIGQUIT           3
#define DF_SIGILL            4
#define DF_SIGTRAP           5
#define DF_SIGABRT           6
#define DF_SIGBUS            7
#define DF_SIGFPE            8
#define DF_SIGKILL           9
#define DF_SIGUSR1           10
#define DF_SIGSEGV           11
#define DF_SIGUSR2           12
#define DF_SIGPIPE           13
#define DF_SIGALRM           14
#define DF_SIGTERM           15
#define DF_SIGCHLD           17
#define DF_NSIG              32

typedef void (*df_sighandler_t)(int);
#define DF_SIG_DFL           ((df_sighandler_t)0)
#define DF_SIG_IGN           ((df_sighandler_t)1)
#define DF_SIG_ERR           ((df_sighandler_t)(intptr_t)-1)

/* --- POSIX Stat & Directory Structures --- */
typedef struct df_stat_info {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    int64_t  st_size;
    int64_t  st_blksize;
    int64_t  st_blocks;
    int64_t  st_atime;
    int64_t  st_mtime;
    int64_t  st_ctime;
    uint32_t st_crc32c;
    uint32_t _pad;
} df_stat_t;

typedef struct df_dirent {
    uint64_t d_ino;
    uint8_t  d_type;
    char     d_name[256];
} df_dirent_t;

typedef struct df_dir df_DIR;

/* --- posix_spawn File Actions & Attributes --- */
#define DF_SPAWN_MAX_ACTIONS 16

enum {
    DF_FA_DUP2  = 1,
    DF_FA_CLOSE = 2,
    DF_FA_OPEN  = 3,
};

typedef struct df_spawn_file_action {
    int      kind;
    int      fd;
    int      src_fd;
    int      oflag;
    uint32_t mode;
    char     path[128];
} df_spawn_file_action_t;

typedef struct df_posix_spawn_file_actions {
    uint32_t               count;
    df_spawn_file_action_t actions[DF_SPAWN_MAX_ACTIONS];
} df_posix_spawn_file_actions_t;

typedef struct df_posix_spawnattr {
    uint16_t flags;
    uint16_t _pad;
} df_posix_spawnattr_t;

/* --- Thread Entry Signature --- */
typedef void* (*df_thread_start_fn)(void*);

/* --- Thread-Local Errno & atexit --- */
int* df_errno(void);
int  df_atexit(void (*fn)(void));
void df_run_atexit_handlers(void);
void df_exit(int status);

/* --- Unified FD Table & File / Directory Operations --- */
int        df_open(const char* path, int flags);
int        df_close(int fd);
df_ssize_t df_read(int fd, void* buf, size_t count);
df_ssize_t df_write(int fd, const void* buf, size_t count);
df_off_t   df_lseek(int fd, df_off_t offset, int whence);
int        df_ftruncate(int fd, df_off_t length);
int        df_stat(const char* path, df_stat_t* st);
int        df_fstat(int fd, df_stat_t* st);
int        df_pipe(int fds[2]);
int        df_dup(int oldfd);
int        df_dup2(int oldfd, int newfd);
char*      df_getcwd(char* buf, size_t size);
int        df_chdir(const char* path);
int        df_unlink(const char* path);
int        df_rename(const char* oldpath, const char* newpath);
int        df_mkdir(const char* path, uint32_t mode);
df_DIR*    df_opendir(const char* path);
df_dirent_t* df_readdir(df_DIR* dirp);
int        df_closedir(df_DIR* dirp);

/* --- Zero-Copy File-Backed mmap(fd) (`VmoMapFile = 23`) --- */
void* df_mmap_file(void* addr, size_t len, int prot, int flags, int fd, int64_t offset);
int   df_munmap_file(void* addr, size_t len);

/* --- Fast Fork-Free Process Spawn & Wait (`TaskSpawnEx = 27`, `TaskWait = 14`) --- */
int df_posix_spawn_file_actions_init(df_posix_spawn_file_actions_t* fa);
int df_posix_spawn_file_actions_destroy(df_posix_spawn_file_actions_t* fa);
int df_posix_spawn_file_actions_adddup2(df_posix_spawn_file_actions_t* fa, int fd, int newfd);
int df_posix_spawn_file_actions_addclose(df_posix_spawn_file_actions_t* fa, int fd);
int df_posix_spawn_file_actions_addopen(
    df_posix_spawn_file_actions_t* fa, int fd, const char* path, int oflag, uint32_t mode
);
int df_posix_spawn(
    int* pid,
    const char* path,
    const df_posix_spawn_file_actions_t* file_actions,
    char* const argv[],
    char* const envp[]
);
int df_waitpid(int pid, int* status, int options);

/* --- Shared-Address-Space Threads (`ThreadCreate = 15`, `ThreadJoin = 26`) --- */
int df_pthread_create(uint64_t* tid, df_thread_start_fn entry, void* arg);
int df_pthread_join(uint64_t tid, void** retval);

/* --- Structured Crash/Signal Bridge (`FaultHandlerRegister = 28`) --- */
int             df_sigaction(int sig, df_sighandler_t handler);
int             df_sigaction_ex(int sig, df_sighandler_t handler, df_sighandler_t* old_handler);
df_sighandler_t df_sigget(int sig);
df_sighandler_t df_signal(int sig, df_sighandler_t handler);
int             df_raise(int sig);

#ifdef DINOFORGE_HOST_TEST
/* Host unit-test mock kernel syscall dispatcher hook */
typedef df_ssize_t (*df_mock_syscall_fn)(
    uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
    uint64_t a3, uint64_t a4, uint64_t a5
);
void df_posix_set_mock_syscall(df_mock_syscall_fn fn);
void df_posix_reset_state(void);
#endif

#ifdef __cplusplus
}
#endif
