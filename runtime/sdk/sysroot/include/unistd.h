#pragma once
/*
 * DinoForgeOS Sysroot <unistd.h> — POSIX file/pipe/cwd/process shim over posix_shim.h + firefox_posix.h.
 */
#include <stddef.h>
#include <stdint.h>
#include <dinoforge/posix_shim.h>
#include <dinoforge/firefox_posix.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef _DF_SSIZE_T_DEFINED
#define _DF_SSIZE_T_DEFINED 1
typedef df_ssize_t ssize_t;
#endif
#ifndef _DF_OFF_T_DEFINED
#define _DF_OFF_T_DEFINED 1
typedef df_off_t off_t;
#endif
#ifndef _DF_PID_T_DEFINED
#define _DF_PID_T_DEFINED 1
typedef int32_t pid_t;
#endif
#ifndef _DF_UID_T_DEFINED
#define _DF_UID_T_DEFINED 1
typedef uint32_t uid_t;
typedef uint32_t gid_t;
#endif

#ifndef STDIN_FILENO
#define STDIN_FILENO  DF_STDIN_FILENO
#define STDOUT_FILENO DF_STDOUT_FILENO
#define STDERR_FILENO DF_STDERR_FILENO
#endif

#ifndef SEEK_SET
#define SEEK_SET DF_POSIX_SEEK_SET
#define SEEK_CUR DF_POSIX_SEEK_CUR
#define SEEK_END DF_POSIX_SEEK_END
#endif

#ifndef F_OK
#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4
#endif

ssize_t read(int fd, void* buf, size_t count);
ssize_t write(int fd, const void* buf, size_t count);
int     close(int fd);
off_t   lseek(int fd, off_t offset, int whence);

static inline int ftruncate(int fd, off_t length) {
    return df_ftruncate(fd, (df_off_t)length);
}

static inline int pipe(int fds[2]) {
    return df_pipe(fds);
}

static inline int dup(int oldfd) {
    return df_dup(oldfd);
}

static inline int dup2(int oldfd, int newfd) {
    return df_dup2(oldfd, newfd);
}

static inline char* getcwd(char* buf, size_t size) {
    return df_getcwd(buf, size);
}

static inline int chdir(const char* path) {
    return df_chdir(path);
}

static inline int unlink(const char* path) {
    return df_unlink(path);
}

static inline int access(const char* path, int mode) {
    (void)mode;
    df_stat_t st;
    return df_stat(path, &st);
}

static inline long sysconf(int name) {
    return df_sysconf(name);
}

static inline unsigned int sleep(unsigned int seconds) {
    df_timespec_t req;
    req.tv_sec = (int64_t)seconds;
    req.tv_nsec = 0;
    (void)df_nanosleep(&req, (df_timespec_t*)0);
    return 0;
}

static inline int usleep(uint32_t usec) {
    df_timespec_t req;
    req.tv_sec = (int64_t)(usec / 1000000u);
    req.tv_nsec = (int64_t)((usec % 1000000u) * 1000u);
    return df_nanosleep(&req, (df_timespec_t*)0);
}

static inline void _exit(int status) {
    df_exit(status);
}

#ifdef __cplusplus
}
#endif
