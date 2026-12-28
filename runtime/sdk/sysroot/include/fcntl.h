#pragma once
/*
 * DinoForgeOS Sysroot <fcntl.h> — File control flags & open() over posix_shim.h.
 */
#include <stdarg.h>
#include <stdint.h>
#include <dinoforge/posix_shim.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef _DF_MODE_T_DEFINED
#define _DF_MODE_T_DEFINED 1
typedef uint32_t mode_t;
#endif

#ifndef O_RDONLY
#define O_RDONLY   DF_POSIX_O_RDONLY
#define O_WRONLY   DF_POSIX_O_WRONLY
#define O_RDWR     DF_POSIX_O_RDWR
#define O_CREAT    DF_POSIX_O_CREAT
#define O_TRUNC    DF_POSIX_O_TRUNC
#endif

#ifndef O_ACCMODE
#define O_ACCMODE  DF_POSIX_O_ACCMODE
#endif
#ifndef O_EXCL
#define O_EXCL     DF_POSIX_O_EXCL
#endif
#ifndef O_APPEND
#define O_APPEND   DF_POSIX_O_APPEND
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK DF_POSIX_O_NONBLOCK
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC  DF_POSIX_O_CLOEXEC
#endif

#define F_DUPFD         0
#define F_GETFD         1
#define F_SETFD         2
#define F_GETFL         3
#define F_SETFL         4
#define F_DUPFD_CLOEXEC 1030
#define FD_CLOEXEC      1

int open(const char* path, int flags, ...);

static inline int creat(const char* path, mode_t mode) {
    (void)mode;
    return df_open(path, O_WRONLY | O_CREAT | O_TRUNC);
}

static inline int fcntl(int fd, int cmd, ...) {
    if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) {
        return df_dup(fd);
    }
    if (cmd == F_GETFD || cmd == F_SETFD || cmd == F_GETFL || cmd == F_SETFL) {
        return 0;
    }
    *df_errno() = DF_EINVAL;
    return -1;
}

#ifdef __cplusplus
}
#endif
