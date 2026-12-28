#pragma once
/*
 * DinoForgeOS Sysroot <sys/stat.h> — File status & mkdir over posix_shim.h.
 */
#include <stdint.h>
#include <dinoforge/posix_shim.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef _DF_MODE_T_DEFINED
#define _DF_MODE_T_DEFINED 1
typedef uint32_t mode_t;
#endif
#ifndef _DF_OFF_T_DEFINED
#define _DF_OFF_T_DEFINED 1
typedef df_off_t off_t;
#endif
#ifndef _DF_UID_T_DEFINED
#define _DF_UID_T_DEFINED 1
typedef uint32_t uid_t;
typedef uint32_t gid_t;
#endif
#ifndef _DF_DEV_T_DEFINED
#define _DF_DEV_T_DEFINED 1
typedef uint64_t dev_t;
typedef uint64_t ino_t;
typedef uint32_t nlink_t;
#endif

#ifndef S_IFMT
#define S_IFMT   DF_S_IFMT
#define S_IFIFO  DF_S_IFIFO
#define S_IFCHR  DF_S_IFCHR
#define S_IFDIR  DF_S_IFDIR
#define S_IFREG  DF_S_IFREG
#define S_IFSOCK DF_S_IFSOCK

#define S_ISREG(m)  DF_S_ISREG(m)
#define S_ISDIR(m)  DF_S_ISDIR(m)
#define S_ISFIFO(m) DF_S_ISFIFO(m)
#define S_ISCHR(m)  DF_S_ISCHR(m)
#define S_ISSOCK(m) DF_S_ISSOCK(m)
#endif

struct stat {
    dev_t    st_dev;
    ino_t    st_ino;
    mode_t   st_mode;
    nlink_t  st_nlink;
    uid_t    st_uid;
    gid_t    st_gid;
    off_t    st_size;
    int64_t  st_blksize;
    int64_t  st_blocks;
    int64_t  st_atime;
    int64_t  st_mtime;
    int64_t  st_ctime;
};

static inline void _df_copy_stat(const df_stat_t* src, struct stat* dst) {
    dst->st_dev     = src->st_dev;
    dst->st_ino     = src->st_ino;
    dst->st_mode    = src->st_mode;
    dst->st_nlink   = src->st_nlink;
    dst->st_uid     = src->st_uid;
    dst->st_gid     = src->st_gid;
    dst->st_size    = src->st_size;
    dst->st_blksize = src->st_blksize;
    dst->st_blocks  = src->st_blocks;
    dst->st_atime   = src->st_atime;
    dst->st_mtime   = src->st_mtime;
    dst->st_ctime   = src->st_ctime;
}

static inline int stat(const char* path, struct stat* buf) {
    if (!buf) { *df_errno() = DF_EINVAL; return -1; }
    df_stat_t tmp;
    if (df_stat(path, &tmp) < 0) return -1;
    _df_copy_stat(&tmp, buf);
    return 0;
}

static inline int lstat(const char* path, struct stat* buf) {
    return stat(path, buf);
}

static inline int fstat(int fd, struct stat* buf) {
    if (!buf) { *df_errno() = DF_EINVAL; return -1; }
    df_stat_t tmp;
    if (df_fstat(fd, &tmp) < 0) return -1;
    _df_copy_stat(&tmp, buf);
    return 0;
}

static inline int mkdir(const char* path, mode_t mode) {
    return df_mkdir(path, (uint32_t)mode);
}

#ifdef __cplusplus
}
#endif
