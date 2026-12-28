#pragma once
/*
 * DinoForgeOS Sysroot <sys/mman.h> — Zero-copy VMO & file-backed mmap over posix_shim.h + firefox_posix.h.
 */
#include <stddef.h>
#include <stdint.h>
#include <dinoforge/posix_shim.h>
#include <dinoforge/firefox_posix.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef _DF_OFF_T_DEFINED
#define _DF_OFF_T_DEFINED 1
typedef df_off_t off_t;
#endif

#ifndef MAP_ANON
#define MAP_ANON MAP_ANONYMOUS
#endif

static inline void* mmap(void* addr, size_t len, int prot, int flags, int fd, off_t offset) {
    return df_mmap_file(addr, len, prot, flags, fd, (int64_t)offset);
}

static inline int munmap(void* addr, size_t len) {
    return df_munmap_file(addr, len);
}

static inline int mprotect(void* addr, size_t len, int prot) {
    return df_mprotect(addr, len, prot);
}

static inline int madvise(void* addr, size_t len, int advice) {
    return df_madvise(addr, len, advice);
}

#ifdef __cplusplus
}
#endif
