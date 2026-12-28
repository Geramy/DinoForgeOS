#pragma once
/*
 * DinoForgeOS Sysroot <sys/eventfd.h> — Lightweight eventfd wakeups over dinoforge/firefox_posix.h.
 */
#include <stdint.h>
#include <dinoforge/firefox_posix.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t eventfd_t;

#ifndef EFD_SEMAPHORE
#define EFD_SEMAPHORE DF_EFD_SEMAPHORE
#endif
#ifndef EFD_CLOEXEC
#define EFD_CLOEXEC   DF_EFD_CLOEXEC
#endif
#ifndef EFD_NONBLOCK
#define EFD_NONBLOCK  DF_EFD_NONBLOCK
#endif

static inline int eventfd(unsigned int initval, int flags) {
    return df_eventfd((uint32_t)initval, flags);
}

static inline int eventfd_read(int fd, eventfd_t* value) {
    return df_eventfd_read(fd, value);
}

static inline int eventfd_write(int fd, eventfd_t value) {
    return df_eventfd_write(fd, value);
}

#ifdef __cplusplus
}
#endif
