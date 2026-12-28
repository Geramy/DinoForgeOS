#pragma once
/*
 * DinoForgeOS Sysroot <sys/epoll.h> — Event-loop multiplexing over dinoforge/firefox_posix.h.
 */
#include <stdint.h>
#include <dinoforge/firefox_posix.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef EPOLLIN
#define EPOLLIN       DF_EPOLLIN
#endif
#ifndef EPOLLOUT
#define EPOLLOUT      DF_EPOLLOUT
#endif
#ifndef EPOLLERR
#define EPOLLERR      DF_EPOLLERR
#endif
#ifndef EPOLLHUP
#define EPOLLHUP      DF_EPOLLHUP
#endif
#ifndef EPOLLET
#define EPOLLET       DF_EPOLLET
#endif

#ifndef EPOLL_CTL_ADD
#define EPOLL_CTL_ADD DF_EPOLL_CTL_ADD
#endif
#ifndef EPOLL_CTL_DEL
#define EPOLL_CTL_DEL DF_EPOLL_CTL_DEL
#endif
#ifndef EPOLL_CTL_MOD
#define EPOLL_CTL_MOD DF_EPOLL_CTL_MOD
#endif

#ifndef EPOLL_CLOEXEC
#define EPOLL_CLOEXEC DF_EPOLL_CLOEXEC
#endif

typedef df_epoll_data_t epoll_data_t;
#define epoll_data  df_epoll_data
#define epoll_event df_epoll_event

static inline int epoll_create(int size) {
    if (size <= 0) return -22;
    return df_epoll_create1(0);
}

static inline int epoll_create1(int flags) {
    return df_epoll_create1(flags);
}

static inline int epoll_ctl(int epfd, int op, int fd, struct epoll_event* event) {
    return df_epoll_ctl(epfd, op, fd, event);
}

static inline int epoll_wait(int epfd, struct epoll_event* events, int maxevents, int timeout) {
    return df_epoll_wait(epfd, events, maxevents, timeout);
}

#ifdef __cplusplus
}
#endif
