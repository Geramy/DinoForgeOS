#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <fcntl.h>

_Static_assert(sizeof(epoll_data_t) == 8, "epoll_data_t must be 8 bytes");
_Static_assert(sizeof(struct epoll_event) == 16, "struct epoll_event must be uniform 16 bytes");
_Static_assert(offsetof(struct epoll_event, events) == 0, "events at offset 0");
_Static_assert(offsetof(struct epoll_event, _pad) == 4, "_pad at offset 4");
_Static_assert(offsetof(struct epoll_event, data) == 8, "data at offset 8");

_Static_assert(EPOLLIN == 0x001, "EPOLLIN");
_Static_assert(EPOLLOUT == 0x004, "EPOLLOUT");
_Static_assert(EPOLLERR == 0x008, "EPOLLERR");
_Static_assert(EPOLLHUP == 0x010, "EPOLLHUP");
_Static_assert(EPOLLRDHUP == 0x2000, "EPOLLRDHUP");
_Static_assert(EPOLLET == (1U << 31), "EPOLLET");
_Static_assert(EPOLL_CLOEXEC == 0x80000, "EPOLL_CLOEXEC");

_Static_assert(EFD_SEMAPHORE == 1, "EFD_SEMAPHORE");
_Static_assert(EFD_NONBLOCK == 0x800, "EFD_NONBLOCK");
_Static_assert(EFD_CLOEXEC == 0x80000, "EFD_CLOEXEC");

_Static_assert(AF_UNIX == 1, "AF_UNIX");
_Static_assert(AF_INET == 2, "AF_INET");
_Static_assert(SOL_SOCKET == 1, "SOL_SOCKET");
_Static_assert(SCM_RIGHTS == 1, "SCM_RIGHTS");
