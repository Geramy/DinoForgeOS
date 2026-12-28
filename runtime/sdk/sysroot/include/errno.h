#pragma once
/*
 * DinoForgeOS Sysroot <errno.h> — Thread-local errno mapped onto dinoforge/posix_shim.h.
 */
#include <dinoforge/posix_shim.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef errno
#define errno (*df_errno())
#endif

#ifndef EPERM
#define EPERM        DF_EPERM
#endif
#ifndef ENOENT
#define ENOENT       DF_ENOENT
#endif
#ifndef ESRCH
#define ESRCH        DF_ESRCH
#endif
#ifndef EINTR
#define EINTR        DF_EINTR
#endif
#ifndef EIO
#define EIO          DF_EIO
#endif
#ifndef EBADF
#define EBADF        DF_EBADF
#endif
#ifndef ECHILD
#define ECHILD       DF_ECHILD
#endif
#ifndef EAGAIN
#define EAGAIN       DF_EAGAIN
#endif
#ifndef EWOULDBLOCK
#define EWOULDBLOCK  DF_EAGAIN
#endif
#ifndef ENOMEM
#define ENOMEM       DF_ENOMEM
#endif
#ifndef EACCES
#define EACCES       DF_EACCES
#endif
#ifndef EFAULT
#define EFAULT       DF_EFAULT
#endif
#ifndef EBUSY
#define EBUSY        DF_EBUSY
#endif
#ifndef EEXIST
#define EEXIST       DF_EEXIST
#endif
#ifndef ENOTDIR
#define ENOTDIR      DF_ENOTDIR
#endif
#ifndef EISDIR
#define EISDIR       DF_EISDIR
#endif
#ifndef EINVAL
#define EINVAL       DF_EINVAL
#endif
#ifndef EMFILE
#define EMFILE       DF_EMFILE
#endif
#ifndef ESPIPE
#define ESPIPE       DF_ESPIPE
#endif
#ifndef EPIPE
#define EPIPE        DF_EPIPE
#endif
#ifndef ERANGE
#define ERANGE       DF_ERANGE
#endif
#ifndef ENOSYS
#define ENOSYS       DF_ENOSYS
#endif

#ifdef __cplusplus
}
#endif
