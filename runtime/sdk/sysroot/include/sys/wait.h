#pragma once
/*
 * DinoForgeOS Sysroot <sys/wait.h> — Child reaping (`TaskWait = 14`) over posix_shim.h.
 */
#include <stdint.h>
#include <dinoforge/posix_shim.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef _DF_PID_T_DEFINED
#define _DF_PID_T_DEFINED 1
typedef int32_t pid_t;
#endif

#ifndef WNOHANG
#define WNOHANG   DF_WNOHANG
#define WUNTRACED DF_WUNTRACED
#endif

#ifndef WIFEXITED
#define WIFEXITED(st)   DF_WIFEXITED(st)
#define WEXITSTATUS(st) DF_WEXITSTATUS(st)
#define WIFSIGNALED(st) DF_WIFSIGNALED(st)
#define WTERMSIG(st)    DF_WTERMSIG(st)
#define WIFSTOPPED(st)  (((st) & 0xFF) == 0x7F)
#define WSTOPSIG(st)    (((st) >> 8) & 0xFF)
#endif

static inline pid_t waitpid(pid_t pid, int* status, int options) {
    return (pid_t)df_waitpid((int)pid, status, options);
}

static inline pid_t wait(int* status) {
    return (pid_t)df_waitpid(-1, status, 0);
}

#ifdef __cplusplus
}
#endif
