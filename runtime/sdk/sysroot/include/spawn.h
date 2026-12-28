#pragma once
/*
 * DinoForgeOS Sysroot <spawn.h> — Fast fork-free posix_spawn over TaskSpawnEx = 27.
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
#ifndef _DF_MODE_T_DEFINED
#define _DF_MODE_T_DEFINED 1
typedef uint32_t mode_t;
#endif

typedef df_posix_spawn_file_actions_t posix_spawn_file_actions_t;
typedef df_posix_spawnattr_t          posix_spawnattr_t;

static inline int posix_spawn_file_actions_init(posix_spawn_file_actions_t* fa) {
    return df_posix_spawn_file_actions_init(fa);
}

static inline int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t* fa) {
    return df_posix_spawn_file_actions_destroy(fa);
}

static inline int posix_spawn_file_actions_adddup2(
    posix_spawn_file_actions_t* fa, int fd, int newfd
) {
    return df_posix_spawn_file_actions_adddup2(fa, fd, newfd);
}

static inline int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t* fa, int fd) {
    return df_posix_spawn_file_actions_addclose(fa, fd);
}

static inline int posix_spawn_file_actions_addopen(
    posix_spawn_file_actions_t* fa, int fd, const char* path, int oflag, mode_t mode
) {
    return df_posix_spawn_file_actions_addopen(fa, fd, path, oflag, (uint32_t)mode);
}

static inline int posix_spawnattr_init(posix_spawnattr_t* attr) {
    if (!attr) return DF_EINVAL;
    attr->flags = 0u;
    attr->_pad = 0u;
    return 0;
}

static inline int posix_spawnattr_destroy(posix_spawnattr_t* attr) {
    if (!attr) return DF_EINVAL;
    attr->flags = 0u;
    return 0;
}

static inline int posix_spawn(
    pid_t* pid,
    const char* path,
    const posix_spawn_file_actions_t* file_actions,
    const posix_spawnattr_t* attrp,
    char* const argv[],
    char* const envp[]
) {
    (void)attrp;
    int child_pid = 0;
    int rc = df_posix_spawn(&child_pid, path, file_actions, argv, envp);
    if (rc == 0 && pid) *pid = (pid_t)child_pid;
    return rc;
}

static inline int posix_spawnp(
    pid_t* pid,
    const char* file,
    const posix_spawn_file_actions_t* file_actions,
    const posix_spawnattr_t* attrp,
    char* const argv[],
    char* const envp[]
) {
    return posix_spawn(pid, file, file_actions, attrp, argv, envp);
}

#ifdef __cplusplus
}
#endif
