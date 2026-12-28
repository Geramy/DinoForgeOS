#pragma once
/*
 * DinoForgeOS Sysroot <dirent.h> — Directory enumeration over DinoFS (`FsList = 53`).
 */
#include <dinoforge/posix_shim.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef DT_UNKNOWN
#define DT_UNKNOWN DF_DT_UNKNOWN
#define DT_FIFO    DF_DT_FIFO
#define DT_CHR     DF_DT_CHR
#define DT_DIR     DF_DT_DIR
#define DT_REG     DF_DT_REG
#define DT_SOCK    DF_DT_SOCK
#endif

typedef df_DIR DIR;

struct dirent {
    uint64_t d_ino;
    uint8_t  d_type;
    char     d_name[256];
};

static inline DIR* opendir(const char* name) {
    return df_opendir(name);
}

static inline struct dirent* readdir(DIR* dirp) {
    return (struct dirent*)df_readdir(dirp);
}

static inline int closedir(DIR* dirp) {
    return df_closedir(dirp);
}

#ifdef __cplusplus
}
#endif
