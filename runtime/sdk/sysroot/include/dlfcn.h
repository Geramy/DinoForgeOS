#pragma once
/*
 * DinoForgeOS Sysroot <dlfcn.h> — Dynamic symbol lookup over dinoforge/firefox_posix.h.
 */
#include <stdint.h>
#include <dinoforge/firefox_posix.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef RTLD_LAZY
#define RTLD_LAZY    DF_RTLD_LAZY
#endif
#ifndef RTLD_NOW
#define RTLD_NOW     DF_RTLD_NOW
#endif
#ifndef RTLD_LOCAL
#define RTLD_LOCAL   DF_RTLD_LOCAL
#endif
#ifndef RTLD_GLOBAL
#define RTLD_GLOBAL  DF_RTLD_GLOBAL
#endif
#ifndef RTLD_DEFAULT
#define RTLD_DEFAULT DF_RTLD_DEFAULT
#endif
#ifndef RTLD_NEXT
#define RTLD_NEXT    DF_RTLD_NEXT
#endif

static inline void* dlopen(const char* filename, int flags) {
    return df_dlopen(filename, flags);
}

static inline void* dlsym(void* handle, const char* symbol) {
    return df_dlsym(handle, symbol);
}

static inline int dlclose(void* handle) {
    return df_dlclose(handle);
}

static inline char* dlerror(void) {
    return (char*)(uintptr_t)df_dlerror();
}

#ifdef __cplusplus
}
#endif
