#pragma once
/*
 * DinoForgeOS Sysroot <pthread.h> — Native shared-address-space threads + futex sync primitives
 * over posix_shim.h (`ThreadCreate`/`ThreadJoin`) + firefox_posix.h (`FutexWait`/`FutexWake`).
 */
#include <stddef.h>
#include <stdint.h>
#include <dinoforge/posix_shim.h>
#include <dinoforge/firefox_posix.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef df_pthread_t       pthread_t;
typedef df_pthread_key_t   pthread_key_t;
typedef df_pthread_mutex_t pthread_mutex_t;
typedef df_pthread_cond_t  pthread_cond_t;
typedef df_pthread_once_t  pthread_once_t;

typedef struct { uint32_t flags; size_t stacksize; } pthread_attr_t;
typedef struct { uint32_t type; }                    pthread_mutexattr_t;
typedef struct { uint32_t clock_id; }                pthread_condattr_t;

#define PTHREAD_MUTEX_INITIALIZER DF_PTHREAD_MUTEX_INITIALIZER
#define PTHREAD_COND_INITIALIZER  DF_PTHREAD_COND_INITIALIZER
#define PTHREAD_ONCE_INIT         DF_PTHREAD_ONCE_INIT

static inline int pthread_create(
    pthread_t* thread, const pthread_attr_t* attr, void* (*start_routine)(void*), void* arg
) {
    (void)attr;
    return df_pthread_create(thread, start_routine, arg);
}

static inline int pthread_join(pthread_t thread, void** retval) {
    return df_pthread_join(thread, retval);
}

static inline int pthread_detach(pthread_t thread) {
    (void)thread;
    return 0;
}

static inline int pthread_equal(pthread_t t1, pthread_t t2) {
    return t1 == t2;
}

static inline int pthread_mutex_init(pthread_mutex_t* m, const pthread_mutexattr_t* attr) {
    (void)attr;
    return df_pthread_mutex_init(m);
}
static inline int pthread_mutex_destroy(pthread_mutex_t* m) { return df_pthread_mutex_destroy(m); }
static inline int pthread_mutex_lock(pthread_mutex_t* m)    { return df_pthread_mutex_lock(m); }
static inline int pthread_mutex_trylock(pthread_mutex_t* m) { return df_pthread_mutex_trylock(m); }
static inline int pthread_mutex_unlock(pthread_mutex_t* m)  { return df_pthread_mutex_unlock(m); }

static inline int pthread_cond_init(pthread_cond_t* c, const pthread_condattr_t* attr) {
    (void)attr;
    return df_pthread_cond_init(c);
}
static inline int pthread_cond_destroy(pthread_cond_t* c)   { return df_pthread_cond_destroy(c); }
static inline int pthread_cond_wait(pthread_cond_t* c, pthread_mutex_t* m) {
    return df_pthread_cond_wait(c, m);
}
static inline int pthread_cond_signal(pthread_cond_t* c)    { return df_pthread_cond_signal(c); }
static inline int pthread_cond_broadcast(pthread_cond_t* c) { return df_pthread_cond_broadcast(c); }

static inline int pthread_once(pthread_once_t* once, void (*init_fn)(void)) {
    return df_pthread_once(once, init_fn);
}

static inline int pthread_key_create(pthread_key_t* key, void (*destructor)(void*)) {
    return df_pthread_key_create(key, destructor);
}
static inline int pthread_key_delete(pthread_key_t key) {
    return df_pthread_key_delete(key);
}
static inline int pthread_setspecific(pthread_key_t key, const void* value) {
    return df_pthread_setspecific(key, value);
}
static inline void* pthread_getspecific(pthread_key_t key) {
    return df_pthread_getspecific(key);
}

#ifdef __cplusplus
}
#endif
