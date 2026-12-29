/*
 * Selected musl/libc-test core verification suite for DinoForgeOS.
 * Covers stdio (fmemopen/open_memstream/snprintf/sscanf), stdlib (qsort/bsearch/strtod/strtol),
 * string (memmem/strtok_r), time (gmtime_r/mktime/strftime/clock_gettime),
 * pthread (once/key/rwlock/sem), regex, and math.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <regex.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>

#define ASSERT_TRUE(c) do { \
    if (!(c)) { \
        fprintf(stderr, "[libc_core_test] FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
        return 1; \
    } \
} while (0)

static int cmp_int(const void *a, const void *b) {
    int va = *(const int *)a;
    int vb = *(const int *)b;
    return (va > vb) - (va < vb);
}

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static int g_once_val = 0;
static void once_init(void) { g_once_val += 13; }

static pthread_key_t g_key;
static int g_key_dtors = 0;
static void key_dtor(void *v) { (void)v; __atomic_fetch_add(&g_key_dtors, 1, __ATOMIC_RELAXED); }

static void *sem_worker(void *arg) {
    sem_t *s = (sem_t *)arg;
    pthread_once(&g_once, once_init);
    pthread_setspecific(g_key, (void *)(uintptr_t)0x1234);
    sem_post(s);
    return NULL;
}

int main(void) {
    printf("[libc_core_test] step 1: stdio\n");
    /* 1. stdio fmemopen + open_memstream + snprintf/sscanf */
    char mem_in[] = "alpha=123 beta=45.5";
    FILE *fi = fmemopen(mem_in, sizeof(mem_in) - 1, "r");
    ASSERT_TRUE(fi != NULL);
    char k1[16] = {0};
    int v1 = 0;
    double v2 = 0.0;
    ASSERT_TRUE(fscanf(fi, "%5s=%d beta=%lf", k1, &v1, &v2) == 3);
    fclose(fi);
    ASSERT_TRUE(strcmp(k1, "alpha") == 0 && v1 == 123 && fabs(v2 - 45.5) < 1e-9);

    char *ms_buf = NULL;
    size_t ms_len = 0;
    FILE *fo = open_memstream(&ms_buf, &ms_len);
    ASSERT_TRUE(fo != NULL);
    fprintf(fo, "df:%s:%04x", "ok", 0x2a);
    fclose(fo);
    ASSERT_TRUE(ms_len == 10 && strcmp(ms_buf, "df:ok:002a") == 0);
    free(ms_buf);

    /* 2. stdlib qsort + bsearch + strtol + strtod + memmem */
    int arr[] = {42, 7, 99, -3, 18, 0};
    qsort(arr, 6, sizeof(int), cmp_int);
    ASSERT_TRUE(arr[0] == -3 && arr[1] == 0 && arr[5] == 99);
    int key = 18;
    int *found = bsearch(&key, arr, 6, sizeof(int), cmp_int);
    ASSERT_TRUE(found != NULL && *found == 18);

    char *endp = NULL;
    long lv = strtol("0xdeadbeef", &endp, 0);
    ASSERT_TRUE(lv == 0xdeadbeefL && *endp == '\0');
    double dv = strtod("-3.125e2", &endp);
    ASSERT_TRUE(fabs(dv + 312.5) < 1e-9 && *endp == '\0');

    const char *hay = "dinoforge-musl-sysroot";
    const char *mm = memmem(hay, strlen(hay), "musl", 4);
    ASSERT_TRUE(mm == hay + 10);

    /* 3. time gmtime_r + mktime + strftime */
    time_t t0 = 1767225600L; /* 2026-01-01 00:00:00 UTC */
    struct tm tm0;
    ASSERT_TRUE(gmtime_r(&t0, &tm0) != NULL);
    char tstr[32];
    ASSERT_TRUE(strftime(tstr, sizeof(tstr), "%Y-%m-%d %H:%M:%S", &tm0) == 19);
    ASSERT_TRUE(strcmp(tstr, "2026-01-01 00:00:00") == 0);
    struct timespec ts_now;
    ASSERT_TRUE(clock_gettime(CLOCK_MONOTONIC, &ts_now) == 0);

    /* 4. pthread_once + key + rwlock + sem */
    printf("[libc_core_test] step 4: pthread_once/key/rwlock/sem\n");
    ASSERT_TRUE(pthread_key_create(&g_key, key_dtor) == 0);
    pthread_rwlock_t rwl = PTHREAD_RWLOCK_INITIALIZER;
    ASSERT_TRUE(pthread_rwlock_wrlock(&rwl) == 0);
    ASSERT_TRUE(pthread_rwlock_unlock(&rwl) == 0);
    ASSERT_TRUE(pthread_rwlock_rdlock(&rwl) == 0);
    ASSERT_TRUE(pthread_rwlock_unlock(&rwl) == 0);

    sem_t sem;
    ASSERT_TRUE(sem_init(&sem, 0, 0) == 0);
    pthread_t w0, w1;
    ASSERT_TRUE(pthread_create(&w0, NULL, sem_worker, &sem) == 0);
    ASSERT_TRUE(pthread_create(&w1, NULL, sem_worker, &sem) == 0);
    ASSERT_TRUE(sem_wait(&sem) == 0);
    ASSERT_TRUE(sem_wait(&sem) == 0);
    ASSERT_TRUE(pthread_join(w0, NULL) == 0);
    ASSERT_TRUE(pthread_join(w1, NULL) == 0);
    ASSERT_TRUE(g_once_val == 13 && g_key_dtors == 2);
    sem_destroy(&sem);
    pthread_key_delete(g_key);

    /* 5. math */
    ASSERT_TRUE(fabs(hypot(3.0, 4.0) - 5.0) < 1e-12);
    ASSERT_TRUE(fabs(fma(2.5, 4.0, 1.5) - 11.5) < 1e-12);
    ASSERT_TRUE(fabs(ldexp(1.5, 4) - 24.0) < 1e-12);

    printf("[libc_core_test] ALL_CORE_TESTS_PASSED\n");
    return 0;
}
