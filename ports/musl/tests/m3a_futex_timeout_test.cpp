#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

static void add_ns(struct timespec *ts, long ns) {
    ts->tv_nsec += ns;
    while (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

int main() {
    printf("[m3a_futex_timeout_test] starting futex timeout & cond_timedwait tests\n");

    /* 1. pthread_cond_timedwait with CLOCK_REALTIME */
    pthread_mutex_t mtx_rt = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv_rt = PTHREAD_COND_INITIALIZER;
    struct timespec ts_rt;
    clock_gettime(CLOCK_REALTIME, &ts_rt);
    add_ns(&ts_rt, 20000000L); /* +20ms */
    pthread_mutex_lock(&mtx_rt);
    int rc_rt = pthread_cond_timedwait(&cv_rt, &mtx_rt, &ts_rt);
    pthread_mutex_unlock(&mtx_rt);
    if (rc_rt != ETIMEDOUT) {
        fprintf(stderr, "[m3a_futex_timeout_test] FAIL CLOCK_REALTIME expected ETIMEDOUT got %d\n", rc_rt);
        return 1;
    }
    printf("[m3a_futex_timeout_test] step 1: pthread_cond_timedwait(CLOCK_REALTIME) -> ETIMEDOUT OK\n");

    /* 2. pthread_cond_timedwait with CLOCK_MONOTONIC */
    pthread_mutex_t mtx_mo = PTHREAD_MUTEX_INITIALIZER;
    pthread_condattr_t cattr;
    pthread_condattr_init(&cattr);
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    pthread_cond_t cv_mo;
    pthread_cond_init(&cv_mo, &cattr);
    pthread_condattr_destroy(&cattr);

    struct timespec ts_mo;
    clock_gettime(CLOCK_MONOTONIC, &ts_mo);
    add_ns(&ts_mo, 20000000L); /* +20ms */
    pthread_mutex_lock(&mtx_mo);
    int rc_mo = pthread_cond_timedwait(&cv_mo, &mtx_mo, &ts_mo);
    pthread_mutex_unlock(&mtx_mo);
    pthread_cond_destroy(&cv_mo);
    if (rc_mo != ETIMEDOUT) {
        fprintf(stderr, "[m3a_futex_timeout_test] FAIL CLOCK_MONOTONIC expected ETIMEDOUT got %d\n", rc_mo);
        return 2;
    }
    printf("[m3a_futex_timeout_test] step 2: pthread_cond_timedwait(CLOCK_MONOTONIC) -> ETIMEDOUT OK\n");

    /* 3. std::condition_variable::wait_for(16ms) timeout AND signaled wakeup */
    std::mutex cmtx;
    std::condition_variable ccv;
    bool ready = false;
    {
        std::unique_lock<std::mutex> lk(cmtx);
        auto status = ccv.wait_for(lk, std::chrono::milliseconds(16), [&]() { return ready; });
        if (status) {
            fprintf(stderr, "[m3a_futex_timeout_test] FAIL wait_for unexpectedly returned true\n");
            return 3;
        }
    }

    std::thread notifier([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        {
            std::lock_guard<std::mutex> lk(cmtx);
            ready = true;
        }
        ccv.notify_one();
    });
    {
        std::unique_lock<std::mutex> lk(cmtx);
        auto status = ccv.wait_for(lk, std::chrono::milliseconds(500), [&]() { return ready; });
        if (!status || !ready) {
            notifier.join();
            fprintf(stderr, "[m3a_futex_timeout_test] FAIL wait_for signaled wakeup failed\n");
            return 4;
        }
    }
    notifier.join();
    printf("[m3a_futex_timeout_test] step 3: std::condition_variable::wait_for(16ms) timeout + signal OK\n");

    /* 4. Direct FUTEX_WAIT_BITSET with CLOCK_REALTIME + EAGAIN mismatch check */
    volatile int word = 7;
    struct timespec past = { .tv_sec = 0, .tv_nsec = 0 };
    errno = 0;
    long r_mismatch = syscall(SYS_futex, &word, FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME,
                              99, &past, 0, FUTEX_BITSET_MATCH_ANY);
    if (r_mismatch != -1 || errno != EAGAIN) {
        fprintf(stderr, "[m3a_futex_timeout_test] FAIL mismatch expected EAGAIN got r=%ld errno=%d\n", r_mismatch, errno);
        return 5;
    }
    errno = 0;
    long r_tmo = syscall(SYS_futex, &word, FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME,
                         7, &past, 0, FUTEX_BITSET_MATCH_ANY);
    if (r_tmo != -1 || errno != ETIMEDOUT) {
        fprintf(stderr, "[m3a_futex_timeout_test] FAIL past abs expected ETIMEDOUT got r=%ld errno=%d\n", r_tmo, errno);
        return 6;
    }
    printf("[m3a_futex_timeout_test] step 4: direct FUTEX_WAIT_BITSET EAGAIN + ETIMEDOUT OK\n");

    printf("[m3a_futex_timeout_test] ALL_FUTEX_TIMEOUT_TESTS_PASSED\n");
    return 0;
}
