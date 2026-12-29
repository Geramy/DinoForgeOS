#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

static void *explicit_other_worker(void *arg) {
    int *out = (int *)arg;
    *out = 42;
    return out;
}

struct ctid_arg {
    volatile int ctid;
};

static void *ctid_exit_worker(void *arg) {
    struct ctid_arg *a = (struct ctid_arg *)arg;
    syscall(SYS_set_tid_address, &a->ctid);
    syscall(SYS_exit, 0);
    return NULL;
}

int main(void) {
    printf("[m3a_ctid_test] starting pthread_create PTHREAD_EXPLICIT_SCHED + set_tid_address tests\n");

    /* 1. PTHREAD_EXPLICIT_SCHED + SCHED_OTHER (prio 0) succeeds cleanly (NSPR PR_CreateThread path) */
    pthread_attr_t attr_ok;
    pthread_attr_init(&attr_ok);
    pthread_attr_setinheritsched(&attr_ok, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&attr_ok, SCHED_OTHER);
    struct sched_param sp_ok = { .sched_priority = 0 };
    pthread_attr_setschedparam(&attr_ok, &sp_ok);

    pthread_t th_ok;
    int val = 0;
    int rc = pthread_create(&th_ok, &attr_ok, explicit_other_worker, &val);
    pthread_attr_destroy(&attr_ok);
    if (rc != 0) {
        fprintf(stderr, "[m3a_ctid_test] FAIL PTHREAD_EXPLICIT_SCHED+SCHED_OTHER rc=%d\n", rc);
        return 1;
    }
    void *retp = NULL;
    pthread_join(th_ok, &retp);
    if (val != 42 || retp != &val) {
        fprintf(stderr, "[m3a_ctid_test] FAIL worker val=%d retp=%p\n", val, retp);
        return 2;
    }
    printf("[m3a_ctid_test] step 1: PTHREAD_EXPLICIT_SCHED+SCHED_OTHER succeeded cleanly OK\n");

    /* 2. PTHREAD_EXPLICIT_SCHED + SCHED_FIFO (unprivileged) rolls back via SYS_set_tid_address(&args->control)+SYS_exit without hanging */
    pthread_attr_t attr_rt;
    pthread_attr_init(&attr_rt);
    pthread_attr_setinheritsched(&attr_rt, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&attr_rt, SCHED_FIFO);
    struct sched_param sp_rt = { .sched_priority = 1 };
    pthread_attr_setschedparam(&attr_rt, &sp_rt);

    pthread_t th_rt;
    int dummy = 0;
    rc = pthread_create(&th_rt, &attr_rt, explicit_other_worker, &dummy);
    pthread_attr_destroy(&attr_rt);
    if (rc != EPERM || dummy != 0) {
        fprintf(stderr, "[m3a_ctid_test] FAIL PTHREAD_EXPLICIT_SCHED+SCHED_FIFO expected EPERM got rc=%d dummy=%d\n", rc, dummy);
        return 3;
    }
    printf("[m3a_ctid_test] step 2: PTHREAD_EXPLICIT_SCHED+SCHED_FIFO returned EPERM without deadlock OK\n");

    /* 3. Direct SYS_set_tid_address + SYS_exit clears ctid=0 and wakes futex waiter */
    struct ctid_arg ca = { .ctid = 3 };
    pthread_t th_ctid;
    rc = pthread_create(&th_ctid, NULL, ctid_exit_worker, &ca);
    if (rc != 0) {
        fprintf(stderr, "[m3a_ctid_test] FAIL create ctid_exit_worker rc=%d\n", rc);
        return 4;
    }
    while (__atomic_load_n(&ca.ctid, __ATOMIC_ACQUIRE) == 3) {
        syscall(SYS_futex, &ca.ctid, FUTEX_WAIT_PRIVATE, 3, NULL, 0, 0);
    }
    if (__atomic_load_n(&ca.ctid, __ATOMIC_ACQUIRE) != 0) {
        fprintf(stderr, "[m3a_ctid_test] FAIL ctid not cleared: %d\n", ca.ctid);
        return 5;
    }
    printf("[m3a_ctid_test] step 3: child SYS_set_tid_address + SYS_exit cleared ctid=0 and woke futex OK\n");

    printf("[m3a_ctid_test] ALL_CTID_SCHED_TESTS_PASSED\n");
    return 0;
}
