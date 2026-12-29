#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#include <math.h>
#include <regex.h>
#include <dlfcn.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/random.h>
#include <sys/utsname.h>

_Static_assert(sizeof(struct epoll_event) == 16, "struct epoll_event must be uniform 16 bytes");
_Static_assert(offsetof(struct epoll_event, events) == 0, "epoll_event.events offset");
_Static_assert(offsetof(struct epoll_event, data) == 8, "epoll_event.data offset");

extern int liba_ctor_order_ok(void);
extern int liba_compute(int x);
extern int liba_tls_probe(int delta);
extern const char *libb_banner(void);

static int g_main_ctor_ran = 0;
__thread int g_main_tls = 77;

/* >10 MiB .rodata section to verify demand-paged ELF PT_LOAD without eager kernel read */
#ifdef DF_SMALL_RODATA
#define BIG_RODATA_SIZE (64u * 1024u)
const uint8_t g_big_rodata[BIG_RODATA_SIZE] = {
    [0] = 0x5A,
    [16384u] = 0x33,
    [32768u] = 0xA5,
    [BIG_RODATA_SIZE - 1u] = 0x3C,
};
#else
#define BIG_RODATA_SIZE (12u * 1024u * 1024u)
const uint8_t g_big_rodata[BIG_RODATA_SIZE] = {
    [0] = 0x5A,
    [1048576u] = 0x33,
    [10485760u] = 0xA5,
    [BIG_RODATA_SIZE - 1u] = 0x3C,
};
#endif

__attribute__((noinline))
static uint8_t read_rodata_byte(const uint8_t *p, size_t idx) {
    __asm__ volatile("" : "+r"(p));
    return p[idx];
}

__attribute__((constructor))
static void main_ctor(void) {
    g_main_ctor_ran = 1;
}

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[dyn_suite] FAIL (%s:%d): %s (errno=%d)\n", __FILE__, __LINE__, msg, errno); \
        return 1; \
    } \
} while (0)

struct thr_arg {
    int id;
    int delta;
    int out_tls;
    int out_libb_tls;
    pthread_mutex_t *mtx;
    pthread_cond_t *cv;
    int *shared_count;
};

static void *worker_fn(void *p) {
    struct thr_arg *a = (struct thr_arg *)p;
    printf("[dyn_suite]   worker %d started\n", a->id);
    g_main_tls += a->delta;
    a->out_tls = g_main_tls;
    a->out_libb_tls = liba_tls_probe(a->delta);

    pthread_mutex_lock(a->mtx);
    (*a->shared_count)++;
    if (*a->shared_count == 2)
        pthread_cond_signal(a->cv);
    pthread_mutex_unlock(a->mtx);
    printf("[dyn_suite]   worker %d exiting\n", a->id);
    return (void *)(intptr_t)(a->id * 10 + 1);
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    printf("[dyn_suite] starting musl v1.2.5 + /lib/ld-dino.so live suite...\n");

    /* 1. Multi-DSO init_array ordering + symbols + TLS */
    printf("[dyn_suite] step 1: DSO symbols + TLS\n");
    CHECK(liba_ctor_order_ok() == 1, "libb -> liba ctor order");
    CHECK(g_main_ctor_ran == 1, "main ctor executed");
    CHECK(liba_compute(10) == 37, "main -> liba.so -> libb.so call");
    CHECK(strcmp(libb_banner(), "DinoForgeOS-libb") == 0, "libb string symbol");
    CHECK(g_main_tls == 77, "main initial TLS value");
    CHECK(liba_tls_probe(9) == 50, "DSO TLS bump");

    /* 2. >10 MiB .rodata demand paging */
    printf("[dyn_suite] step 2: >10MiB .rodata demand paging\n");
    CHECK(read_rodata_byte(g_big_rodata, 0) == 0x5A, "big_rodata[0]");
#ifdef DF_SMALL_RODATA
    CHECK(read_rodata_byte(g_big_rodata, 16384u) == 0x33, "big_rodata[16K]");
    CHECK(read_rodata_byte(g_big_rodata, 32768u) == 0xA5, "big_rodata[32K]");
#else
    CHECK(read_rodata_byte(g_big_rodata, 1048576u) == 0x33, "big_rodata[1M]");
    CHECK(read_rodata_byte(g_big_rodata, 10485760u) == 0xA5, "big_rodata[10M]");
#endif
    CHECK(read_rodata_byte(g_big_rodata, BIG_RODATA_SIZE - 1u) == 0x3C, "big_rodata[end]");

    /* 3. malloc / calloc / realloc (>256 KiB mremap) / free */
    printf("[dyn_suite] step 3: malloc/realloc\n");
    uint8_t *buf = malloc(4096);
    CHECK(buf != NULL, "malloc 4K");
    memset(buf, 0xAB, 4096);
    buf = realloc(buf, 512 * 1024);
    CHECK(buf != NULL, "realloc 512K");
    CHECK(buf[0] == 0xAB && buf[4095] == 0xAB, "realloc preserved payload");
    free(buf);

    /* 4. pthread_create / mutex / cond / join / TLS isolation */
    printf("[dyn_suite] step 4: pthread_create/mutex/cond/join\n");
    pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    int shared_count = 0;
    struct thr_arg ta[2] = {
        { .id = 1, .delta = 100, .mtx = &mtx, .cv = &cv, .shared_count = &shared_count },
        { .id = 2, .delta = 200, .mtx = &mtx, .cv = &cv, .shared_count = &shared_count },
    };
    pthread_t th[2];
    CHECK(pthread_create(&th[0], NULL, worker_fn, &ta[0]) == 0, "pthread_create 0");
    printf("[dyn_suite]   created th[0]\n");
    CHECK(pthread_create(&th[1], NULL, worker_fn, &ta[1]) == 0, "pthread_create 1");
    printf("[dyn_suite]   created th[1]\n");

    pthread_mutex_lock(&mtx);
    while (shared_count < 2)
        pthread_cond_wait(&cv, &mtx);
    pthread_mutex_unlock(&mtx);
    printf("[dyn_suite]   cond_wait done\n");

    printf("[dyn_suite]   joining th[0]...\n");
    void *res0 = NULL, *res1 = NULL;
    CHECK(pthread_join(th[0], &res0) == 0 && (intptr_t)res0 == 11, "pthread_join 0");
    printf("[dyn_suite]   joined th[0]\n");
    printf("[dyn_suite]   joining th[1]...\n");
    CHECK(pthread_join(th[1], &res1) == 0 && (intptr_t)res1 == 21, "pthread_join 1");
    printf("[dyn_suite]   joined th[1]\n");
    CHECK(ta[0].out_tls == 177 && ta[1].out_tls == 277 && g_main_tls == 77, "per-thread main TLS isolation");
    CHECK(ta[0].out_libb_tls == 141 && ta[1].out_libb_tls == 241, "per-thread DSO TLS isolation");

    /* 5. dlopen / dlsym / dladdr / dlerror / dlclose + RTLD_LOCAL ctor execution */
    printf("[dyn_suite] step 5: dlopen/dlsym/dladdr/dlclose\n");
    void *h = dlopen("/lib/libplug.so", RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        const char *err = dlerror();
        fprintf(stderr, "[dyn_suite] dlopen error: %s\n", err ? err : "(null)");
    }
    CHECK(h != NULL, "dlopen /lib/libplug.so");
    typedef int (*plug_fn_t)(int);
    plug_fn_t pfn = (plug_fn_t)dlsym(h, "plug_secret_op");
    CHECK(pfn != NULL, "dlsym plug_secret_op");
    CHECK(pfn(21) == 142, "plug_secret_op ctor+call (100 + 42)");
    CHECK(dlsym(RTLD_DEFAULT, "plug_secret_op") == NULL, "RTLD_LOCAL hidden from global RTLD_DEFAULT");
    Dl_info dli;
    memset(&dli, 0, sizeof(dli));
    CHECK(dladdr((void *)pfn, &dli) != 0 && dli.dli_saddr != NULL, "dladdr plug_secret_op");
    CHECK(dlclose(h) == 0, "dlclose libplug.so");
    void *bad_h = dlopen("/lib/nonexistent_lib.so", RTLD_NOW);
    CHECK(bad_h == NULL && dlerror() != NULL, "dlopen failure sets dlerror");

    /* 6. epoll + eventfd + AF_UNIX socketpair + SCM_RIGHTS */
    printf("[dyn_suite] step 6: epoll + eventfd + SCM_RIGHTS\n");
    int efd = eventfd(1, EFD_SEMAPHORE | EFD_NONBLOCK);
    CHECK(efd >= 0, "eventfd");
    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0, "epoll_create1");
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = 0xCAFEBABE12345678ULL;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, efd, &ev) == 0, "epoll_ctl ADD eventfd");
    struct epoll_event out_ev[4];
    int nev = epoll_wait(ep, out_ev, 4, 100);
    CHECK(nev == 1 && (out_ev[0].events & EPOLLIN) && out_ev[0].data.u64 == 0xCAFEBABE12345678ULL,
          "epoll_wait returned uniform 16B event");

    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0, "socketpair AF_UNIX");
    int pfd[2];
    CHECK(pipe2(pfd, O_CLOEXEC) == 0, "pipe2");
    CHECK(write(pfd[1], "DINO", 4) == 4, "write pipe");

    char msg_data[4] = {'S', 'C', 'M', '!'};
    struct iovec iov_tx = { .iov_base = msg_data, .iov_len = sizeof(msg_data) };
    char cbuf_tx[CMSG_SPACE(sizeof(int))];
    memset(cbuf_tx, 0, sizeof(cbuf_tx));
    struct msghdr m_tx = {
        .msg_iov = &iov_tx,
        .msg_iovlen = 1,
        .msg_control = cbuf_tx,
        .msg_controllen = sizeof(cbuf_tx),
    };
    struct cmsghdr *cm_tx = CMSG_FIRSTHDR(&m_tx);
    cm_tx->cmsg_level = SOL_SOCKET;
    cm_tx->cmsg_type = SCM_RIGHTS;
    cm_tx->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm_tx), &pfd[0], sizeof(int));
    CHECK(sendmsg(sp[0], &m_tx, 0) == 4, "sendmsg SCM_RIGHTS");

    char rx_data[8] = {0};
    struct iovec iov_rx = { .iov_base = rx_data, .iov_len = sizeof(rx_data) };
    char cbuf_rx[CMSG_SPACE(sizeof(int))];
    memset(cbuf_rx, 0, sizeof(cbuf_rx));
    struct msghdr m_rx = {
        .msg_iov = &iov_rx,
        .msg_iovlen = 1,
        .msg_control = cbuf_rx,
        .msg_controllen = sizeof(cbuf_rx),
    };
    CHECK(recvmsg(sp[1], &m_rx, 0) == 4 && memcmp(rx_data, "SCM!", 4) == 0, "recvmsg payload");
    struct cmsghdr *cm_rx = CMSG_FIRSTHDR(&m_rx);
    CHECK(cm_rx && cm_rx->cmsg_level == SOL_SOCKET && cm_rx->cmsg_type == SCM_RIGHTS, "recvmsg SCM_RIGHTS cmsg");
    int recv_fd = -1;
    memcpy(&recv_fd, CMSG_DATA(cm_rx), sizeof(int));
    CHECK(recv_fd >= 0 && recv_fd != pfd[0], "recvmsg allocated new fd");
    char pipe_rx[8] = {0};
    CHECK(read(recv_fd, pipe_rx, 4) == 4 && memcmp(pipe_rx, "DINO", 4) == 0, "read via SCM_RIGHTS fd");
    close(recv_fd);
    close(pfd[0]);
    close(pfd[1]);
    close(sp[0]);
    close(sp[1]);
    close(ep);
    close(efd);

    /* 7. regex + math + getrandom + uname */
    printf("[dyn_suite] step 7: regex + math + getrandom\n");
    regex_t re;
    CHECK(regcomp(&re, "^Dino([A-Za-z]+)OS-[0-9]+$", REG_EXTENDED) == 0, "regcomp");
    regmatch_t pm[2];
    CHECK(regexec(&re, "DinoForgeOS-125", 2, pm, 0) == 0, "regexec match");
    CHECK(regexec(&re, "NotDino", 0, NULL, 0) == REG_NOMATCH, "regexec nomatch");
    regfree(&re);

    double mval = sqrt(144.0) + cos(0.0) * 3.0;
    CHECK(fabs(mval - 15.0) < 1e-9, "math sqrt+cos");

    uint64_t rnd[2] = {0, 0};
    CHECK(getrandom(rnd, sizeof(rnd), 0) == (ssize_t)sizeof(rnd), "getrandom");
    struct utsname un;
    CHECK(uname(&un) == 0 && strcmp(un.sysname, "DinoForgeOS") == 0, "uname");

    /* 8. Filesystem open/write/pread/stat/opendir/readdir/unlink */
    printf("[dyn_suite] step 8: fs open/pread/opendir/unlink\n");
    (void)mkdir("/tmp", 0755);
    int fd = open("/tmp/musl_test.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0, "open /tmp/musl_test.txt");
    CHECK(write(fd, "HelloMusl!", 10) == 10, "write file");
    char fbuf[16] = {0};
    CHECK(pread(fd, fbuf, 4, 5) == 4 && memcmp(fbuf, "Musl", 4) == 0, "pread offset 5");
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 10 && S_ISREG(st.st_mode), "fstat size=10");
    close(fd);
    DIR *dp = opendir("/tmp");
    CHECK(dp != NULL, "opendir /tmp");
    int saw_file = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, "musl_test.txt") == 0) saw_file = 1;
    }
    closedir(dp);
    CHECK(saw_file == 1, "readdir saw musl_test.txt");
    CHECK(unlink("/tmp/musl_test.txt") == 0, "unlink");

    /* 9. posix_spawn + waitpid -> DF_SYS_TASK_SPAWN_EX */
    printf("[dyn_suite] step 9: posix_spawn + waitpid\n");
    pid_t cpid = -1;
    char *c_argv[] = { "/bin/dyn_child", "spawn-arg-ok", NULL };
    char *c_envp[] = { "DF_SPAWN_KEY=musl_v125", NULL };
    CHECK(posix_spawn(&cpid, "/bin/dyn_child", NULL, NULL, c_argv, c_envp) == 0 && cpid > 0,
          "posix_spawn /bin/dyn_child");
    int wstatus = 0;
    CHECK(waitpid(cpid, &wstatus, 0) == cpid && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 42,
          "waitpid exit code 42");

    printf("[dyn_suite] ALL_TESTS_PASSED\n");
    return 0;
}
