#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atomic>
#include <string>
#include <thread>
#include <vector>

static int g_c_ctor_count = 0;
static int g_cpp_ctor_count = 0;
static long g_ctor_pagesize = 0;

__attribute__((constructor)) static void c_ctor_hook(void) {
    g_c_ctor_count++;
    g_ctor_pagesize = sysconf(_SC_PAGESIZE);
}

struct GlobalCppInit {
    std::string tag;
    std::vector<int> values;
    GlobalCppInit() : tag("dinoforge-global-ctor"), values{1, 2, 3, 4} {
        g_cpp_ctor_count++;
        (void)getenv("PATH");
    }
};

static GlobalCppInit g_cpp_init;

int main(void) {
    printf("[m3a_posix_fix_test] starting verification\n");

    // 1. Global C++ and __attribute__((constructor)) run exactly once
    if (g_c_ctor_count != 1 || g_cpp_ctor_count != 1 || g_ctor_pagesize <= 0 ||
        g_cpp_init.tag != "dinoforge-global-ctor" || g_cpp_init.values.size() != 4) {
        fprintf(stderr,
                "[m3a_posix_fix_test] FAIL ctors: c=%d cpp=%d pagesz=%ld tag=%s\n",
                g_c_ctor_count, g_cpp_ctor_count, g_ctor_pagesize,
                g_cpp_init.tag.c_str());
        return 1;
    }
    printf("[m3a_posix_fix_test] step 1: ctors c=%d cpp=%d pagesz=%ld OK\n",
           g_c_ctor_count, g_cpp_ctor_count, g_ctor_pagesize);

    // 2. isatty(): console = 1, regular file = 0 (ENOTTY), pipe = 0 (ENOTTY), -1 = 0 (EBADF)
    int t0 = isatty(0);
    int t1 = isatty(1);
    if (t0 != 1 || t1 != 1) {
        fprintf(stderr, "[m3a_posix_fix_test] FAIL isatty(0)=%d isatty(1)=%d\n", t0, t1);
        return 2;
    }

    int ffd = open("/tmp/m3a_tty_probe.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (ffd < 0) {
        fprintf(stderr, "[m3a_posix_fix_test] FAIL open probe file errno=%d\n", errno);
        return 3;
    }
    errno = 0;
    int tf = isatty(ffd);
    int err_f = errno;
    close(ffd);
    unlink("/tmp/m3a_tty_probe.txt");
    if (tf != 0 || err_f != ENOTTY) {
        fprintf(stderr, "[m3a_posix_fix_test] FAIL isatty(file)=%d errno=%d\n", tf, err_f);
        return 4;
    }

    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) {
        fprintf(stderr, "[m3a_posix_fix_test] FAIL pipe errno=%d\n", errno);
        return 5;
    }
    errno = 0;
    int tp = isatty(pfd[0]);
    int err_p = errno;
    close(pfd[0]);
    close(pfd[1]);
    if (tp != 0 || err_p != ENOTTY) {
        fprintf(stderr, "[m3a_posix_fix_test] FAIL isatty(pipe)=%d errno=%d\n", tp, err_p);
        return 6;
    }

    errno = 0;
    int tbad = isatty(-1);
    int err_bad = errno;
    if (tbad != 0 || err_bad != EBADF) {
        fprintf(stderr, "[m3a_posix_fix_test] FAIL isatty(-1)=%d errno=%d\n", tbad, err_bad);
        return 7;
    }
    printf("[m3a_posix_fix_test] step 2: isatty(0/1)=1, isatty(file/pipe)=0(ENOTTY) OK\n");

    // 3. pthread_getattr_np on main thread stack
    pthread_attr_t main_attr;
    int rc_main = pthread_getattr_np(pthread_self(), &main_attr);
    void *main_stack_addr = nullptr;
    size_t main_stack_size = 0;
    int rc_get = pthread_attr_getstack(&main_attr, &main_stack_addr, &main_stack_size);
    pthread_attr_destroy(&main_attr);
    if (rc_main != 0 || rc_get != 0 || main_stack_addr == nullptr || main_stack_size == 0) {
        fprintf(stderr,
                "[m3a_posix_fix_test] FAIL main pthread_getattr_np rc=%d get=%d addr=%p sz=%zu\n",
                rc_main, rc_get, main_stack_addr, main_stack_size);
        return 8;
    }
    printf("[m3a_posix_fix_test] step 3: main pthread_getattr_np addr=%p size=%zu OK\n",
           main_stack_addr, main_stack_size);

    // 4. pthread_getattr_np on child thread stack
    std::atomic<int> child_ok{0};
    void *child_addr = nullptr;
    size_t child_size = 0;
    std::thread th([&]() {
        pthread_attr_t cattr;
        int rc1 = pthread_getattr_np(pthread_self(), &cattr);
        int rc2 = pthread_attr_getstack(&cattr, &child_addr, &child_size);
        pthread_attr_destroy(&cattr);
        if (rc1 == 0 && rc2 == 0 && child_addr != nullptr && child_size > 0) {
            child_ok.store(1);
        }
    });
    th.join();
    if (child_ok.load() != 1) {
        fprintf(stderr, "[m3a_posix_fix_test] FAIL child pthread_getattr_np\n");
        return 9;
    }
    printf("[m3a_posix_fix_test] step 4: child pthread_getattr_np addr=%p size=%zu OK\n",
           child_addr, child_size);

    printf("[m3a_posix_fix_test] ALL_FIX_TESTS_PASSED\n");
    return 0;
}
