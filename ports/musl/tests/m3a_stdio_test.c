#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int run_child_pipe(void) {
    if (isatty(0) != 0 || isatty(1) != 0) {
        fprintf(stderr, "[m3a_stdio_child] FAIL: expected pipe stdin/stdout isatty==0\n");
        return 10;
    }
    struct stat st;
    if (fstat(1, &st) != 0 || !S_ISFIFO(st.st_mode)) {
        fprintf(stderr, "[m3a_stdio_child] FAIL: fstat(1) not FIFO (mode=%o errno=%d)\n",
                (unsigned)st.st_mode, errno);
        return 11;
    }

    const char *hello = "CHILD_STDOUT_PIPE_DATA\n";
    ssize_t wn = write(1, hello, strlen(hello));
    if (wn != (ssize_t)strlen(hello)) {
        fprintf(stderr, "[m3a_stdio_child] FAIL write(1) wn=%zd errno=%d\n", wn, errno);
        return 12;
    }

    char inbuf[128];
    size_t total = 0;
    while (total < sizeof(inbuf) - 1) {
        ssize_t n = read(0, inbuf + total, sizeof(inbuf) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            return 13;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    inbuf[total] = '\0';

    char outbuf[160];
    int olen = snprintf(outbuf, sizeof(outbuf), "ECHO:%s", inbuf);
    if (olen <= 0 || write(1, outbuf, (size_t)olen) != olen)
        return 14;
    return 0;
}

static int run_child_devnull(void) {
    if (isatty(0) != 0 || isatty(1) != 0 || isatty(2) != 0)
        return 20;
    char buf[16];
    ssize_t r = read(0, buf, sizeof(buf));
    if (r != 0)
        return 21;
    const char *msg = "SHOULD_BE_DISCARDED\n";
    if (write(1, msg, strlen(msg)) != (ssize_t)strlen(msg))
        return 22;
    if (write(2, msg, strlen(msg)) != (ssize_t)strlen(msg))
        return 23;
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--child-pipe") == 0)
        return run_child_pipe();
    if (argc >= 2 && strcmp(argv[1], "--child-devnull") == 0)
        return run_child_devnull();

    printf("[m3a_stdio_test] starting directory st_ino + stdio inheritance tests\n");

    /* 1. Directory st_ino uniqueness */
    struct stat s_root, s_lib, s_lib2, s_bin;
    if (stat("/", &s_root) != 0 || stat("/lib", &s_lib) != 0 ||
        stat("/lib/", &s_lib2) != 0 || stat("/bin", &s_bin) != 0) {
        fprintf(stderr, "[m3a_stdio_test] FAIL stat dir errno=%d\n", errno);
        return 1;
    }
    if (!S_ISDIR(s_root.st_mode) || !S_ISDIR(s_lib.st_mode) || !S_ISDIR(s_bin.st_mode)) {
        fprintf(stderr, "[m3a_stdio_test] FAIL not S_ISDIR\n");
        return 2;
    }
    if (s_root.st_ino <= 1 || s_lib.st_ino <= 1 || s_bin.st_ino <= 1 ||
        s_root.st_ino == s_lib.st_ino || s_lib.st_ino == s_bin.st_ino ||
        s_root.st_ino == s_bin.st_ino || s_lib.st_ino != s_lib2.st_ino) {
        fprintf(stderr,
                "[m3a_stdio_test] FAIL dir st_ino: /=0x%llx /lib=0x%llx /lib/=0x%llx /bin=0x%llx\n",
                (unsigned long long)s_root.st_ino,
                (unsigned long long)s_lib.st_ino,
                (unsigned long long)s_lib2.st_ino,
                (unsigned long long)s_bin.st_ino);
        return 3;
    }
    printf("[m3a_stdio_test] step 1: dir st_ino unique (/=0x%llx /lib=0x%llx /bin=0x%llx) OK\n",
           (unsigned long long)s_root.st_ino,
           (unsigned long long)s_lib.st_ino,
           (unsigned long long)s_bin.st_ino);

    /* 2. Pipe redirection across posix_spawn */
    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    if (pipe(in_pipe) != 0 || pipe(out_pipe) != 0) {
        fprintf(stderr, "[m3a_stdio_test] FAIL pipe errno=%d\n", errno);
        return 4;
    }

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, in_pipe[0], 0);
    posix_spawn_file_actions_adddup2(&fa, out_pipe[1], 1);
    posix_spawn_file_actions_addclose(&fa, in_pipe[1]);
    posix_spawn_file_actions_addclose(&fa, out_pipe[0]);

    char *child_argv[] = { (char *)"/bin/m3a_stdio_test", (char *)"--child-pipe", NULL };
    pid_t pid = -1;
    int rc = posix_spawn(&pid, "/bin/m3a_stdio_test", &fa, NULL, child_argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0 || pid <= 0) {
        fprintf(stderr, "[m3a_stdio_test] FAIL posix_spawn pipe rc=%d\n", rc);
        return 5;
    }

    close(in_pipe[0]);
    close(out_pipe[1]);

    const char *msg = "PARENT_TO_CHILD\n";
    if (write(in_pipe[1], msg, strlen(msg)) != (ssize_t)strlen(msg)) {
        fprintf(stderr, "[m3a_stdio_test] FAIL write to child stdin pipe\n");
        return 6;
    }
    close(in_pipe[1]);

    char cap[256];
    size_t got = 0;
    while (got < sizeof(cap) - 1) {
        ssize_t n = read(out_pipe[0], cap + got, sizeof(cap) - 1 - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    cap[got] = '\0';
    close(out_pipe[0]);

    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "[m3a_stdio_test] FAIL waitpid child-pipe st=%d (cap='%s')\n", st, cap);
        return 7;
    }
    if (!strstr(cap, "CHILD_STDOUT_PIPE_DATA") || !strstr(cap, "ECHO:PARENT_TO_CHILD")) {
        fprintf(stderr, "[m3a_stdio_test] FAIL pipe capture mismatch: '%s'\n", cap);
        return 8;
    }
    printf("[m3a_stdio_test] step 2: posix_spawn stdin/stdout pipe capture OK\n");

    /* 3. /dev/null open + close redirection */
    posix_spawn_file_actions_t fa2;
    posix_spawn_file_actions_init(&fa2);
    posix_spawn_file_actions_addopen(&fa2, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&fa2, 1, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addclose(&fa2, 2);

    char *child2_argv[] = { (char *)"/bin/m3a_stdio_test", (char *)"--child-devnull", NULL };
    pid_t pid2 = -1;
    rc = posix_spawn(&pid2, "/bin/m3a_stdio_test", &fa2, NULL, child2_argv, environ);
    posix_spawn_file_actions_destroy(&fa2);
    if (rc != 0 || pid2 <= 0) {
        fprintf(stderr, "[m3a_stdio_test] FAIL posix_spawn devnull rc=%d\n", rc);
        return 9;
    }
    int st2 = 0;
    if (waitpid(pid2, &st2, 0) != pid2 || !WIFEXITED(st2) || WEXITSTATUS(st2) != 0) {
        fprintf(stderr, "[m3a_stdio_test] FAIL waitpid child-devnull st=%d\n", st2);
        return 10;
    }
    printf("[m3a_stdio_test] step 3: posix_spawn /dev/null & close redirection OK\n");

    printf("[m3a_stdio_test] ALL_STDIO_DIR_TESTS_PASSED\n");
    return 0;
}
