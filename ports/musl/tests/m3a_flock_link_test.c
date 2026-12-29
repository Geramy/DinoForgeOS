#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    const char *p_orig = "/tmp/m3a_link_src.txt";
    const char *p_link = "/tmp/m3a_link_dst.txt";
    const char *p_linkat = "/tmp/m3a_linkat_dst.txt";
    unlink(p_orig);
    unlink(p_link);
    unlink(p_linkat);

    /* 1. Atomic O_CREAT | O_EXCL */
    int fd1 = open(p_orig, O_CREAT | O_EXCL | O_RDWR, 0644);
    if (fd1 < 0) return 1;
    errno = 0;
    int fd_dup = open(p_orig, O_CREAT | O_EXCL | O_RDWR, 0644);
    if (fd_dup >= 0 || errno != EEXIST) return 2;
    if (write(fd1, "git-lock-ok\n", 12) != 12) return 3;

    /* 2. flock() + fcntl(F_SETLK / F_GETLK) */
    if (flock(fd1, LOCK_EX | LOCK_NB) != 0) return 4;
    int fd2 = open(p_orig, O_RDWR, 0);
    if (fd2 < 0) return 5;
    errno = 0;
    if (flock(fd2, LOCK_EX | LOCK_NB) == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) return 6;
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 0 };
    if (fcntl(fd2, F_GETLK, &fl) != 0 || fl.l_type != F_WRLCK) return 7;
    if (flock(fd1, LOCK_UN) != 0) return 8;
    struct flock fl2 = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 0 };
    if (fcntl(fd2, F_SETLK, &fl2) != 0) return 9;
    fl2.l_type = F_UNLCK;
    if (fcntl(fd2, F_SETLK, &fl2) != 0) return 10;
    close(fd2);
    close(fd1);

    /* 3. POSIX link() + linkat() */
    if (link(p_orig, p_link) != 0) return 11;
    if (linkat(AT_FDCWD, p_orig, AT_FDCWD, p_linkat, 0) != 0) return 12;

    struct stat s1, s2, s3;
    if (stat(p_orig, &s1) != 0 || stat(p_link, &s2) != 0 || stat(p_linkat, &s3) != 0) return 13;
    if (s1.st_size != 12 || s2.st_size != 12 || s3.st_size != 12) return 14;

    unlink(p_orig);
    unlink(p_link);
    unlink(p_linkat);
    printf("[m3a_flock_link_test] ALL_FLOCK_LINK_TESTS_PASSED\n");
    return 0;
}
