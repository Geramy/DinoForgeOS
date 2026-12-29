#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond, fmt, ...)                                                      \
	do {                                                                       \
		if (!(cond)) {                                                     \
			fprintf(stderr, "[m3a_uid_wait_test] FAIL (%s:%d): " fmt "\n", \
				__FILE__, __LINE__, ##__VA_ARGS__);                \
			return 1;                                                  \
		}                                                                  \
	} while (0)

int main(void)
{
	/* 1. chmod(0600) + stat() mode check */
	const char *kpath = "/tmp/m3a_sshd_key_test";
	unlink(kpath);
	int fd = open(kpath, O_CREAT | O_RDWR | O_TRUNC, 0644);
	CHECK(fd >= 0, "open kpath errno=%d", errno);
	CHECK(fchmod(fd, 0600) == 0, "fchmod(0600) errno=%d", errno);
	struct stat st;
	CHECK(stat(kpath, &st) == 0, "stat kpath errno=%d", errno);
	CHECK((st.st_mode & 0777) == 0600, "mode=0%o expected 0600", (unsigned)(st.st_mode & 0777));
	close(fd);
	unlink(kpath);

	/* 2. waitpid WNOHANG when no child exists returns -1 / ECHILD */
	int wstatus = 0;
	errno = 0;
	pid_t wr = waitpid(-1, &wstatus, WNOHANG);
	CHECK(wr == -1 && errno == ECHILD, "waitpid WNOHANG empty rc=%d errno=%d", (int)wr, errno);

	/* 3. Temporary privilege drop + restore, then permanent drop + EPERM check */
	CHECK(getuid() == 0 && geteuid() == 0 && getgid() == 0 && getegid() == 0,
	      "initial root ids");
	gid_t sup_gids[2] = { 1000, 1001 };
	CHECK(setgroups(2, sup_gids) == 0, "setgroups errno=%d", errno);
	gid_t got_gids[4] = { 0 };
	CHECK(getgroups(4, got_gids) == 2 && got_gids[0] == 1000 && got_gids[1] == 1001,
	      "getgroups mismatch");

	CHECK(seteuid(1000) == 0 && geteuid() == 1000 && getuid() == 0, "seteuid(1000)");
	errno = 0;
	CHECK(setgroups(0, NULL) == -1 && errno == EPERM, "unpriv setgroups errno=%d", errno);
	errno = 0;
	CHECK(setresuid(0, 2000, 0) == -1 && errno == EPERM, "unpriv setresuid(2000)");
	CHECK(seteuid(0) == 0 && geteuid() == 0, "restore seteuid(0)");

	CHECK(setresgid(1000, 1000, 1000) == 0 && getgid() == 1000 && getegid() == 1000,
	      "drop gid");
	CHECK(setuid(1000) == 0 && getuid() == 1000 && geteuid() == 1000, "permanent drop uid");

	uid_t r = 0, e = 0, s = 0;
	CHECK(getresuid(&r, &e, &s) == 0 && r == 1000 && e == 1000 && s == 1000, "getresuid");
	errno = 0;
	CHECK(setuid(0) == -1 && errno == EPERM, "re-escalate setuid(0) errno=%d", errno);
	errno = 0;
	CHECK(seteuid(0) == -1 && errno == EPERM, "re-escalate seteuid(0) errno=%d", errno);
	errno = 0;
	CHECK(setgid(0) == -1 && errno == EPERM, "re-escalate setgid(0) errno=%d", errno);

	printf("E2E_PASS [m3a_uid_wait_test] ALL_UID_WAIT_TESTS_PASSED\n");
	return 0;
}
