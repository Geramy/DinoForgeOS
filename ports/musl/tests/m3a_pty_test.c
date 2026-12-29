#define _XOPEN_SOURCE 600
#define _DEFAULT_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

extern char **environ;

#define CHECK(cond, fmt, ...)                                                      \
	do {                                                                       \
		if (!(cond)) {                                                     \
			fprintf(stderr, "[m3a_pty_test] FAIL (%s:%d): " fmt "\n",  \
				__FILE__, __LINE__, ##__VA_ARGS__);                \
			return 1;                                                  \
		}                                                                  \
	} while (0)

static int run_child(void)
{
	CHECK(isatty(0) == 1, "child stdin isatty=%d errno=%d", isatty(0), errno);
	CHECK(isatty(1) == 1, "child stdout isatty=%d errno=%d", isatty(1), errno);

	struct termios tio;
	memset(&tio, 0, sizeof(tio));
	CHECK(tcgetattr(0, &tio) == 0, "child tcgetattr(0) errno=%d", errno);

	struct winsize ws;
	memset(&ws, 0, sizeof(ws));
	CHECK(ioctl(1, TIOCGWINSZ, &ws) == 0, "child TIOCGWINSZ errno=%d", errno);
	CHECK(ws.ws_row == 30 && ws.ws_col == 100,
	      "child winsize=%ux%u expected 30x100", ws.ws_row, ws.ws_col);

	char line[64];
	memset(line, 0, sizeof(line));
	size_t got = 0;
	while (got + 1 < sizeof(line)) {
		ssize_t r = read(0, line + got, 1);
		if (r <= 0)
			break;
		got += (size_t)r;
		if (line[got - 1] == '\n')
			break;
	}
	line[got] = '\0';
	CHECK(strncmp(line, "PING", 4) == 0, "child read='%s' expected PING", line);

	char reply[64];
	int n = snprintf(reply, sizeof(reply), "PONG:%ux%u\n", ws.ws_row, ws.ws_col);
	CHECK(write(1, reply, (size_t)n) == n, "child write failed errno=%d", errno);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "--child") == 0)
		return run_child();

	/* 1. posix_openpt + locked/unlocked /dev/pts/<N> + fstat/stat + termios + TIOCSWINSZ */
	int m = posix_openpt(O_RDWR | O_NOCTTY);
	CHECK(m >= 0, "posix_openpt failed errno=%d", errno);
	CHECK(isatty(m) == 1, "master isatty=%d errno=%d", isatty(m), errno);

	struct stat st;
	CHECK(fstat(m, &st) == 0 && S_ISCHR(st.st_mode),
	      "fstat(master) mode=%#o errno=%d", st.st_mode, errno);
	CHECK(stat("/dev/ptmx", &st) == 0 && S_ISCHR(st.st_mode),
	      "stat(/dev/ptmx) mode=%#o errno=%d", st.st_mode, errno);

	const char *sname = ptsname(m);
	CHECK(sname != NULL && strncmp(sname, "/dev/pts/", 9) == 0,
	      "ptsname=%s errno=%d", sname ? sname : "(null)", errno);
	CHECK(stat(sname, &st) == 0 && S_ISCHR(st.st_mode),
	      "stat(%s) mode=%#o errno=%d", sname, st.st_mode, errno);

	errno = 0;
	int locked_s = open(sname, O_RDWR | O_NOCTTY);
	CHECK(locked_s < 0 && (errno == EPERM || errno == EACCES),
	      "locked slave open unexpectedly returned fd=%d errno=%d", locked_s, errno);

	CHECK(grantpt(m) == 0, "grantpt errno=%d", errno);
	CHECK(unlockpt(m) == 0, "unlockpt errno=%d", errno);

	int s = open(sname, O_RDWR | O_NOCTTY);
	CHECK(s >= 0, "unlocked slave open(%s) failed errno=%d", sname, errno);
	CHECK(isatty(s) == 1, "slave isatty=%d errno=%d", isatty(s), errno);

	struct termios tio;
	CHECK(tcgetattr(s, &tio) == 0, "tcgetattr(slave) errno=%d", errno);
	struct winsize ws = { .ws_row = 42, .ws_col = 132, .ws_xpixel = 0, .ws_ypixel = 0 };
	CHECK(ioctl(s, TIOCSWINSZ, &ws) == 0, "TIOCSWINSZ errno=%d", errno);
	memset(&ws, 0, sizeof(ws));
	CHECK(ioctl(m, TIOCGWINSZ, &ws) == 0 && ws.ws_row == 42 && ws.ws_col == 132,
	      "master TIOCGWINSZ=%ux%u expected 42x132", ws.ws_row, ws.ws_col);

	/* Test raw mode data transfer master <-> slave + poll(POLLIN) */
	struct termios raw = tio;
	cfmakeraw(&raw);
	CHECK(tcsetattr(s, TCSANOW, &raw) == 0, "tcsetattr(raw) errno=%d", errno);

	const char *msg1 = "hello-pty";
	CHECK(write(m, msg1, strlen(msg1)) == (ssize_t)strlen(msg1), "master write errno=%d", errno);
	struct pollfd pfd = { .fd = s, .events = POLLIN, .revents = 0 };
	CHECK(poll(&pfd, 1, 500) == 1 && (pfd.revents & POLLIN),
	      "poll(slave POLLIN) revents=%d errno=%d", pfd.revents, errno);

	char buf[64];
	memset(buf, 0, sizeof(buf));
	ssize_t rn = read(s, buf, sizeof(buf));
	CHECK(rn == (ssize_t)strlen(msg1) && memcmp(buf, msg1, (size_t)rn) == 0,
	      "slave read rn=%zd buf='%s'", rn, buf);

	const char *msg2 = "reply-pty";
	CHECK(write(s, msg2, strlen(msg2)) == (ssize_t)strlen(msg2), "slave write errno=%d", errno);
	pfd.fd = m;
	pfd.events = POLLIN;
	pfd.revents = 0;
	CHECK(poll(&pfd, 1, 500) == 1 && (pfd.revents & POLLIN),
	      "poll(master POLLIN) revents=%d errno=%d", pfd.revents, errno);
	memset(buf, 0, sizeof(buf));
	rn = read(m, buf, sizeof(buf));
	CHECK(rn == (ssize_t)strlen(msg2) && memcmp(buf, msg2, (size_t)rn) == 0,
	      "master read rn=%zd buf='%s'", rn, buf);

	close(s);
	close(m);

	/* 2. openpty + posix_spawn stdio inheritance (DF_STDIO_KIND_PTY = 10) */
	struct winsize init_ws = { .ws_row = 30, .ws_col = 100 };
	char pty_name[32];
	memset(pty_name, 0, sizeof(pty_name));
	CHECK(openpty(&m, &s, pty_name, NULL, &init_ws) == 0, "openpty errno=%d", errno);
	CHECK(strncmp(pty_name, "/dev/pts/", 9) == 0, "openpty name='%s'", pty_name);

	struct termios child_raw;
	CHECK(tcgetattr(s, &child_raw) == 0, "tcgetattr(openpty s) errno=%d", errno);
	cfmakeraw(&child_raw);
	CHECK(tcsetattr(s, TCSANOW, &child_raw) == 0, "tcsetattr(openpty s) errno=%d", errno);

	posix_spawn_file_actions_t fa;
	CHECK(posix_spawn_file_actions_init(&fa) == 0, "fa_init");
	CHECK(posix_spawn_file_actions_adddup2(&fa, s, 0) == 0, "dup2 0");
	CHECK(posix_spawn_file_actions_adddup2(&fa, s, 1) == 0, "dup2 1");
	CHECK(posix_spawn_file_actions_adddup2(&fa, s, 2) == 0, "dup2 2");

	const char *prog = argv[0] ? argv[0] : "/bin/m3a_pty_test";
	char *cargv[] = { (char *)prog, (char *)"--child", NULL };
	pid_t pid = -1;
	int sp = posix_spawn(&pid, prog, &fa, NULL, cargv, environ);
	posix_spawn_file_actions_destroy(&fa);
	CHECK(sp == 0 && pid > 0, "posix_spawn sp=%d pid=%d", sp, pid);

	close(s);

	CHECK(write(m, "PING\n", 5) == 5, "master write PING errno=%d", errno);

	char cbuf[64];
	memset(cbuf, 0, sizeof(cbuf));
	size_t cgot = 0;
	while (cgot + 1 < sizeof(cbuf)) {
		pfd.fd = m;
		pfd.events = POLLIN;
		pfd.revents = 0;
		int pr = poll(&pfd, 1, 1000);
		CHECK(pr == 1, "poll child reply pr=%d revents=%d errno=%d", pr, pfd.revents, errno);
		ssize_t r = read(m, cbuf + cgot, sizeof(cbuf) - 1 - cgot);
		if (r <= 0)
			break;
		cgot += (size_t)r;
		if (strchr(cbuf, '\n') != NULL)
			break;
	}
	CHECK(strncmp(cbuf, "PONG:30x100", 11) == 0, "parent got='%s'", cbuf);

	int status = 0;
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "child status=%#x errno=%d", status, errno);

	close(m);
	printf("[m3a_pty_test] ALL_PTY_TESTS_PASSED\n");
	return 0;
}
