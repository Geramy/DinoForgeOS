#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, fmt, ...)                                                      \
	do {                                                                       \
		if (!(cond)) {                                                     \
			fprintf(stderr, "[m3a_epic7_test] FAIL (%s:%d): " fmt "\n",\
				__FILE__, __LINE__, ##__VA_ARGS__);                \
			return 1;                                                  \
		}                                                                  \
	} while (0)

int main(void)
{
	const char *p = "/tmp/m3a_epic7_key";
	unlink(p);

	mode_t old_um = umask(0077);
	int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0666);
	CHECK(fd >= 0, "open(O_CREAT) errno=%d", errno);
	CHECK(write(fd, "secret", 6) == 6, "write failed errno=%d", errno);

	struct stat st;
	CHECK(fstat(fd, &st) == 0, "fstat errno=%d", errno);
	CHECK((st.st_mode & 0777) == 0600, "umask+open st_mode=%#o expected 0600",
	      (unsigned)(st.st_mode & 0777));

	CHECK(fchmod(fd, 0640) == 0, "fchmod errno=%d", errno);
	CHECK(stat(p, &st) == 0, "stat errno=%d", errno);
	CHECK((st.st_mode & 0777) == 0640, "fchmod st_mode=%#o expected 0640",
	      (unsigned)(st.st_mode & 0777));
	close(fd);

	CHECK(chmod(p, 0600) == 0, "chmod errno=%d", errno);
	CHECK(stat(p, &st) == 0 && (st.st_mode & 0777) == 0600,
	      "chmod st_mode=%#o expected 0600", (unsigned)(st.st_mode & 0777));

	CHECK(fchmodat(AT_FDCWD, p, 0755, 0) == 0, "fchmodat errno=%d", errno);
	CHECK(stat(p, &st) == 0 && (st.st_mode & 0777) == 0755,
	      "fchmodat st_mode=%#o expected 0755", (unsigned)(st.st_mode & 0777));
	umask(old_um);
	unlink(p);

	/* AF_UNIX socketpair MSG_PEEK test */
	int sv[2] = { -1, -1 };
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair errno=%d", errno);
	CHECK(send(sv[0], "PEEKTEST", 8, 0) == 8, "send errno=%d", errno);
	char buf[16];
	memset(buf, 0, sizeof(buf));
	ssize_t r1 = recvfrom(sv[1], buf, 4, MSG_PEEK, NULL, NULL);
	CHECK(r1 == 4 && memcmp(buf, "PEEK", 4) == 0, "MSG_PEEK r1=%zd", r1);
	memset(buf, 0, sizeof(buf));
	ssize_t r2 = recv(sv[1], buf, sizeof(buf), 0);
	CHECK(r2 == 8 && memcmp(buf, "PEEKTEST", 8) == 0, "recv after peek r2=%zd", r2);
	close(sv[0]);
	close(sv[1]);

	/* UDP socket creation + AF_INET6 EAFNOSUPPORT verification */
	int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
	CHECK(u6 < 0 && errno == EAFNOSUPPORT, "AF_INET6 u6=%d errno=%d", u6, errno);

	int u4 = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(u4 >= 0, "AF_INET UDP socket errno=%d", errno);
	unsigned char ipopts[44];
	socklen_t optlen = sizeof(ipopts);
	CHECK(getsockopt(u4, IPPROTO_IP, IP_OPTIONS, ipopts, &optlen) == 0 && optlen == 0,
	      "getsockopt(IP_OPTIONS) optlen=%u expected 0", (unsigned)optlen);
	int stype = 0;
	optlen = sizeof(stype);
	CHECK(getsockopt(u4, SOL_SOCKET, SO_TYPE, &stype, &optlen) == 0 && optlen == 4 && stype == SOCK_DGRAM,
	      "getsockopt(SO_TYPE) stype=%d optlen=%u", stype, (unsigned)optlen);
	close(u4);

	/* getdents64 / readdir d_type verification */
	CHECK(mkdir("/tmp/m3a_dir_test", 0755) == 0 || errno == EEXIST, "mkdir");
	CHECK(mkdir("/tmp/m3a_dir_test/sub", 0755) == 0 || errno == EEXIST, "mkdir sub");
	int fdf = open("/tmp/m3a_dir_test/file.txt", O_CREAT | O_WRONLY | O_TRUNC, 0644);
	CHECK(fdf >= 0, "open file.txt");
	close(fdf);
	DIR *dp = opendir("/tmp/m3a_dir_test");
	CHECK(dp != NULL, "opendir errno=%d", errno);
	int saw_sub = 0, saw_file = 0;
	for (struct dirent *de = readdir(dp); de != NULL; de = readdir(dp)) {
		if (strcmp(de->d_name, "sub") == 0) {
			CHECK(de->d_type == DT_DIR, "sub d_type=%u expected DT_DIR(%u)",
			      de->d_type, DT_DIR);
			saw_sub = 1;
		} else if (strcmp(de->d_name, "file.txt") == 0) {
			CHECK(de->d_type == DT_REG, "file.txt d_type=%u expected DT_REG(%u)",
			      de->d_type, DT_REG);
			saw_file = 1;
		}
	}
	closedir(dp);
	CHECK(saw_sub && saw_file, "saw_sub=%d saw_file=%d", saw_sub, saw_file);
	unlink("/tmp/m3a_dir_test/file.txt");

	printf("[m3a_epic7_test] ALL_EPIC7_TESTS_PASSED\n");
	return 0;
}
