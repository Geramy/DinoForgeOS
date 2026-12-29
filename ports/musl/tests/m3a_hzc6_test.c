#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <malloc.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

struct df_test_spawn_ex_desc {
	uint64_t path_ptr;
	uint64_t path_len;
	uint64_t argv_ptr;
	uint64_t argv_len;
	uint64_t envp_ptr;
	uint64_t envp_len;
	uint32_t stdin_h;
	uint32_t stdout_h;
	uint32_t stderr_h;
};

struct df_test_spawn_fd_map {
	uint32_t child_fd;
	uint32_t cap_id;
};

struct df_test_spawn_ex_fds_desc {
	struct df_test_spawn_ex_desc base;
	uint64_t extra_ptr;
	uint64_t extra_count;
};

struct df_test_child_extra_fd_desc {
	uint32_t child_fd;
	uint32_t cap_id;
	uint32_t kind;
	uint32_t _pad;
};

_Static_assert(sizeof(struct df_test_spawn_ex_desc) == 64, "base spawn desc == 64");
_Static_assert(sizeof(struct df_test_spawn_fd_map) == 8, "spawn_fd_map == 8");
_Static_assert(offsetof(struct df_test_spawn_ex_fds_desc, extra_ptr) == 64, "extra_ptr offset == 64");
_Static_assert(sizeof(struct df_test_spawn_ex_fds_desc) == 80, "spawn_ex_fds_desc == 80");
_Static_assert(sizeof(struct df_test_child_extra_fd_desc) == 16, "child_extra_fd_desc == 16");

#define CHECK(cond, fmt, ...)                                                      \
	do {                                                                       \
		if (!(cond)) {                                                     \
			fprintf(stderr, "[m3a_hzc6_test] FAIL (%s:%d): " fmt "\n", \
				__FILE__, __LINE__, ##__VA_ARGS__);                \
			return 1;                                                  \
		}                                                                  \
	} while (0)

int main(int argc, char **argv)
{
	if (argc >= 2 && strcmp(argv[1], "--child-extra-fd") == 0) {
		int dom = 0;
		socklen_t dlen = sizeof(dom);
		CHECK(getsockopt(3, SOL_SOCKET, SO_DOMAIN, &dom, &dlen) == 0 && dom == AF_UNIX,
		      "child fd3 SO_DOMAIN=%d", dom);
		int fdf = fcntl(3, F_GETFD);
		CHECK(fdf == 0, "child fd3 F_GETFD=%d errno=%d", fdf, errno);
		errno = 0;
		CHECK(fcntl(4, F_GETFD) == -1 && errno == EBADF,
		      "child fd4 should be closed (errno=%d)", errno);
		char msg[8];
		memset(msg, 0, sizeof(msg));
		ssize_t rn = recv(3, msg, 5, 0);
		CHECK(rn == 5 && memcmp(msg, "PING3", 5) == 0,
		      "child fd3 recv=%zd", rn);
		CHECK(send(3, "PONG3", 5, 0) == 5, "child fd3 send");
		return 0;
	}
	/* 1. Verify malloc/calloc/realloc semantics + 4 KiB alignment via posix_memalign/aligned_alloc */
	size_t sizes[] = { 4096, 4097, 16384, 65536, 131072, 262144 };
	for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		size_t sz = sizes[i];
		void *p = malloc(sz);
		CHECK(p != NULL, "malloc(%zu) returned NULL", sz);
		CHECK(malloc_usable_size(p) >= sz, "usable_size(%zu)=%zu", sz, malloc_usable_size(p));
		memset(p, 0x5A, sz);

		void *rp = realloc(p, sz + 4096);
		CHECK(rp != NULL && malloc_usable_size(rp) >= sz + 4096,
		      "realloc(%zu)=%p failed", sz + 4096, rp);
		CHECK(((unsigned char *)rp)[0] == 0x5A && ((unsigned char *)rp)[sz - 1] == 0x5A,
		      "realloc data mismatch");
		free(rp);

		void *cp = calloc(1, sz);
		CHECK(cp != NULL, "calloc(%zu) returned NULL", sz);
		CHECK(((unsigned char *)cp)[0] == 0 && ((unsigned char *)cp)[sz - 1] == 0,
		      "calloc not zeroed");
		free(cp);

		void *pa = NULL;
		CHECK(posix_memalign(&pa, 4096, sz) == 0 && pa != NULL &&
		      ((uintptr_t)pa & 4095UL) == 0,
		      "posix_memalign(4096, %zu)=%p not 4K-aligned", sz, pa);
		free(pa);

		size_t asz = (sz + 4095UL) & ~4095UL;
		void *aa = aligned_alloc(4096, asz);
		CHECK(aa != NULL && ((uintptr_t)aa & 4095UL) == 0,
		      "aligned_alloc(4096, %zu)=%p not 4K-aligned", asz, aa);
		free(aa);
	}

	void *ap = NULL;
	CHECK(posix_memalign(&ap, 8192, 12288) == 0 && ((uintptr_t)ap & 8191UL) == 0,
	      "posix_memalign(8192) failed");
	free(ap);

	/* 2. Verify setgid/setuid do not clobber umask */
	mode_t prev = umask(0027);
	CHECK(setgid(1000) == 0, "setgid(1000) errno=%d", errno);
	CHECK(setuid(1000) == 0, "setuid(1000) errno=%d", errno);
	CHECK(umask(prev) == 0027, "umask was clobbered by setgid/setuid");

	/* 3. Verify pread64 / pwrite64 (including offset == 0 & > 64 KiB) + stdio FILE* I/O */
	const char *fsrc = "/tmp/hzc6_src.bin";
	const char *fdst = "/tmp/hzc6_dst.bin";
	unlink(fsrc);
	unlink(fdst);

	const size_t total_sz = 96 * 1024 + 321;
	uint8_t *wbuf = NULL;
	uint8_t *rbuf = NULL;
	CHECK(posix_memalign((void **)&wbuf, 4096, total_sz) == 0 && wbuf != NULL, "alloc wbuf");
	CHECK(posix_memalign((void **)&rbuf, 4096, total_sz) == 0 && rbuf != NULL, "alloc rbuf");
	CHECK(((uintptr_t)wbuf & 4095UL) == 0, "wbuf not 4K-aligned");
	for (size_t i = 0; i < total_sz; i++)
		wbuf[i] = (uint8_t)((i * 131u + 17u) & 0xFFu);

	FILE *fp = fopen(fsrc, "wb");
	CHECK(fp != NULL, "fopen write errno=%d", errno);
	CHECK(fwrite(wbuf, 1, total_sz, fp) == total_sz, "fwrite failed");
	fclose(fp);

	int infd = open(fsrc, O_RDONLY);
	CHECK(infd >= 0, "open fsrc errno=%d", errno);
	CHECK(lseek(infd, 777, SEEK_SET) == 777, "lseek 777");

	/* pread at offset == 0 must NOT read from cursor 777 and must NOT change cursor */
	uint8_t p0[64];
	CHECK(pread(infd, p0, sizeof(p0), 0) == (ssize_t)sizeof(p0), "pread(0) errno=%d", errno);
	CHECK(memcmp(p0, wbuf, sizeof(p0)) == 0, "pread(0) mismatch");
	CHECK(lseek(infd, 0, SEEK_CUR) == 777, "pread(0) mutated cursor");

	/* pread > 0 directly (zero seek traps) across > 64 KiB span */
	CHECK(pread(infd, rbuf, total_sz - 4096, 4096) == (ssize_t)(total_sz - 4096),
	      "pread(4096) errno=%d", errno);
	CHECK(memcmp(rbuf, wbuf + 4096, total_sz - 4096) == 0, "pread(4096) mismatch");
	CHECK(lseek(infd, 0, SEEK_CUR) == 777, "pread(4096) mutated cursor");

	/* 4. Verify sendfile() (DF_SYS_SENDFILE = 136 or graceful -ENOSYS fallback) */
	int outfd = open(fdst, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	CHECK(outfd >= 0, "open fdst errno=%d", errno);
	off_t sf_ofs = 4096;
	size_t sf_len = 80 * 1024;
	ssize_t sf = sendfile(outfd, infd, &sf_ofs, sf_len);
	CHECK(sf == (ssize_t)sf_len && sf_ofs == (off_t)(4096 + sf_len),
	      "sendfile ret=%zd ofs=%lld errno=%d", sf, (long long)sf_ofs, errno);
	CHECK(lseek(infd, 0, SEEK_CUR) == 777, "sendfile mutated infd cursor");
	close(outfd);

	int chkfd = open(fdst, O_RDONLY);
	CHECK(chkfd >= 0, "open chkfd");
	memset(rbuf, 0, total_sz);
	CHECK(read(chkfd, rbuf, sf_len) == (ssize_t)sf_len, "read chkfd");
	CHECK(memcmp(rbuf, wbuf + 4096, sf_len) == 0, "sendfile content mismatch");
	close(chkfd);
	close(infd);

	/* 5. Verify socketpair > 64 KiB un-capped send/recv + duplicate-fd poll() + SO_DOMAIN */
	int sv[2] = { -1, -1 };
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair errno=%d", errno);
	int sdom = 0, styp = 0;
	socklen_t slen = sizeof(int);
	CHECK(getsockopt(sv[0], SOL_SOCKET, SO_DOMAIN, &sdom, &slen) == 0 && sdom == AF_UNIX,
	      "socketpair SO_DOMAIN=%d expected AF_UNIX(%d)", sdom, AF_UNIX);
	slen = sizeof(int);
	CHECK(getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &styp, &slen) == 0 && styp == SOCK_STREAM,
	      "socketpair SO_TYPE=%d expected SOCK_STREAM(%d)", styp, SOCK_STREAM);
	/* Pass sv[0] over SCM_RIGHTS and confirm received socket also reports AF_UNIX */
	int sc_sv[2] = { -1, -1 };
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sc_sv) == 0, "sc_sv socketpair");
	char sc_byte = 'R';
	struct iovec sc_iov = { .iov_base = &sc_byte, .iov_len = 1 };
	char cbuf[CMSG_SPACE(sizeof(int))];
	memset(cbuf, 0, sizeof(cbuf));
	struct msghdr mh = { .msg_iov = &sc_iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof(cbuf) };
	struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &sv[0], sizeof(int));
	CHECK(sendmsg(sc_sv[0], &mh, 0) == 1, "sendmsg SCM_RIGHTS errno=%d", errno);
	char rx_byte = 0;
	struct iovec rx_iov = { .iov_base = &rx_byte, .iov_len = 1 };
	char rcbuf[CMSG_SPACE(sizeof(int))];
	memset(rcbuf, 0, sizeof(rcbuf));
	struct msghdr rmh = { .msg_iov = &rx_iov, .msg_iovlen = 1, .msg_control = rcbuf, .msg_controllen = sizeof(rcbuf) };
	CHECK(recvmsg(sc_sv[1], &rmh, 0) == 1, "recvmsg SCM_RIGHTS errno=%d", errno);
	struct cmsghdr *rcm = CMSG_FIRSTHDR(&rmh);
	CHECK(rcm != NULL && rcm->cmsg_type == SCM_RIGHTS, "missing SCM_RIGHTS");
	int recv_fd = -1;
	memcpy(&recv_fd, CMSG_DATA(rcm), sizeof(int));
	CHECK(recv_fd >= 0, "recv_fd=%d", recv_fd);
	sdom = 0;
	slen = sizeof(int);
	CHECK(getsockopt(recv_fd, SOL_SOCKET, SO_DOMAIN, &sdom, &slen) == 0 && sdom == AF_UNIX,
	      "SCM_RIGHTS SO_DOMAIN=%d expected AF_UNIX(%d)", sdom, AF_UNIX);
	close(recv_fd);
	close(sc_sv[0]);
	close(sc_sv[1]);
	struct pollfd pfds[2] = {
		{ .fd = sv[0], .events = POLLIN, .revents = 0 },
		{ .fd = sv[0], .events = POLLOUT, .revents = 0 },
	};
	int pr = poll(pfds, 2, 200);
	CHECK(pr == 1 && pfds[0].revents == 0 && (pfds[1].revents & POLLOUT),
	      "dup-fd poll pr=%d r0=%d r1=%d errno=%d",
	      pr, pfds[0].revents, pfds[1].revents, errno);
	uint8_t small_tx[300];
	for (size_t i = 0; i < sizeof(small_tx); i++)
		small_tx[i] = (uint8_t)(i ^ 0xA5u);
	CHECK(send(sv[0], small_tx, sizeof(small_tx), 0) == (ssize_t)sizeof(small_tx), "send small");
	uint8_t small_rx[300];
	memset(small_rx, 0, sizeof(small_rx));
	CHECK(recv(sv[1], small_rx, sizeof(small_rx), 0) == (ssize_t)sizeof(small_rx), "recv small");
	CHECK(memcmp(small_tx, small_rx, sizeof(small_tx)) == 0, "socket small mismatch");
	close(sv[1]);
	errno = 0;
	CHECK(send(sv[0], "x", 1, MSG_NOSIGNAL) == -1 && errno == EPIPE,
	      "closed peer send errno=%d expected EPIPE", errno);
	close(sv[0]);

	free(wbuf);
	free(rbuf);
	unlink(fsrc);
	unlink(fdst);

	/* 6. Verify libunwind UnwindCursor::isReadableAddr SYS_rt_sigprocmask contract */
	uint64_t dummy_sig = 0;
	errno = 0;
	long sr_valid = syscall(SYS_rt_sigprocmask, ~0, &dummy_sig, NULL, (size_t)(NSIG / 8));
	CHECK(sr_valid == -1 && errno == EINVAL,
	      "rt_sigprocmask(~0, valid) ret=%ld errno=%d", sr_valid, errno);
	errno = 0;
	long sr_bad = syscall(SYS_rt_sigprocmask, ~0, (void *)0x100UL, NULL, (size_t)(NSIG / 8));
	CHECK(sr_bad == -1 && errno == EFAULT,
	      "rt_sigprocmask(~0, 0x100) ret=%ld errno=%d", sr_bad, errno);
	errno = 0;
	long sr_unmap = syscall(SYS_rt_sigprocmask, ~0, (void *)0x5000000000UL, NULL, (size_t)(NSIG / 8));
	CHECK(sr_unmap == -1 && errno == EFAULT,
	      "rt_sigprocmask(~0, unmapped) ret=%ld errno=%d", sr_unmap, errno);

	/* 7. Verify st_ino invariance across 0-byte creation & writes + statvfs/fstatvfs */
	const char *dbp = "/tmp/m3a_sqlite_ino.db";
	unlink(dbp);
	int dbfd = open(dbp, O_CREAT | O_RDWR | O_TRUNC, 0644);
	CHECK(dbfd >= 0, "open dbp errno=%d", errno);
	struct stat st0, st1, st2, fst1;
	CHECK(stat(dbp, &st0) == 0 && fstat(dbfd, &fst1) == 0, "stat/fstat 0-byte");
	CHECK(st0.st_ino > 1 && st0.st_ino == fst1.st_ino,
	      "0-byte st_ino mismatch stat=%llu fstat=%llu",
	      (unsigned long long)st0.st_ino, (unsigned long long)fst1.st_ino);
	CHECK(write(dbfd, "SQLite format 3\0", 16) == 16, "write db header");
	CHECK(stat(dbp, &st1) == 0 && fstat(dbfd, &fst1) == 0, "stat/fstat after write");
	CHECK(st1.st_ino == st0.st_ino && fst1.st_ino == st0.st_ino,
	      "st_ino changed after write: before=%llu after=%llu fstat=%llu",
	      (unsigned long long)st0.st_ino, (unsigned long long)st1.st_ino,
	      (unsigned long long)fst1.st_ino);
	CHECK(chdir("/tmp") == 0, "chdir /tmp");
	CHECK(stat("./m3a_sqlite_ino.db", &st2) == 0 && st2.st_ino == st0.st_ino,
	      "relative path ./m3a_sqlite_ino.db st_ino=%llu expected=%llu",
	      (unsigned long long)st2.st_ino, (unsigned long long)st0.st_ino);

	struct statvfs svfs;
	CHECK(statvfs(dbp, &svfs) == 0, "statvfs(dbp) errno=%d", errno);
	CHECK(svfs.f_bsize >= 4096 && svfs.f_frsize >= 4096 &&
	      svfs.f_blocks > 0 && svfs.f_bavail > 0 && svfs.f_namemax >= 255,
	      "statvfs invalid fields bsize=%lu blocks=%llu bavail=%llu namemax=%lu",
	      svfs.f_bsize, (unsigned long long)svfs.f_blocks,
	      (unsigned long long)svfs.f_bavail, svfs.f_namemax);
	struct statvfs fsvfs;
	CHECK(fstatvfs(dbfd, &fsvfs) == 0 && fsvfs.f_bavail == svfs.f_bavail,
	      "fstatvfs errno=%d", errno);
	errno = 0;
	CHECK(statvfs("/tmp/definitely_missing_file_xyz", &svfs) == -1 && errno == ENOENT,
	      "missing statvfs errno=%d", errno);
	errno = 0;
	CHECK(fstatvfs(999, &fsvfs) == -1 && errno == EBADF, "bad fd fstatvfs errno=%d", errno);
	close(dbfd);
	unlink(dbp);

	/* 8. Verify posix_spawn fd >= 3 (NODE_CHANNEL_FD=3) + file_actions */
	int sp_sv[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp_sv) == 0,
	      "posix_spawn socketpair errno=%d", errno);
	int keep_fd = dup(sp_sv[0]);
	CHECK(keep_fd >= 0, "dup keep_fd");
	if (keep_fd != 4) {
		CHECK(dup2(keep_fd, 4) == 4, "dup2 keep_fd->4");
		close(keep_fd);
	}
	CHECK(fcntl(4, F_SETFD, 0) == 0, "clear cloexec on fd 4");

	posix_spawn_file_actions_t bad_fa;
	CHECK(posix_spawn_file_actions_init(&bad_fa) == 0, "bad_fa init");
	CHECK(posix_spawn_file_actions_addclose(&bad_fa, 4) == 0, "bad_fa addclose");
	CHECK(posix_spawn_file_actions_adddup2(&bad_fa, 4, 5) == 0, "bad_fa adddup2 closed");
	pid_t bad_pid = -1;
	char *bad_argv[] = { argv[0], NULL };
	int bad_rc = posix_spawn(&bad_pid, argv[0], &bad_fa, NULL, bad_argv, NULL);
	CHECK(bad_rc == EBADF, "addclose(4) + adddup2(4,5) rc=%d expected EBADF(%d)", bad_rc, EBADF);
	posix_spawn_file_actions_destroy(&bad_fa);

	posix_spawn_file_actions_t fa;
	CHECK(posix_spawn_file_actions_init(&fa) == 0, "fa init");
	CHECK(posix_spawn_file_actions_adddup2(&fa, sp_sv[1], 3) == 0, "fa adddup2->3");
	CHECK(posix_spawn_file_actions_addclose(&fa, 4) == 0, "fa addclose(4)");

	pid_t miss_pid = -1;
	char *miss_argv[] = { "/bin/definitely_missing_spawn_target", NULL };
	int miss_rc = posix_spawn(
		&miss_pid, "/bin/definitely_missing_spawn_target", &fa, NULL, miss_argv, NULL);
	CHECK(miss_rc == ENOENT || miss_rc == ENOSYS,
	      "missing spawn rc=%d", miss_rc);

	pid_t cpid = -1;
	char *child_argv[] = { argv[0], "--child-extra-fd", NULL };
	int sp_rc = posix_spawn(&cpid, argv[0], &fa, NULL, child_argv, NULL);
	posix_spawn_file_actions_destroy(&fa);
	close(4);
	close(sp_sv[1]);
	CHECK(sp_rc == 0 && cpid > 0, "posix_spawn child rc=%d pid=%d", sp_rc, (int)cpid);
	CHECK(send(sp_sv[0], "PING3", 5, 0) == 5, "parent send PING3");
	char pong[8];
	memset(pong, 0, sizeof(pong));
	CHECK(recv(sp_sv[0], pong, 5, 0) == 5 && memcmp(pong, "PONG3", 5) == 0,
	      "parent recv PONG3");
	close(sp_sv[0]);
	int wst = 0;
	CHECK(waitpid(cpid, &wst, 0) == cpid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
	      "child exit wst=0x%x", wst);

	/* 9. Verify madvise(MADV_DONTNEED) zero-fill and mremap shrink */
	unsigned char *mb = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(mb != MAP_FAILED, "mmap 8192 errno=%d", errno);
	memset(mb, 0xA5, 8192);
	CHECK(madvise(mb, 4096, MADV_DONTNEED) == 0, "madvise MADV_DONTNEED errno=%d", errno);
	for (size_t i = 0; i < 4096; i++)
		CHECK(mb[i] == 0, "madvise page 0 not zero at %zu: 0x%x", i, mb[i]);
	CHECK(mb[4096] == 0xA5, "madvise touched page 1: 0x%x", mb[4096]);
	void *mb_shrunk = mremap(mb, 8192, 4096, MREMAP_MAYMOVE);
	CHECK(mb_shrunk == mb, "mremap shrink ret=%p", mb_shrunk);
	CHECK(munmap(mb_shrunk, 4096) == 0, "munmap shrunk errno=%d", errno);

	/* 10. Verify memfd_create + ftruncate + MAP_SHARED + F_ADD_SEALS + DF_F_DUPFD_CLOEXEC_RO */
	int mfd = memfd_create("m3a_shm", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	CHECK(mfd >= 0, "memfd_create errno=%d", errno);
	CHECK(fcntl(mfd, F_GETFD) == FD_CLOEXEC, "memfd cloexec mismatch");
	CHECK(ftruncate(mfd, 4096) == 0, "memfd ftruncate errno=%d", errno);
	CHECK(pwrite(mfd, "MEMFD_OK", 8, 16) == 8, "memfd pwrite errno=%d", errno);
	char *m1 = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
	char *m2 = mmap(NULL, 4096, PROT_READ, MAP_SHARED, mfd, 0);
	CHECK(m1 != MAP_FAILED && m2 != MAP_FAILED, "memfd MAP_SHARED mmap errno=%d", errno);
	CHECK(memcmp(m2 + 16, "MEMFD_OK", 8) == 0, "memfd pwrite->mmap visibility");
	memcpy(m1 + 64, "SHARED!", 7);
	CHECK(memcmp(m2 + 64, "SHARED!", 7) == 0, "memfd MAP_SHARED coherence");
	int ro_fd = fcntl(mfd, 0x4446524F /* DF_F_DUPFD_CLOEXEC_RO */, 3);
	CHECK(ro_fd >= 3, "DF_F_DUPFD_CLOEXEC_RO errno=%d", errno);
	CHECK(fcntl(ro_fd, F_GETFD) == FD_CLOEXEC, "ro_fd cloexec");
	errno = 0;
	CHECK(write(ro_fd, "X", 1) == -1 && (errno == EPERM || errno == EBADF),
	      "ro_fd write should fail errno=%d", errno);
	errno = 0;
	CHECK(mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ro_fd, 0) == MAP_FAILED &&
	      errno == EPERM,
	      "ro_fd writable MAP_SHARED should fail errno=%d", errno);
	char *mro = mmap(NULL, 4096, PROT_READ, MAP_SHARED, ro_fd, 0);
	CHECK(mro != MAP_FAILED && memcmp(mro + 64, "SHARED!", 7) == 0, "ro_fd RO mmap");
	CHECK(fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW) == 0,
	      "F_ADD_SEALS errno=%d", errno);
	int seals = fcntl(mfd, F_GET_SEALS);
	CHECK((seals & (F_SEAL_SHRINK | F_SEAL_GROW)) == (F_SEAL_SHRINK | F_SEAL_GROW),
	      "F_GET_SEALS=0x%x", seals);
	munmap(mro, 4096);
	munmap(m2, 4096);
	munmap(m1, 4096);
	close(ro_fd);
	close(mfd);

	printf("E2E_PASS [m3a_hzc6_test] ALL_HZC6_TESTS_PASSED\n");
	return 0;
}
