#define _GNU_SOURCE
#include <spawn.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <stdint.h>
#include "fdop.h"

#define DF_MAX_SPAWN_EXTRA_FDS 64

extern size_t __dinoforge_collect_inheritable_fds(int out_fds[], size_t max_fds);
extern int __dinoforge_fd_exists(int fd);
extern long __dinoforge_spawn_ex_fds(
	const char *path,
	const char *argv_buf,
	size_t argv_len,
	const char *envp_buf,
	size_t envp_len,
	int stdio_fds[3],
	const int *extra_child_fds,
	const int *extra_parent_fds,
	size_t extra_count);

extern char **__environ;

static ssize_t spawn_find_extra(const int extra_child[], size_t n_extra, int fd)
{
	for (size_t i = 0; i < n_extra; i++) {
		if (extra_child[i] == fd)
			return (ssize_t)i;
	}
	return -1;
}

static int spawn_is_closed_extra(const int closed_extra[], size_t n_closed, int fd)
{
	for (size_t i = 0; i < n_closed; i++) {
		if (closed_extra[i] == fd)
			return 1;
	}
	return 0;
}

static void spawn_mark_closed_extra(int closed_extra[], size_t *n_closed, int fd)
{
	if (spawn_is_closed_extra(closed_extra, *n_closed, fd))
		return;
	if (*n_closed < DF_MAX_SPAWN_EXTRA_FDS)
		closed_extra[(*n_closed)++] = fd;
}

static void spawn_unmark_closed_extra(int closed_extra[], size_t *n_closed, int fd)
{
	for (size_t i = 0; i < *n_closed; i++) {
		if (closed_extra[i] == fd) {
			for (size_t j = i + 1; j < *n_closed; j++)
				closed_extra[j - 1] = closed_extra[j];
			(*n_closed)--;
			return;
		}
	}
}

static int spawn_map_lookup(
	const int stdio_fds[3],
	const int extra_child[],
	const int extra_parent[],
	size_t n_extra,
	const int closed_extra[],
	size_t n_closed,
	int srcfd)
{
	if (srcfd < 0)
		return -1;
	if (srcfd < 3)
		return stdio_fds[srcfd];
	ssize_t idx = spawn_find_extra(extra_child, n_extra, srcfd);
	if (idx >= 0)
		return extra_parent[idx];
	if (spawn_is_closed_extra(closed_extra, n_closed, srcfd))
		return -1;
	if (__dinoforge_fd_exists(srcfd))
		return srcfd;
	return -1;
}

static int spawn_map_set(
	int stdio_fds[3],
	int extra_child[],
	int extra_parent[],
	size_t *n_extra,
	int closed_extra[],
	size_t *n_closed,
	int child_fd,
	int parent_fd)
{
	if (child_fd < 0)
		return EBADF;
	if (child_fd < 3) {
		stdio_fds[child_fd] = (parent_fd < 0) ? -1 : parent_fd;
		return 0;
	}
	ssize_t idx = spawn_find_extra(extra_child, *n_extra, child_fd);
	if (parent_fd < 0) {
		if (idx >= 0) {
			for (size_t j = (size_t)idx + 1; j < *n_extra; j++) {
				extra_child[j - 1] = extra_child[j];
				extra_parent[j - 1] = extra_parent[j];
			}
			(*n_extra)--;
		}
		spawn_mark_closed_extra(closed_extra, n_closed, child_fd);
		return 0;
	}
	spawn_unmark_closed_extra(closed_extra, n_closed, child_fd);
	if (idx >= 0) {
		extra_parent[idx] = parent_fd;
		return 0;
	}
	if (*n_extra >= DF_MAX_SPAWN_EXTRA_FDS)
		return EMFILE;
	extra_child[*n_extra] = child_fd;
	extra_parent[*n_extra] = parent_fd;
	(*n_extra)++;
	return 0;
}

int posix_spawn(pid_t *restrict res, const char *restrict path,
	const posix_spawn_file_actions_t *fa,
	const posix_spawnattr_t *restrict attr,
	char *const argv[restrict], char *const envp[restrict])
{
	(void)attr;
	if (!path || !*path)
		return EINVAL;

	int stdio_fds[3] = { 0, 1, 2 };
	int extra_child[DF_MAX_SPAWN_EXTRA_FDS];
	int extra_parent[DF_MAX_SPAWN_EXTRA_FDS];
	size_t n_extra = __dinoforge_collect_inheritable_fds(extra_child, DF_MAX_SPAWN_EXTRA_FDS);
	for (size_t i = 0; i < n_extra; i++)
		extra_parent[i] = extra_child[i];

	int closed_extra[DF_MAX_SPAWN_EXTRA_FDS];
	size_t n_closed_extra = 0;
	int temp_fds[DF_MAX_SPAWN_EXTRA_FDS];
	int n_temp = 0;

	if (fa && fa->__actions) {
		struct fdop *op;
		for (op = fa->__actions; op->next; op = op->next);
		for (; op; op = op->prev) {
			switch (op->cmd) {
			case FDOP_CLOSE:
				if (op->fd < 0) {
					for (int i = 0; i < n_temp; i++) close(temp_fds[i]);
					return EBADF;
				}
				spawn_map_set(
					stdio_fds, extra_child, extra_parent, &n_extra,
					closed_extra, &n_closed_extra, op->fd, -1);
				break;
			case FDOP_DUP2: {
				int src_p = spawn_map_lookup(
					stdio_fds, extra_child, extra_parent, n_extra,
					closed_extra, n_closed_extra, op->srcfd);
				if (src_p < 0) {
					for (int i = 0; i < n_temp; i++) close(temp_fds[i]);
					return EBADF;
				}
				int err = spawn_map_set(
					stdio_fds, extra_child, extra_parent, &n_extra,
					closed_extra, &n_closed_extra, op->fd, src_p);
				if (err != 0) {
					for (int i = 0; i < n_temp; i++) close(temp_fds[i]);
					return err;
				}
				break;
			}
			case FDOP_OPEN: {
				int fd = open(op->path, op->oflag | O_CLOEXEC, op->mode);
				if (fd < 0) {
					int err = errno;
					for (int i = 0; i < n_temp; i++) close(temp_fds[i]);
					return err;
				}
				if (n_temp < DF_MAX_SPAWN_EXTRA_FDS)
					temp_fds[n_temp++] = fd;
				int err = spawn_map_set(
					stdio_fds, extra_child, extra_parent, &n_extra,
					closed_extra, &n_closed_extra, op->fd, fd);
				if (err != 0) {
					for (int i = 0; i < n_temp; i++) close(temp_fds[i]);
					return err;
				}
				break;
			}
			default:
				break;
			}
		}
	}

	char argv_buf[4096];
	size_t argv_len = 0;
	if (argv) {
		for (int i = 0; argv[i]; i++) {
			size_t sl = strlen(argv[i]);
			if (argv_len + sl + 1 <= sizeof(argv_buf)) {
				memcpy(argv_buf + argv_len, argv[i], sl);
				argv_buf[argv_len + sl] = '\0';
				argv_len += sl + 1;
			}
		}
	}
	if (argv_len == 0) {
		size_t pl = strlen(path);
		if (pl + 1 <= sizeof(argv_buf)) {
			memcpy(argv_buf, path, pl);
			argv_buf[pl] = '\0';
			argv_len = pl + 1;
		}
	}

	char envp_buf[4096];
	size_t envp_len = 0;
	char *const *use_env = envp ? envp : __environ;
	if (use_env) {
		for (int i = 0; use_env[i]; i++) {
			size_t sl = strlen(use_env[i]);
			if (envp_len + sl + 1 <= sizeof(envp_buf)) {
				memcpy(envp_buf + envp_len, use_env[i], sl);
				envp_buf[envp_len + sl] = '\0';
				envp_len += sl + 1;
			}
		}
	}

	long r = __dinoforge_spawn_ex_fds(
		path, argv_buf, argv_len, envp_buf, envp_len,
		stdio_fds, extra_child, extra_parent, n_extra);

	for (int i = 0; i < n_temp; i++)
		close(temp_fds[i]);

	if (r < 0)
		return (int)(-r);
	if (res)
		*res = (pid_t)r;
	return 0;
}
