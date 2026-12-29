#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int last_status = 0;

static void trim_ws(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                       s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

static char *expand_vars(const char *src) {
    size_t cap = strlen(src) + 256;
    char *out = malloc(cap);
    size_t oi = 0;
    if (!out) return NULL;
    for (size_t i = 0; src[i];) {
        if (src[i] == '$' && (isalpha((unsigned char)src[i + 1]) ||
                              src[i + 1] == '_' || src[i + 1] == '?' ||
                              src[i + 1] == '{')) {
            char name[128];
            const char *val = "";
            char numbuf[32];
            i++;
            if (src[i] == '?') {
                snprintf(numbuf, sizeof(numbuf), "%d", last_status);
                val = numbuf;
                i++;
            } else if (src[i] == '{') {
                size_t ni = 0;
                i++;
                while (src[i] && src[i] != '}' && ni + 1 < sizeof(name))
                    name[ni++] = src[i++];
                name[ni] = '\0';
                if (src[i] == '}') i++;
                const char *e = getenv(name);
                if (e) val = e;
            } else {
                size_t ni = 0;
                while ((isalnum((unsigned char)src[i]) || src[i] == '_') &&
                       ni + 1 < sizeof(name))
                    name[ni++] = src[i++];
                name[ni] = '\0';
                const char *e = getenv(name);
                if (e) val = e;
            }
            size_t vlen = strlen(val);
            while (oi + vlen + 2 >= cap) {
                cap *= 2;
                out = realloc(out, cap);
            }
            memcpy(out + oi, val, vlen);
            oi += vlen;
        } else {
            if (oi + 2 >= cap) {
                cap *= 2;
                out = realloc(out, cap);
            }
            out[oi++] = src[i++];
        }
    }
    out[oi] = '\0';
    return out;
}

static int split_tokens(const char *line, char *argv[], int max_args,
                        char **redir_in, char **redir_out, int *append_out) {
    int argc = 0;
    const char *p = line;
    *redir_in = NULL;
    *redir_out = NULL;
    *append_out = 0;

    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#') break;

        if (*p == '<' || *p == '>') {
            int is_out = (*p == '>');
            int app = 0;
            p++;
            if (is_out && *p == '>') {
                app = 1;
                p++;
            }
            while (*p == ' ' || *p == '\t') p++;
            char fbuf[PATH_MAX];
            size_t fi = 0;
            while (*p && *p != ' ' && *p != '\t' && *p != '<' && *p != '>') {
                if (*p == '\'' || *p == '"') {
                    char q = *p++;
                    while (*p && *p != q) {
                        if (fi + 1 < sizeof(fbuf)) fbuf[fi++] = *p;
                        p++;
                    }
                    if (*p == q) p++;
                } else {
                    if (fi + 1 < sizeof(fbuf)) fbuf[fi++] = *p;
                    p++;
                }
            }
            fbuf[fi] = '\0';
            if (is_out) {
                *redir_out = strdup(fbuf);
                *append_out = app;
            } else {
                *redir_in = strdup(fbuf);
            }
            continue;
        }

        char buf[4096];
        size_t bi = 0;
        while (*p && *p != ' ' && *p != '\t' && *p != '<' && *p != '>') {
            if (*p == '\'') {
                p++;
                while (*p && *p != '\'') {
                    if (bi + 1 < sizeof(buf)) buf[bi++] = *p;
                    p++;
                }
                if (*p == '\'') p++;
            } else if (*p == '"') {
                p++;
                while (*p && *p != '"') {
                    if (*p == '\\' && (p[1] == '"' || p[1] == '\\' || p[1] == '$'))
                        p++;
                    if (bi + 1 < sizeof(buf)) buf[bi++] = *p;
                    p++;
                }
                if (*p == '"') p++;
            } else if (*p == '\\' && p[1]) {
                p++;
                if (bi + 1 < sizeof(buf)) buf[bi++] = *p++;
            } else {
                if (bi + 1 < sizeof(buf)) buf[bi++] = *p++;
            }
        }
        buf[bi] = '\0';
        char *expanded = expand_vars(buf);
        if (argc + 1 < max_args) argv[argc++] = expanded;
        else free(expanded);
    }
    argv[argc] = NULL;
    return argc;
}

static int run_builtin(int argc, char *argv[], int out_fd) {
    if (argc == 0) return 0;
    const char *cmd = argv[0];
    if (strcmp(cmd, ":") == 0 || strcmp(cmd, "true") == 0) return 0;
    if (strcmp(cmd, "false") == 0) return 1;
    if (strcmp(cmd, "exit") == 0) {
        int code = (argc > 1) ? atoi(argv[1]) : last_status;
        exit(code);
    }
    if (strcmp(cmd, "cd") == 0) {
        const char *dir = (argc > 1) ? argv[1] : getenv("HOME");
        if (!dir || !*dir) dir = "/";
        if (chdir(dir) != 0) {
            dprintf(STDERR_FILENO, "sh: cd: %s: %s\n", dir, strerror(errno));
            return 1;
        }
        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd))) setenv("PWD", cwd, 1);
        return 0;
    }
    if (strcmp(cmd, "pwd") == 0) {
        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd))) dprintf(out_fd, "%s\n", cwd);
        else dprintf(out_fd, "/\n");
        return 0;
    }
    if (strcmp(cmd, "echo") == 0) {
        int nl = 1, i = 1;
        if (argc > 1 && strcmp(argv[1], "-n") == 0) {
            nl = 0;
            i = 2;
        }
        for (; i < argc; i++) {
            dprintf(out_fd, "%s%s", argv[i], (i + 1 < argc) ? " " : "");
        }
        if (nl) dprintf(out_fd, "\n");
        return 0;
    }
    if (strcmp(cmd, "export") == 0) {
        for (int i = 1; i < argc; i++) {
            char *eq = strchr(argv[i], '=');
            if (eq) {
                *eq = '\0';
                setenv(argv[i], eq + 1, 1);
                *eq = '=';
            }
        }
        return 0;
    }
    if (strcmp(cmd, "unset") == 0) {
        for (int i = 1; i < argc; i++) unsetenv(argv[i]);
        return 0;
    }
    if (strcmp(cmd, "env") == 0) {
        for (int i = 0; environ && environ[i]; i++)
            dprintf(out_fd, "%s\n", environ[i]);
        return 0;
    }
    if (strcmp(cmd, "uname") == 0) {
        struct utsname u;
        if (uname(&u) == 0)
            dprintf(out_fd, "%s %s %s %s\n", u.sysname, u.nodename, u.release, u.machine);
        else
            dprintf(out_fd, "DinoForgeOS\n");
        return 0;
    }
    return -1;
}

static int resolve_exec(const char *cmd, char *out, size_t out_len) {
    if (strchr(cmd, '/')) {
        if (access(cmd, F_OK) == 0) {
            snprintf(out, out_len, "%s", cmd);
            return 0;
        }
        return -1;
    }
    const char *path = getenv("PATH");
    if (!path || !*path) path = "/bin:/sbin:/libexec";
    char *copy = strdup(path);
    char *save = NULL;
    for (char *dir = strtok_r(copy, ":", &save); dir; dir = strtok_r(NULL, ":", &save)) {
        snprintf(out, out_len, "%s/%s", dir, cmd);
        if (access(out, F_OK) == 0) {
            free(copy);
            return 0;
        }
    }
    free(copy);
    return -1;
}

static int exec_single(const char *segment, int in_fd, int out_fd, pid_t *bg_pid) {
    char *argv[128];
    char *rin = NULL, *rout = NULL;
    int app = 0;
    int argc = split_tokens(segment, argv, 128, &rin, &rout, &app);
    int rc = 0;
    int eff_in = in_fd;
    int eff_out = out_fd;
    int opened_in = -1, opened_out = -1;

    if (argc == 0) goto cleanup;

    if (rin) {
        opened_in = open(rin, O_RDONLY);
        if (opened_in < 0) {
            dprintf(STDERR_FILENO, "sh: %s: %s\n", rin, strerror(errno));
            rc = 1;
            goto cleanup;
        }
        eff_in = opened_in;
    }
    if (rout) {
        int flags = O_WRONLY | O_CREAT | (app ? O_APPEND : O_TRUNC);
        opened_out = open(rout, flags, 0644);
        if (opened_out < 0) {
            dprintf(STDERR_FILENO, "sh: %s: %s\n", rout, strerror(errno));
            rc = 1;
            goto cleanup;
        }
        eff_out = opened_out;
    }

    int bi = run_builtin(argc, argv, eff_out);
    if (bi >= 0) {
        rc = bi;
        goto cleanup;
    }

    char exec_path[PATH_MAX];
    if (resolve_exec(argv[0], exec_path, sizeof(exec_path)) != 0) {
        dprintf(STDERR_FILENO, "sh: %s: not found\n", argv[0]);
        rc = 127;
        goto cleanup;
    }

    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0) {
        rc = 1;
        goto cleanup;
    }
    if (eff_in != STDIN_FILENO) posix_spawn_file_actions_adddup2(&fa, eff_in, STDIN_FILENO);
    if (eff_out != STDOUT_FILENO) posix_spawn_file_actions_adddup2(&fa, eff_out, STDOUT_FILENO);
    if (opened_in > STDERR_FILENO) posix_spawn_file_actions_addclose(&fa, opened_in);
    if (opened_out > STDERR_FILENO) posix_spawn_file_actions_addclose(&fa, opened_out);

    pid_t pid = -1;
    int sr = posix_spawn(&pid, exec_path, &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (sr != 0) {
        dprintf(STDERR_FILENO, "sh: %s: %s\n", exec_path, strerror(sr));
        rc = 126;
        goto cleanup;
    }
    if (bg_pid) {
        *bg_pid = pid;
        rc = 0;
    } else {
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128;
    }

cleanup:
    if (opened_in >= 0) close(opened_in);
    if (opened_out >= 0) close(opened_out);
    free(rin);
    free(rout);
    for (int i = 0; i < argc; i++) free(argv[i]);
    return rc;
}

static int exec_pipeline(char *cmd) {
    char *stages[16];
    int nstages = 0;
    int in_sq = 0, in_dq = 0;
    char *start = cmd;

    for (char *p = cmd; *p; p++) {
        if (*p == '\'' && !in_dq) in_sq = !in_sq;
        else if (*p == '"' && !in_sq) in_dq = !in_dq;
        else if (*p == '|' && !in_sq && !in_dq) {
            *p = '\0';
            if (nstages < 16) stages[nstages++] = start;
            start = p + 1;
        }
    }
    if (nstages < 16) stages[nstages++] = start;

    if (nstages == 1)
        return exec_single(stages[0], STDIN_FILENO, STDOUT_FILENO, NULL);

    int prev_fd = STDIN_FILENO;
    pid_t pids[16];
    int npids = 0;
    int rc = 0;

    for (int i = 0; i < nstages; i++) {
        int pfd[2] = { -1, -1 };
        int out_fd = STDOUT_FILENO;
        if (i + 1 < nstages) {
            if (pipe(pfd) != 0) break;
            out_fd = pfd[1];
        }
        pid_t child = -1;
        rc = exec_single(stages[i], prev_fd, out_fd, (i + 1 < nstages) ? &child : NULL);
        if (child > 0) pids[npids++] = child;
        if (prev_fd != STDIN_FILENO) close(prev_fd);
        if (pfd[1] >= 0) close(pfd[1]);
        prev_fd = pfd[0];
    }
    if (prev_fd >= 0 && prev_fd != STDIN_FILENO) close(prev_fd);
    for (int i = 0; i < npids; i++) {
        int st = 0;
        while (waitpid(pids[i], &st, 0) < 0 && errno == EINTR) {}
    }
    return rc;
}

static int eval_line(const char *raw_line) {
    char *line = strdup(raw_line);
    if (!line) return 1;
    trim_ws(line);
    if (!*line || *line == '#') {
        free(line);
        return last_status;
    }

    int in_sq = 0, in_dq = 0;
    char *cur = line;
    int next_op = 0; /* 0: seq, 1: &&, 2: || */
    int rc = last_status;

    for (char *p = line; ; p++) {
        int op = -1;
        int adv = 0;
        if (*p == '\0') {
            op = 0;
        } else if (*p == '\'' && !in_dq) {
            in_sq = !in_sq;
        } else if (*p == '"' && !in_sq) {
            in_dq = !in_dq;
        } else if (!in_sq && !in_dq) {
            if (*p == ';') { op = 0; adv = 1; }
            else if (p[0] == '&' && p[1] == '&') { op = 1; adv = 2; }
            else if (p[0] == '|' && p[1] == '|') { op = 2; adv = 2; }
        }
        if (op >= 0) {
            char saved = *p;
            *p = '\0';
            int should_run = (next_op == 0) ||
                             (next_op == 1 && rc == 0) ||
                             (next_op == 2 && rc != 0);
            if (should_run) {
                char *t = cur;
                while (*t == ' ' || *t == '\t') t++;
                if (*t) rc = exec_pipeline(t);
            }
            last_status = rc;
            if (saved == '\0') break;
            next_op = op;
            p += adv - 1;
            cur = p + 1;
        }
    }
    free(line);
    return rc;
}

int main(int argc, char *argv[]) {
    if (!getenv("PATH")) setenv("PATH", "/bin:/sbin:/libexec", 1);

    if (argc >= 3 && (strcmp(argv[1], "-c") == 0 || strcmp(argv[1], "-lc") == 0)) {
        return eval_line(argv[2]);
    }
    int interactive = isatty(STDIN_FILENO);
    char buf[4096];
    for (;;) {
        if (interactive) {
            dprintf(STDOUT_FILENO, "dinoforge-sh$ ");
        }
        if (!fgets(buf, sizeof(buf), stdin)) break;
        eval_line(buf);
    }
    return last_status;
}
