# DinoForgeOS Git Port (`ports/git`)

Cross-compiled upstream **Git `v2.47.1`** for `aarch64-unknown-dinoforge` and `x86_64-unknown-dinoforge` against `ports/sysdeps/out/{aarch64,x86_64}` (`zlib`, `expat`, `libcurl` with NSS TLS 1.3, `pcre2`) and `runtime/sdk/sysroot/{aarch64,x86_64}` (`musl` + `/lib/ld-dino.so`).

## Key Adaptations (`patches/0001-git-dinoforge.patch`)

- **Zero-Fork `posix_spawn` (`run-command.c`)**:
  - Replaces `fork()` + `execve()` in `start_command()` with `posix_spawn()` (`DF_SYS_TASK_SPAWN_EX`) + `posix_spawn_file_actions_t` (`addopen` / `adddup2`), mutex-guarded `cmd->dir` `chdir` save/restore, `prep_childenv()`, and `waitpid()` (`DF_SYS_TASK_WAIT`) + `poll()`/`epoll` pipe I/O.
  - `start_async()` and `transport-helper.c` use native `pthread` concurrency (zero `fork()`).
  - `setup.c` disables `fork()`-based background `daemonize()`.
- **DinoFS & Lockfile Compatibility**:
  - Built with `OBJECT_CREATION_USES_RENAMES=YesPlease` (`OBJECT_CREATION_MODE=1`) so object finalization uses `rename()` (`DF_SYS_FS_RENAME`) rather than `link()` (`ENOSYS` on DinoFS).
  - Built with `CSPRNG_METHOD=getrandom` (`DF_SYS_GETRANDOM`), `USE_LIBPCRE2=YesPlease`, `NO_REGEX=NeedsStartEnd`, `NO_OPENSSL=YesPlease` (Git built-in SHA1DC/SHA256 + `libcurl` NSS TLS 1.3 for HTTPS).
  - Stages `/etc/gitconfig` (`core.filemode = false`, `core.symlinks = false`, `http.sslCAInfo = /etc/ssl/certs/ca-certificates.crt`).

## Build & Verify

```bash
./ports/git/scripts/build-git.sh all
./ports/git/scripts/verify-git-elf.sh all
```
