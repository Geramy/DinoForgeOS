# DinoForgeOS OpenSSH Client Port (`ports/openssh`)

Cross-compiled upstream **OpenSSH 9.9p2** client binaries (`ssh`, `ssh-keygen`, `ssh-agent`) for `aarch64-unknown-dinoforge` and `x86_64-unknown-dinoforge` against DinoForgeOS `musl` + `zlib`.

## DinoForgeOS Integrations (`patches/0001-openssh-dinoforge.patch`)

- **Class-A FBE Vault Key Storage (`users/<u>/vault/.ssh`)**:
  - `pathnames.h` defines `_PATH_SSH_USER_DIR` as `"vault/.ssh"` on `__dinoforge__`.
  - `misc.c` (`tilde_expand`) transparently maps `~/.ssh` and `~/.ssh/*` into `~/vault/.ssh/*` so keys (`id_ed25519`), `known_hosts`, and `config` always reside under `users/<u>/vault/` (DinoFS Class-A FBE vault, zeroized on lock).
  - `hostfile.c` ensures parent directory `~/vault` (`0700`) is created before `~/vault/.ssh` (`0700`).
- **Entropy & Account Lookup**:
  - Uses musl `getentropy()` / `getrandom()` (`DF_SYS_GETRANDOM`, syscall 121).
  - `misc.c` (`dinoforge_getpwuid`) falls back cleanly to `$USER` (`admin`) / `$HOME` (`/users/admin`) / `$SHELL` (`/init`) when `/etc/passwd` is absent.
- **Zero-Fork `ssh-agent`**:
  - Supports foreground `-D`/`-d` directly and replaces `fork()` with `posix_spawn` (`DF_SYS_TASK_SPAWN_EX`) re-execing `ssh-agent -D -a <socket>` when daemonized.
- **Crypto Note**:
  - Built `--without-openssl` using OpenSSH's built-in modern cryptography (`ssh-ed25519`, `curve25519-sha256`, `sntrup761x25519-sha512@openssh.com`, `chacha20-poly1305@openssh.com`, `aes128/256-ctr`, `aes128/256-gcm@openssh.com`, `hmac-sha2-256/512`). Legacy RSA/ECDSA algorithms require OpenSSL/libcrypto if needed later.

## Build & Verify

```bash
./ports/openssh/scripts/build-openssh.sh all
./ports/sysdeps/scripts/verify-elf.sh all
```
