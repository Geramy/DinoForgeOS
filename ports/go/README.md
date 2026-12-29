# DinoForgeOS Go Toolchain (`GOOS=dinoforge`)

Upstream Go (`go1.24.9`) ported natively to DinoForgeOS for both:
- `GOOS=dinoforge GOARCH=arm64` (`aarch64-unknown-dinoforge`)
- `GOOS=dinoforge GOARCH=amd64` (`x86_64-unknown-dinoforge`)

## Subsystems Implemented
- **`runtime` & `internal/runtime/syscall`**: Direct DinoForgeOS syscall interface (`0..=125`), futex M:N scheduler (`DF_SYS_FUTEX_WAIT`, `DF_SYS_FUTEX_WAIT_TIMEOUT`, `DF_SYS_FUTEX_WAKE`), TLS (`TPIDR_EL0` / `DF_SYS_PROC_SET_TLS`), hardware fault dispatch (`DF_SYS_FAULT_HANDLER_REG`), monotonic/anchored walltime (`DF_SYS_CLOCK_NOW_NS`), anonymous VM mapping (`DF_SYS_MMAP_ANON` / `DF_SYS_VMO_UNMAP`), and thread creation (`DF_SYS_THREAD_CREATE`).
- **`runtime/cgo`**: Musl-compatible `pthread` + `dl` + `environ` cgo runtime targeting `/lib/ld-dino.so` and `runtime/sdk/sysroot/{aarch64,x86_64}`.
- **`syscall` & `internal/syscall/unix`**: DinoForgeOS syscall numbers, errnos, capability-backed FD table (`Pipe2`, `Open`, `Read`, `Write`, `Seek`, `Stat`/`Fstat`/`Lstat`, `Getdents`, sockets, `EpollCreate1`/`EpollCtl`/`EpollWait`), and zero-fork `StartProcess`/`ForkExec` via `DF_SYS_TASK_SPAWN_EX`.
- **`internal/poll` & `net`**: Real `epoll` netpoller, non-blocking TCP/UDP/Unix sockets, interface enumeration (`DF_SYS_NET_INFO`), and DNS resolution (`DF_SYS_NET_DNS_LOOKUP` + `/etc/hosts` + pure-Go/cgo resolvers).
- **`crypto/x509` & `crypto/internal/sysrand`**: System root CAs loaded from `/etc/ssl/certs/ca-certificates.crt` and entropy via `DF_SYS_GETRANDOM`.

## Build Toolchain & Smoke Binaries
```bash
./ports/go/scripts/build-toolchain.sh
./ports/go/scripts/build-tests.sh
```
Outputs are placed under `ports/go/out/aarch64/` and `ports/go/out/x86_64/`.
