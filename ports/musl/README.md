# DinoForgeOS Port of Upstream musl libc (v1.2.5)

This directory contains the native DinoForgeOS port overlay and build scripts for upstream **musl libc v1.2.5**, targeting:
- `aarch64-unknown-dinoforge`
- `x86_64-unknown-dinoforge`

## Architecture & Design

Rather than compiling a Linux compatibility kernel inside userspace, this port wires musl's internal syscall boundary (`__syscall0..6`, `__syscall_cp_asm`, `__clone`, `__set_thread_area`, `__unmapself`, `posix_spawn`, `sys/epoll.h`, `src/ldso/*`) directly onto the real DinoForgeOS kernel syscall ABI (`0..=125` defined in `dinoforge/runtime/abi/src/syscall.rs` and `runtime/sdk/cpp/include/dinoforge/abi.h`):

- **Syscall Translation (`src/internal/dinoforge_syscalls.c` + `arch/{aarch64,x86_64}/syscall_arch.h`)**:
  - Per-process thread-safe POSIX FD <-> Kernel `CapId` capability table (`0/1/2` stdio, files, pipes, `eventfd`, `epoll`, `AF_UNIX` & `AF_INET` sockets, directories), supporting `dup`/`dup2`/`dup3`/`fcntl(F_DUPFD*)` refcounting and `SCM_RIGHTS` FD <-> `CapId` marshaling in `sendmsg`/`recvmsg`.
  - Virtual memory (`mmap`/`munmap`/`mprotect`/`mremap`) -> `DF_SYS_MMAP_ANON` (`125`), `DF_SYS_VMO_MAP_FILE` (`23`), `DF_SYS_VMO_UNMAP` (`18`), `DF_SYS_VMO_PROTECT` (`109`) with strict kernel `W^X` enforcement.
  - Multiplexing & IPC (`epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `pipe2`, `socket`, `socketpair`, `bind`, `listen`, `accept`/`accept4`, `connect`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `setsockopt`, `getsockopt`, `getsockname`, `getpeername`, `shutdown`) -> native DinoForgeOS `110..=120, 124, 86..=91, 38`.
  - Uniform 16-byte `struct epoll_event` (`uint32_t events; uint32_t _pad; epoll_data_t data;`) on **both** `aarch64` and `x86_64` via `arch/{aarch64,x86_64}/bits/epoll.h` + `include/sys/epoll.h`.
  - Threads & TLS (`pthread_create`, `pthread_join`, `futex`, `__set_thread_area`, `__unmapself`, `__init_tls`) -> `DF_SYS_THREAD_CREATE` (`15`), `DF_SYS_THREAD_JOIN` (`26`), `DF_SYS_FUTEX_WAIT`/`WAKE` (`12`/`13`), `DF_SYS_PROC_SET_TLS`/`GET_TLS` (`10`/`11`).
  - Process spawning (`posix_spawn`) -> `DF_SYS_TASK_SPAWN_EX` (`27`) + `DF_SYS_TASK_WAIT` (`14`) with zero `fork()` storms.
- **Dynamic Linking (`runtime/ld-dino` -> `/lib/ld-dino.so`)**:
  - Upstream musl's `ldso/` runtime is omitted from `libc.so` (`LDSO_OBJS=`). Dynamically linked executables set `PT_INTERP=/lib/ld-dino.so`, and `dlopen`/`dlsym`/`dlclose`/`dlerror`/`dladdr`/`__tls_get_addr` resolve from `/lib/ld-dino.so` (while static `libc.a` retains weak fallback stubs).

## Upstream Source

Build scripts expect upstream musl `v1.2.5` at:
```sh
${DINOFORGE_UPSTREAM:-$HOME/src}/musl
```

## Build & Install

```sh
# 1. Build and stage /lib/ld-dino.so for aarch64 and x86_64
./ports/musl/scripts/build-ld-dino.sh all

# 2. Cross-compile and install musl sysroots into runtime/sdk/sysroot/{aarch64,x86_64}
./ports/musl/scripts/build-musl.sh all
```
