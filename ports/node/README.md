# DinoForgeOS Port of Upstream `libuv` (`v1.49.2`) & `Node.js` (`v22.x` LTS)

Native DinoForgeOS ports of upstream **libuv v1.49.2** and **Node.js v22.24.1** (V8 + OpenSSL + N-API + shared `libuv.so`) targeting:
- `aarch64-unknown-dinoforge`
- `x86_64-unknown-dinoforge`

## Architecture

### 1. `libuv` (`ports/node/libuv/overlay/` + `patches/0001-libuv-dinoforge.patch`)
- **Event Loop (`df_epoll`)**: Uses DinoForgeOS kernel `DF_SYS_EPOLL_CREATE/CTL/WAIT` (`110..=112`) via musl's uniform 16-byte `struct epoll_event`, with `io_uring` disabled and non-epollable console FDs (`0/1/2`) handled safely.
- **Cross-Thread Wakeup (`df_eventfd`)**: Uses `DF_SYS_EVENTFD` (`113`) for `uv_async_t` and worker pool wakeups.
- **Zero-Fork Process Spawning (`uv_spawn`)**: Replaces `fork()` with `posix_spawn` (`DF_SYS_TASK_SPAWN_EX = 27`), `AF_UNIX` `socketpair` (`DF_SYS_SOCKETPAIR = 114`) stdio pipes, `PATH` executable search, mutex-guarded `cwd` switching, and a detached `pthread` `waitpid` (`DF_SYS_TASK_WAIT = 14`) reaper that notifies the event loop via an internal `uv_async_t`.
- **Dynamic Addon Loading (`uv_dlopen`)**: Uses `dlopen`/`dlsym`/`dlclose` backed by `/lib/ld-dino.so`.
- **System Info & Watchers**: Provides `uv_exepath` (`argv[0]` capture via `uv_setup_args`), `uv_cpu_info`, `uv_resident_set_memory`, `uv_get_free_memory`/`uv_get_total_memory` (`sysinfo`), `uv_interface_addresses` (with `127.0.0.1` loopback fallback), and timer-backed `uv_fs_event_*` DinoFS polling.

### 2. `Node.js` (`ports/node/overlay/` + `patches/0002-node-v8-dinoforge.patch`)
- **V8 Platform & Strict W^X JIT**:
  - `V8_HAS_DINOFORGE_WX_WRITE_PROTECT`: Commits JIT code pages as `PROT_READ | PROT_EXEC` (never simultaneous `PROT_WRITE | PROT_EXEC`, which `DF_SYS_VMO_PROTECT` rejects with `EPERM`).
  - `RwxMemoryWriteScope` toggles registered JIT code ranges between `PROT_READ | PROT_WRITE` and `PROT_READ | PROT_EXEC` via `mprotect` (`DF_SYS_VMO_PROTECT`), flushing TLB and AArch64 I-cache.
  - `Stack::ObtainCurrentThreadStackStart()` handles musl main-thread stack bounds cleanly without invoking `pthread_getattr_np` on the main thread.
  - `V8_TRAP_HANDLER_SUPPORTED = false` emits explicit Wasm bounds checks safely without `SIGSEGV` guard pages.
- **Node Runtime & N-API**:
  - Reports `process.platform === 'dinoforge'` and `process.arch === 'arm64'` / `'x64'`.
  - Links `/bin/node` with `-Wl,--export-dynamic` and `DT_RELR`, `GNU_HASH`, `RELRO`, `-Wl,--dynamic-linker=/lib/ld-dino.so` so `.node` N-API addons loaded via `dlopen` resolve `napi_*` symbols directly from `/bin/node`.
  - OpenSSL loads `/etc/ssl/certs/ca-certificates.crt` alongside built-in Mozilla root certificates.

## Upstream Sources

Build scripts expect upstream checkouts at:
```sh
${DINOFORGE_UPSTREAM:-$HOME/src}/libuv
${DINOFORGE_UPSTREAM:-$HOME/src}/node
```

## Build & Test

```sh
# 1. Port, cross-compile, and install libuv.{a,so} + headers into runtime/sdk/sysroot/{aarch64,x86_64}
./ports/node/scripts/build-libuv.sh all

# 2. Port, cross-compile, and stage /bin/node into ports/node/dist/{aarch64,x86_64}/bin/node
./ports/node/scripts/build-node.sh all

# 3. Build libuv C test, test_napi.node N-API addon, and stage QEMU verification rootfs
./ports/node/scripts/build-tests.sh all

# 4. Run live QEMU verification (aarch64 & x86_64)
python3 ./ports/node/scripts/run-qemu-node-test.py --arch aarch64
python3 ./ports/node/scripts/run-qemu-node-test.py --arch x86_64
```
