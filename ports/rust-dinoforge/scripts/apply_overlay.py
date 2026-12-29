#!/usr/bin/env python3
"""
Applies DinoForgeOS Rust `std::sys::pal::dinoforge` and `libc` patches
onto a copied rust-src `library/` tree in `target/rust-dinoforge-sysroot`.
"""
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path


def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if new in text and old not in text:
        return  # already patched idempotently
    count = text.count(old)
    if count != 1:
        raise RuntimeError(
            f"Expected exactly 1 occurrence in {path}, found {count} for:\n{old}"
        )
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def patch_libc(lib_root: Path) -> None:
    libc_dir = lib_root / "vendor" / "libc-0.2.191"
    if not libc_dir.is_dir():
        candidates = sorted((lib_root / "vendor").glob("libc-0.2.*"))
        if not candidates:
            raise RuntimeError(f"Could not find vendored libc under {lib_root / 'vendor'}")
        libc_dir = candidates[-1]

    # 1. build.rs: add "dinoforge" to CHECK_CFG_EXTRA target_os list
    build_rs = libc_dir / "build.rs"
    replace_once(
        build_rs,
        '        "target_os",\n        &[\n            "switch",',
        '        "target_os",\n        &[\n            "dinoforge",\n            "switch",',
    )

    # 2. src/types.rs & src/macros.rs: u32_cast_ioctl
    types_rs = libc_dir / "src" / "types.rs"
    replace_once(
        types_rs,
        '#[cfg(any(target_os = "linux", target_os = "android", target_os = "l4re"))]',
        '#[cfg(any(target_os = "linux", target_os = "android", target_os = "l4re", target_os = "dinoforge"))]',
    )
    macros_rs = libc_dir / "src" / "macros.rs"
    replace_once(
        macros_rs,
        '            #[cfg(any(target_os = "linux", target_os = "android", target_os = "l4re"))]\n            pub(crate) use crate::types::u32_cast_ioctl;',
        '            #[cfg(any(target_os = "linux", target_os = "android", target_os = "l4re", target_os = "dinoforge"))]\n            pub(crate) use crate::types::u32_cast_ioctl;',
    )

    # 3. src/unix/mod.rs: select linux_like for target_os = "dinoforge"
    unix_mod = libc_dir / "src" / "unix" / "mod.rs"
    replace_once(
        unix_mod,
        '''    } else if #[cfg(any(
        target_os = "linux",
        target_os = "l4re",
        target_os = "android",
        target_os = "emscripten"
    ))] {''',
        '''    } else if #[cfg(any(
        target_os = "linux",
        target_os = "dinoforge",
        target_os = "l4re",
        target_os = "android",
        target_os = "emscripten"
    ))] {''',
    )

    # 4. src/unix/linux_like/mod.rs:
    #    - Uniform 16-byte epoll_event on DinoForgeOS (no packed x86_64 layout!)
    #    - Select linux + linux_l4re_shared for target_os = "dinoforge"
    linux_like_mod = libc_dir / "src" / "unix" / "linux_like" / "mod.rs"
    replace_once(
        linux_like_mod,
        '''    #[cfg_attr(
        any(target_arch = "x86_64", all(target_arch = "x86", target_env = "gnu")),
        repr(packed)
    )]
    pub struct epoll_event {''',
        '''    #[cfg_attr(
        all(
            not(target_os = "dinoforge"),
            any(target_arch = "x86_64", all(target_arch = "x86", target_env = "gnu"))
        ),
        repr(packed)
    )]
    pub struct epoll_event {''',
    )
    replace_once(
        linux_like_mod,
        '''    } else if #[cfg(target_os = "linux")] {
        mod linux;
        pub use self::linux::*;
        mod linux_l4re_shared;
        pub use self::linux_l4re_shared::*;''',
        '''    } else if #[cfg(any(target_os = "linux", target_os = "dinoforge"))] {
        mod linux;
        pub use self::linux::*;
        mod linux_l4re_shared;
        pub use self::linux_l4re_shared::*;''',
    )

    # 5. src/new/: enable linux_uapi, common/linux_like, common/posix/pthread for target_os = "dinoforge"
    new_mod = libc_dir / "src" / "new" / "mod.rs"
    replace_once(
        new_mod,
        '    } else if #[cfg(target_os = "linux")] {\n        mod linux_uapi;',
        '    } else if #[cfg(any(target_os = "linux", target_os = "dinoforge"))] {\n        mod linux_uapi;',
    )
    replace_once(
        new_mod,
        '    } else if #[cfg(target_os = "linux")] {\n        pub use asm::socket::*;',
        '    } else if #[cfg(any(target_os = "linux", target_os = "dinoforge"))] {\n        pub use asm::socket::*;',
    )
    replace_once(
        new_mod,
        '            target_os = "l4re",\n            target_os = "linux"\n        ))]\n        pub use pthread::*;',
        '            target_os = "l4re",\n            target_os = "linux",\n            target_os = "dinoforge"\n        ))]\n        pub use pthread::*;',
    )

    new_common_mod = libc_dir / "src" / "new" / "common" / "mod.rs"
    replace_once(
        new_common_mod,
        '    target_os = "l4re",\n    target_os = "linux",\n))]\npub(crate) mod linux_like;',
        '    target_os = "l4re",\n    target_os = "linux",\n    target_os = "dinoforge",\n))]\npub(crate) mod linux_like;',
    )

    new_ll_mod = libc_dir / "src" / "new" / "common" / "linux_like" / "mod.rs"
    replace_once(
        new_ll_mod,
        '    target_os = "l4re",\n    target_os = "linux"\n))]\npub(crate) mod pthread;',
        '    target_os = "l4re",\n    target_os = "linux",\n    target_os = "dinoforge"\n))]\npub(crate) mod pthread;',
    )

    new_ll_pthread = libc_dir / "src" / "new" / "common" / "linux_like" / "pthread.rs"
    replace_once(
        new_ll_pthread,
        '    #[cfg(any(target_os = "linux", target_os = "l4re"))]\n    pub fn pthread_getaffinity_np(',
        '    #[cfg(any(target_os = "linux", target_os = "dinoforge", target_os = "l4re"))]\n    pub fn pthread_getaffinity_np(',
    )
    replace_once(
        new_ll_pthread,
        '    #[cfg(target_os = "linux")]\n    pub fn pthread_getname_np(',
        '    #[cfg(any(target_os = "linux", target_os = "dinoforge"))]\n    pub fn pthread_getname_np(',
    )
    replace_once(
        new_ll_pthread,
        '    #[cfg(any(target_os = "linux", target_os = "l4re"))]\n    pub fn pthread_setaffinity_np(',
        '    #[cfg(any(target_os = "linux", target_os = "dinoforge", target_os = "l4re"))]\n    pub fn pthread_setaffinity_np(',
    )
    replace_once(
        new_ll_pthread,
        '    #[cfg(any(target_os = "android", target_os = "linux"))]\n    pub fn pthread_setname_np(',
        '    #[cfg(any(target_os = "android", target_os = "linux", target_os = "dinoforge"))]\n    pub fn pthread_setname_np(',
    )

    new_posix_mod = libc_dir / "src" / "new" / "common" / "posix" / "mod.rs"
    replace_once(
        new_posix_mod,
        '    target_os = "l4re",\n    target_os = "linux",\n    target_os = "qurt",',
        '    target_os = "l4re",\n    target_os = "linux",\n    target_os = "dinoforge",\n    target_os = "qurt",',
    )

    new_posix_pthread = libc_dir / "src" / "new" / "common" / "posix" / "pthread.rs"
    pt_txt = new_posix_pthread.read_text(encoding="utf-8")
    if 'target_os = "dinoforge"' not in pt_txt:
        pt_txt = pt_txt.replace(
            'target_os = "linux"',
            'any(target_os = "linux", target_os = "dinoforge")',
        )
        new_posix_pthread.write_text(pt_txt, encoding="utf-8")

    # 6. Update .cargo-checksum.json for modified files so Cargo vendoring passes
    checksum_file = libc_dir / ".cargo-checksum.json"
    if checksum_file.is_file():
        data = json.loads(checksum_file.read_text(encoding="utf-8"))
        files = data.get("files", {})
        for rel in [
            "build.rs",
            "src/macros.rs",
            "src/types.rs",
            "src/unix/mod.rs",
            "src/unix/linux_like/mod.rs",
            "src/new/mod.rs",
            "src/new/common/mod.rs",
            "src/new/common/linux_like/mod.rs",
            "src/new/common/linux_like/pthread.rs",
            "src/new/common/posix/mod.rs",
            "src/new/common/posix/pthread.rs",
        ]:
            fp = libc_dir / rel
            if fp.is_file():
                files[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()
        data["files"] = files
        checksum_file.write_text(json.dumps(data), encoding="utf-8")


def patch_std_and_unwind(lib_root: Path, overlay_lib: Path) -> None:
    # Copy new files from overlay/library/
    for src_path in overlay_lib.rglob("*"):
        if src_path.is_file():
            rel = src_path.relative_to(overlay_lib)
            dst_path = lib_root / rel
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_path, dst_path)

    # 1. std/Cargo.toml & std/build.rs: allow target_os = "dinoforge" & mark std non-restricted
    std_cargo = lib_root / "std" / "Cargo.toml"
    replace_once(
        std_cargo,
        "    # Controlling which tests we run in Miri.\n    'cfg(skip_unsupported_miri_tests)',\n]",
        "    # Controlling which tests we run in Miri.\n    'cfg(skip_unsupported_miri_tests)',\n    'cfg(target_os, values(\"dinoforge\"))',\n]",
    )
    std_build = lib_root / "std" / "build.rs"
    replace_once(
        std_build,
        '    if target_os == "linux"',
        '    if target_os == "linux"\n        || target_os == "dinoforge"',
    )

    # 2. std/src/os/mod.rs & std/src/os/unix/mod.rs: expose pub mod dinoforge
    os_mod = lib_root / "std" / "src" / "os" / "mod.rs"
    replace_once(
        os_mod,
        '#[cfg(target_os = "cygwin")]\npub mod cygwin;',
        '#[cfg(target_os = "cygwin")]\npub mod cygwin;\n#[cfg(target_os = "dinoforge")]\npub mod dinoforge;',
    )
    os_unix_mod = lib_root / "std" / "src" / "os" / "unix" / "mod.rs"
    replace_once(
        os_unix_mod,
        '    #[cfg(target_os = "cygwin")]\n    pub use crate::os::cygwin::*;',
        '    #[cfg(target_os = "cygwin")]\n    pub use crate::os::cygwin::*;\n    #[cfg(target_os = "dinoforge")]\n    pub use crate::os::dinoforge::*;',
    )

    # 3. std/src/sys/env_consts.rs: target_os = "dinoforge"
    env_consts = lib_root / "std" / "src" / "sys" / "env_consts.rs"
    replace_once(
        env_consts,
        '#[cfg(target_os = "dragonfly")]\npub mod os {',
        '''#[cfg(target_os = "dinoforge")]
pub mod os {
    pub const FAMILY: &str = "unix";
    pub const OS: &str = "dinoforge";
    pub const DLL_PREFIX: &str = "lib";
    pub const DLL_SUFFIX: &str = ".so";
    pub const DLL_EXTENSION: &str = "so";
    pub const EXE_SUFFIX: &str = "";
    pub const EXE_EXTENSION: &str = "";
}

#[cfg(target_os = "dragonfly")]
pub mod os {''',
    )

    # 4. std/src/sys/pal/mod.rs: dispatch target_os = "dinoforge" to mod dinoforge BEFORE unix
    pal_mod = lib_root / "std" / "src" / "sys" / "pal" / "mod.rs"
    replace_once(
        pal_mod,
        'cfg_select! {\n    unix => {',
        '''cfg_select! {
    target_os = "dinoforge" => {
        mod dinoforge;
        pub use self::dinoforge::*;
    }
    unix => {''',
    )

    # 5. std/src/sys/args/unix.rs: enable mod imp (argc/argv)
    args_unix = lib_root / "std" / "src" / "sys" / "args" / "unix.rs"
    replace_once(
        args_unix,
        '    target_os = "linux",\n    target_os = "android",',
        '    target_os = "linux",\n    target_os = "dinoforge",\n    target_os = "android",',
    )

    # 6. std/src/sys/fd/unix.rs: enable max_iov and FIONBIO (leave preadv/pwritev on default pread/pwrite fallback)
    fd_unix = lib_root / "std" / "src" / "sys" / "fd" / "unix.rs"
    replace_once(
        fd_unix,
        '    target_os = "emscripten",\n    target_os = "linux",\n    target_os = "nto",',
        '    target_os = "emscripten",\n    target_os = "linux",\n    target_os = "dinoforge",\n    target_os = "nto",',
    )
    replace_once(
        fd_unix,
        '    target_os = "freebsd",\n    target_os = "linux",\n    target_os = "netbsd",',
        '    target_os = "freebsd",\n    target_os = "linux",\n    target_os = "dinoforge",\n    target_os = "netbsd",',
    )
    replace_once(
        fd_unix,
        '        cfg_select! {\n            target_os = "linux" => unsafe {',
        '        cfg_select! {\n            any(target_os = "linux", target_os = "dinoforge") => unsafe {',
    )

    # 7. std/src/sys/paths/unix.rs:
    #    - getcwd: DinoForgeOS kernel DF_SYS_FS_GETCWD enforces buffer len <= 256 (MAX_CAP_PATH_LEN)
    #    - current_exe: implement via AT_EXECFN / argv[0]
    paths_unix = lib_root / "std" / "src" / "sys" / "paths" / "unix.rs"
    replace_once(
        paths_unix,
        '#[cfg(not(target_os = "espidf"))]\npub fn getcwd() -> io::Result<PathBuf> {\n    let mut buf = Vec::with_capacity(512);',
        '#[cfg(not(target_os = "espidf"))]\npub fn getcwd() -> io::Result<PathBuf> {\n    let init_cap = if cfg!(target_os = "dinoforge") { 256 } else { 512 };\n    let mut buf = Vec::with_capacity(init_cap);',
    )
    replace_once(
        paths_unix,
        '#[cfg(target_os = "redox")]\npub fn current_exe() -> io::Result<PathBuf> {',
        '''#[cfg(target_os = "dinoforge")]
pub fn current_exe() -> io::Result<PathBuf> {
    #[cfg(test)]
    use realstd::env;

    #[cfg(not(test))]
    use crate::env;

    let aux_fn = unsafe { libc::getauxval(libc::AT_EXECFN) };
    if aux_fn != 0 {
        let cstr = unsafe { CStr::from_ptr(aux_fn as *const c_char) };
        let path = PathBuf::from(OsStr::from_bytes(cstr.to_bytes()));
        if !path.as_os_str().is_empty() {
            return if !path.is_absolute() {
                getcwd().map(|cwd| cwd.join(path))
            } else {
                Ok(path)
            };
        }
    }

    let exe_path = env::args().next().ok_or(io::const_error!(
        io::ErrorKind::Uncategorized,
        "an executable path was not found because no arguments were provided through argv",
    ))?;
    let path = PathBuf::from(exe_path);
    if !path.is_absolute() { getcwd().map(|cwd| cwd.join(path)) } else { Ok(path) }
}

#[cfg(target_os = "redox")]
pub fn current_exe() -> io::Result<PathBuf> {''',
    )

    # 8. std/src/sys/pipe/unix.rs: use pipe2(..., O_CLOEXEC)
    pipe_unix = lib_root / "std" / "src" / "sys" / "pipe" / "unix.rs"
    replace_once(
        pipe_unix,
        '            target_os = "illumos",\n            target_os = "linux",',
        '            target_os = "illumos",\n            target_os = "linux",\n            target_os = "dinoforge",',
    )

    # 9. std/src/sys/process/unix/unix.rs:
    #    - Force posix_spawn -> DF_SYS_TASK_SPAWN_EX
    #    - Forbid fork() (never supported on DinoForgeOS)
    proc_unix = lib_root / "std" / "src" / "sys" / "process" / "unix" / "unix.rs"
    replace_once(
        proc_unix,
        '    #[cfg(any(target_os = "tvos", target_os = "watchos"))]\n    const ERR_APPLE_TV_WATCH_NO_FORK_EXEC: Error =',
        '    #[cfg(any(target_os = "tvos", target_os = "watchos", target_os = "dinoforge"))]\n    const ERR_APPLE_TV_WATCH_NO_FORK_EXEC: Error =',
    )
    replace_once(
        proc_unix,
        '    #[cfg(any(target_os = "tvos", target_os = "watchos"))]\n    unsafe fn do_fork(&mut self) -> Result<pid_t, io::Error> {',
        '    #[cfg(any(target_os = "tvos", target_os = "watchos", target_os = "dinoforge"))]\n    unsafe fn do_fork(&mut self) -> Result<pid_t, io::Error> {',
    )
    replace_once(
        proc_unix,
        '''    #[cfg(not(any(
        target_os = "watchos",
        target_os = "tvos",
        target_os = "nto",
        target_os = "qnx"
    )))]''',
        '''    #[cfg(not(any(
        target_os = "watchos",
        target_os = "tvos",
        target_os = "dinoforge",
        target_os = "nto",
        target_os = "qnx"
    )))]''',
    )
    replace_once(
        proc_unix,
        '''    #[cfg(not(any(
        target_os = "freebsd",
        target_os = "illumos",
        all(target_os = "linux", target_env = "gnu"),
        all(target_os = "linux", target_env = "musl"),
        target_os = "nto",
        target_os = "qnx",
        target_vendor = "apple",
        target_os = "cygwin",
    )))]''',
        '''    #[cfg(not(any(
        target_os = "freebsd",
        target_os = "illumos",
        target_os = "dinoforge",
        all(target_os = "linux", target_env = "gnu"),
        all(target_os = "linux", target_env = "musl"),
        target_os = "nto",
        target_os = "qnx",
        target_vendor = "apple",
        target_os = "cygwin",
    )))]''',
    )
    replace_once(
        proc_unix,
        '''    #[cfg(any(
        target_os = "freebsd",
        target_os = "illumos",
        all(target_os = "linux", target_env = "gnu"),
        all(target_os = "linux", target_env = "musl"),
        target_os = "nto",
        target_os = "qnx",
        target_vendor = "apple",
        target_os = "cygwin",
    ))]''',
        '''    #[cfg(any(
        target_os = "freebsd",
        target_os = "illumos",
        target_os = "dinoforge",
        all(target_os = "linux", target_env = "gnu"),
        all(target_os = "linux", target_env = "musl"),
        target_os = "nto",
        target_os = "qnx",
        target_vendor = "apple",
        target_os = "cygwin",
    ))]''',
    )
    replace_once(
        proc_unix,
        '        #[cfg(not(any(all(target_os = "linux", target_env = "musl"), target_os = "cygwin")))]\n        fn get_posix_spawn_addchdir',
        '        #[cfg(not(any(all(target_os = "linux", target_env = "musl"), target_os = "dinoforge", target_os = "cygwin")))]\n        fn get_posix_spawn_addchdir',
    )
    replace_once(
        proc_unix,
        '        #[cfg(any(all(target_os = "linux", target_env = "musl"), target_os = "cygwin"))]\n        fn get_posix_spawn_addchdir',
        '        #[cfg(any(all(target_os = "linux", target_env = "musl"), target_os = "dinoforge", target_os = "cygwin"))]\n        fn get_posix_spawn_addchdir',
    )

    # 10. std/src/sys/random/mod.rs: wire DF_SYS_GETRANDOM via libc::getrandom
    random_mod = lib_root / "std" / "src" / "sys" / "random" / "mod.rs"
    replace_once(
        random_mod,
        '    target_os = "emscripten" => {\n        mod getentropy;',
        '    target_os = "dinoforge" => {\n        mod getrandom;\n        pub use getrandom::fill_bytes;\n    }\n    target_os = "emscripten" => {\n        mod getentropy;',
    )

    # 11. std/src/sys/net/connection/socket/{mod.rs,unix.rs}: SOCK_CLOEXEC, SOCK_NONBLOCK, accept4, MSG_NOSIGNAL
    sock_mod = lib_root / "std" / "src" / "sys" / "net" / "connection" / "socket" / "mod.rs"
    replace_once(
        sock_mod,
        '        target_os = "illumos",\n        target_os = "linux",\n        target_os = "netbsd",',
        '        target_os = "illumos",\n        target_os = "linux",\n        target_os = "dinoforge",\n        target_os = "netbsd",',
    )
    replace_once(
        sock_mod,
        '    any(\n        target_os = "linux",\n        target_os = "android",',
        '    any(\n        target_os = "linux",\n        target_os = "dinoforge",\n        target_os = "android",',
    )

    sock_unix = lib_root / "std" / "src" / "sys" / "net" / "connection" / "socket" / "unix.rs"
    replace_once(
        sock_unix,
        '                target_os = "hurd",\n                target_os = "linux",\n                target_os = "netbsd",',
        '                target_os = "hurd",\n                target_os = "linux",\n                target_os = "dinoforge",\n                target_os = "netbsd",',
    )
    replace_once(
        sock_unix,
        '                    target_os = "illumos",\n                    target_os = "linux",\n                    target_os = "hurd",',
        '                    target_os = "illumos",\n                    target_os = "linux",\n                    target_os = "dinoforge",\n                    target_os = "hurd",',
    )
    replace_once(
        sock_unix,
        '                target_os = "illumos",\n                target_os = "linux",\n                target_os = "hurd",\n                target_os = "netbsd",',
        '                target_os = "illumos",\n                target_os = "linux",\n                target_os = "dinoforge",\n                target_os = "hurd",\n                target_os = "netbsd",',
    )

    # 12. std/src/sys/sync: futex for Mutex/RwLock/Once/Condvar/Parker with DF_SYS_FUTEX_WAIT/WAKE + nanosleep timeout
    futex_mod = lib_root / "std" / "src" / "sys" / "sync" / "futex" / "mod.rs"
    replace_once(
        futex_mod,
        '        target_os = "linux",\n        target_os = "android",',
        '        target_os = "linux",\n        target_os = "dinoforge",\n        target_os = "android",',
    )
    futex_unix = lib_root / "std" / "src" / "sys" / "sync" / "futex" / "unix.rs"
    replace_once(
        futex_unix,
        '#[cfg(target_os = "fuchsia")]\npub fn futex_wait(',
        '''#[cfg(target_os = "dinoforge")]
pub fn futex_wait(futex: &Atomic<u32>, expected: u32, timeout: Option<Duration>) -> bool {
    use crate::ptr::{null, null_mut};
    use crate::sync::atomic::Ordering::Relaxed;
    use crate::time::Instant;

    if let Some(dur) = timeout {
        let deadline = Instant::now().checked_add(dur);
        loop {
            if futex.load(Relaxed) != expected {
                return true;
            }
            let slice = if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    return false;
                }
                dl.saturating_duration_since(now).min(Duration::from_millis(1))
            } else {
                Duration::from_millis(1)
            };
            let req = libc::timespec {
                tv_sec: slice.as_secs() as libc::time_t,
                tv_nsec: slice.subsec_nanos() as libc::c_long,
            };
            unsafe { libc::nanosleep(&req, null_mut()) };
        }
    }

    loop {
        if futex.load(Relaxed) != expected {
            return true;
        }
        let r = unsafe {
            libc::syscall(
                libc::SYS_futex,
                futex as *const Atomic<u32> as *const u32,
                libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
                expected,
                null::<libc::timespec>(),
                null::<u32>(),
                0u32,
            )
        };
        if r < 0 && crate::sys::io::errno() == libc::EINTR {
            continue;
        }
        return true;
    }
}

#[cfg(target_os = "dinoforge")]
pub fn futex_wake(futex: &Atomic<u32>) -> bool {
    use crate::ptr::null;
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            futex as *const Atomic<u32> as *const u32,
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            1i32,
            null::<libc::timespec>(),
            null::<u32>(),
            0u32,
        ) > 0
    }
}

#[cfg(target_os = "dinoforge")]
pub fn futex_wake_all(futex: &Atomic<u32>) {
    use crate::ptr::null;
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            futex as *const Atomic<u32> as *const u32,
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            i32::MAX,
            null::<libc::timespec>(),
            null::<u32>(),
            0u32,
        );
    }
}

#[cfg(target_os = "fuchsia")]
pub fn futex_wait(''',
    )

    for sub in ["mutex", "rwlock", "condvar", "once", "thread_parking"]:
        p = lib_root / "std" / "src" / "sys" / "sync" / sub / "mod.rs"
        replace_once(
            p,
            '        target_os = "linux",\n        target_os = "android",',
            '        target_os = "linux",\n        target_os = "dinoforge",\n        target_os = "android",',
        )

    # 12b. std/src/sys/io/error/unix.rs: link_name = "__errno_location"
    io_err_unix = lib_root / "std" / "src" / "sys" / "io" / "error" / "unix.rs"
    replace_once(
        io_err_unix,
        '            target_os = "linux",\n            target_os = "dragonfly",',
        '            target_os = "linux",\n            target_os = "dinoforge",\n            target_os = "dragonfly",',
    )

    # 13. std/src/sys/thread/unix.rs:
    #     - set_name: clean no-op on dinoforge (avoiding /proc/self/task/comm dependency)
    #     - sleep: use clock_nanosleep(CLOCK_MONOTONIC)
    thread_unix = lib_root / "std" / "src" / "sys" / "thread" / "unix.rs"
    replace_once(
        thread_unix,
        '#[cfg(target_os = "openbsd")]\npub fn set_name(name: &CStr) {',
        '#[cfg(target_os = "dinoforge")]\npub fn set_name(_name: &CStr) {}\n\n#[cfg(target_os = "openbsd")]\npub fn set_name(name: &CStr) {',
    )
    replace_once(
        thread_unix,
        '            target_os = "linux",\n            target_os = "android",',
        '            target_os = "linux",\n            target_os = "dinoforge",\n            target_os = "android",',
    )

    # 14. unwind/src/lib.rs: link static libunwind.a (-bundle) cleanly instead of gcc_s
    unwind_lib = lib_root / "unwind" / "src" / "lib.rs"
    replace_once(
        unwind_lib,
        '#[cfg(all(target_env = "musl", not(target_abi = "pauthtest")))]',
        '''#[cfg(target_os = "dinoforge")]
#[link(name = "unwind", kind = "static", modifiers = "-bundle")]
unsafe extern "C" {}

#[cfg(all(target_env = "musl", not(target_abi = "pauthtest"), not(target_os = "dinoforge")))]''',
    )

    unwind_cargo = lib_root / "unwind" / "Cargo.toml"
    if unwind_cargo.is_file():
        txt = unwind_cargo.read_text(encoding="utf-8")
        if "dinoforge" not in txt:
            if "[lints.rust.unexpected_cfgs]" in txt:
                replace_once(
                    unwind_cargo,
                    "check-cfg = [",
                    "check-cfg = [\n    'cfg(target_os, values(\"dinoforge\"))',",
                )
            else:
                unwind_cargo.write_text(
                    txt
                    + "\n[lints.rust.unexpected_cfgs]\nlevel = \"warn\"\ncheck-cfg = [\n    'cfg(target_os, values(\"dinoforge\"))',\n]\n",
                    encoding="utf-8",
                )

    # 15. panic_unwind/src/gcc.rs: warm libunwind FDE/phdr lookup once at process startup
    #     via standard _Unwind_Backtrace so later panics after posix_spawn work reliably.
    panic_gcc = lib_root / "panic_unwind" / "src" / "gcc.rs"
    replace_once(
        panic_gcc,
        'const RUST_EXCEPTION_CLASS: uw::_Unwind_Exception_Class = u64::from_ne_bytes(*b"MOZ\\0RUST");',
        '''const RUST_EXCEPTION_CLASS: uw::_Unwind_Exception_Class = u64::from_ne_bytes(*b"MOZ\\0RUST");

#[cfg(target_os = "dinoforge")]
#[used]
#[unsafe(link_section = ".init_array")]
static DINOFORGE_UNWIND_INIT: extern "C" fn() = {
    unsafe extern "C" {
        fn _Unwind_Backtrace(
            trace: extern "C" fn(
                *mut uw::_Unwind_Context,
                *mut core::ffi::c_void,
            ) -> uw::_Unwind_Reason_Code,
            trace_argument: *mut core::ffi::c_void,
        ) -> uw::_Unwind_Reason_Code;
    }

    extern "C" fn stop_after_step(
        _ctx: *mut uw::_Unwind_Context,
        arg: *mut core::ffi::c_void,
    ) -> uw::_Unwind_Reason_Code {
        let seen = unsafe { &mut *(arg as *mut bool) };
        if *seen {
            uw::_URC_END_OF_STACK
        } else {
            *seen = true;
            uw::_URC_NO_REASON
        }
    }

    extern "C" fn init() {
        let mut seen = false;
        unsafe {
            let _ = _Unwind_Backtrace(stop_after_step, (&raw mut seen).cast());
        }
    }

    init
};''',
    )

    panic_cargo = lib_root / "panic_unwind" / "Cargo.toml"
    if panic_cargo.is_file():
        txt = panic_cargo.read_text(encoding="utf-8")
        if "dinoforge" not in txt:
            if "[lints.rust.unexpected_cfgs]" in txt:
                replace_once(
                    panic_cargo,
                    "check-cfg = [",
                    "check-cfg = [\n    'cfg(target_os, values(\"dinoforge\"))',",
                )
            else:
                panic_cargo.write_text(
                    txt
                    + "\n[lints.rust.unexpected_cfgs]\nlevel = \"warn\"\ncheck-cfg = [\n    'cfg(target_os, values(\"dinoforge\"))',\n]\n",
                    encoding="utf-8",
                )


def main() -> None:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <dst_library_dir> <overlay_library_dir>", file=sys.stderr)
        sys.exit(2)
    lib_root = Path(sys.argv[1]).resolve()
    overlay_lib = Path(sys.argv[2]).resolve()
    patch_libc(lib_root)
    patch_std_and_unwind(lib_root, overlay_lib)
    print(f"[dinoforge-rust] Applied overlay onto {lib_root}")


if __name__ == "__main__":
    main()
