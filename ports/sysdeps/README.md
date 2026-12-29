# DinoForgeOS Core Sysdeps (`ports/sysdeps`)

Cross-compiled upstream system libraries and CLI tools for `aarch64-unknown-dinoforge` and `x86_64-unknown-dinoforge`, built against `runtime/sdk/sysroot/{aarch64,x86_64}` (`musl` + `/lib/ld-dino.so` + LLVM `compiler-rt` + Mozilla `NSS 3.101.4` / `NSPR 4.35.0`).

## Included Packages

1. **`zlib` (`1.3.1`)**: `libz.a`, `libz.so.1.3.1`, headers (`zlib.h`, `zconf.h`), `zlib.pc`.
2. **`expat` (`2.6.4`)**: `libexpat.a`, `libexpat.so.1.10.0`, headers (`expat.h`, `expat_external.h`, `expat_config.h`), `expat.pc`, `bin/xmlwf`.
3. **`pcre2` (`10.44`)**: `libpcre2-{8,16,32,posix}.{a,so}`, W^X-compliant SLJIT (`SLJIT_WX_EXECUTABLE_ALLOCATOR=1`), headers (`pcre2.h`, `pcre2posix.h`), `libpcre2-*.pc`, `bin/{pcre2grep,pcre2test}`.
4. **`curl` (`7.88.1`)**: `libcurl.{a,so.4.8.0}`, `bin/curl`, `bin/curl-config`, `libcurl.pc`, backed by **NSS 3.101.4 TLS 1.3** (`libssl3.so`, `libnss3.so`, `libnssutil3.so`, `libsmime3.so`, `libnspr4.so`, `libplc4.so`, `libplds4.so`) and **`/etc/ssl/certs/ca-certificates.crt`** via direct X.509 PEM CA bundle loading (`curl/patches/0001-curl-nss-dinoforge.patch`).

## Build & Verify

```bash
# Build all 4 sysdeps for both aarch64 and x86_64 into ports/sysdeps/out/{aarch64,x86_64}/
./ports/sysdeps/scripts/build-all.sh all

# Verify ELF64 machine headers, /lib/ld-dino.so PT_INTERP, GNU_RELRO, GNU_HASH, DT_RELR,
# NSS TLS 1.3 symbols, CA bundle default path, and compile+link smoke binary
./ports/sysdeps/scripts/verify-elf.sh all

# Stage sysdeps + OpenSSH into a rootfs directory (e.g. during image packing)
./ports/sysdeps/scripts/stage-rootfs.sh aarch64 <rootfs_dir>
```
