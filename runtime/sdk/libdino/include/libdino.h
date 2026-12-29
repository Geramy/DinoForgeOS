#pragma once
/*
 * libdino — Zero-glibc Minimal C11/POSIX Standard Runtime for DinoForgeOS.
 * Bridges standard malloc/calloc/realloc/free, errno, stdio/POSIX fds, string/formatting,
 * and BSD sockets onto DinoForgeOS capabilities.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <dinoforge/abi.h>
#include <dinoforge/window.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Ensure freestanding C++ main(argc, argv) uses C linkage for crt0 */
int main(int argc, char** argv);

/* Standard POSIX errno */
#ifndef errno
extern int errno;
#endif

#ifndef EPERM
#define EPERM   1
#endif
#ifndef ENOENT
#define ENOENT  2
#endif
#ifndef EIO
#define EIO     5
#endif
#ifndef EBADF
#define EBADF   9
#endif
#ifndef EAGAIN
#define EAGAIN  11
#endif
#ifndef ENOMEM
#define ENOMEM  12
#endif
#ifndef EACCES
#define EACCES  13
#endif
#ifndef EBUSY
#define EBUSY   16
#endif
#ifndef EINVAL
#define EINVAL  22
#endif
#ifndef EMFILE
#define EMFILE  24
#endif
#ifndef ENOSYS
#define ENOSYS  38
#endif

/* Dynamic Heap (coalescing free-list allocator backed by VmoCreate + VmoMap) */
void* malloc(size_t size);
void* aligned_alloc(size_t alignment, size_t size);
void* calloc(size_t nmemb, size_t size);
void* realloc(void* ptr, size_t new_size);
void  free(void* ptr);

/* String / Memory ops */
void*  memcpy(void* dst, const void* src, size_t n);
void*  memset(void* dst, int c, size_t n);
void*  memmove(void* dst, const void* src, size_t n);
size_t strlen(const char* s);
int    strcmp(const char* a, const char* b);
int    strncmp(const char* a, const char* b, size_t n);
char*  strchr(const char* s, int c);
char*  strstr(const char* haystack, const char* needle);

/* POSIX fd layer (fd 0/1/2 = console, fd 3+ = DinoFS files or capability sockets) */
#ifndef O_RDONLY
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR   2
#define O_CREAT  0x40
#define O_TRUNC  0x200
#endif

#ifndef SEEK_SET
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#endif

#ifndef DF_OFF_T_DEFINED
#define DF_OFF_T_DEFINED 1
typedef int64_t df_off_t;
#endif

int        df_open(const char* path, int flags);
df_ssize_t df_read(int fd, void* buf, size_t count);
df_ssize_t df_write(int fd, const void* buf, size_t count);
int        df_close(int fd);
df_off_t   df_lseek(int fd, df_off_t offset, int whence);

/* Standard POSIX file descriptor aliases */
int        open(const char* path, int flags, ...);
df_ssize_t read(int fd, void* buf, size_t count);
df_ssize_t write(int fd, const void* buf, size_t count);
int        close(int fd);
df_off_t   lseek(int fd, df_off_t offset, int whence);

/* Minimal stdio FILE* layer */
typedef struct DF_FILE {
    int fd;
    int in_use;
} DF_FILE;

typedef DF_FILE FILE;

DF_FILE* df_fopen(const char* path, const char* mode);
size_t   df_fread(void* ptr, size_t size, size_t nmemb, DF_FILE* stream);
size_t   df_fwrite(const void* ptr, size_t size, size_t nmemb, DF_FILE* stream);
int      df_fclose(DF_FILE* stream);

FILE*  fopen(const char* path, const char* mode);
size_t fread(void* ptr, size_t size, size_t nmemb, FILE* stream);
size_t fwrite(const void* ptr, size_t size, size_t nmemb, FILE* stream);
int    fclose(FILE* stream);

int df_puts(const char* s);
int df_printf(const char* fmt, ...);
int df_vsnprintf(char* buf, size_t size, const char* fmt, va_list ap);
int df_snprintf(char* buf, size_t size, const char* fmt, ...);

int puts(const char* s);
int printf(const char* fmt, ...);
int vsnprintf(char* buf, size_t size, const char* fmt, va_list ap);
int snprintf(char* buf, size_t size, const char* fmt, ...);

/* Capability Socket API + Standard BSD Socket Aliases */
int        df_socket(uint32_t proto);
int        df_connect(int sockfd, uint32_t ipv4_be, uint16_t port);
df_ssize_t df_send(int sockfd, const void* buf, size_t len);
df_ssize_t df_recv(int sockfd, void* buf, size_t len);
int        df_closesocket(int sockfd);

int        socket(uint32_t proto);
int        connect(int sockfd, uint32_t ipv4_be, uint16_t port);
df_ssize_t send(int sockfd, const void* buf, size_t len);
df_ssize_t recv(int sockfd, void* buf, size_t len);
int        closesocket(int sockfd);

#ifdef __cplusplus
}
#endif
