/*
 * DinoForgeOS Platform Backend for libuv (v1.49.2)
 *
 * Implements DinoForgeOS-specific libuv OS primitives cleanly on top of
 * musl + DinoForgeOS kernel syscalls:
 *  - Zero-fork uv_spawn via posix_spawn (DF_SYS_TASK_SPAWN_EX) + PATH lookup
 *  - Non-blocking child exit reaper via detached pthread waitpid (DF_SYS_TASK_WAIT)
 *    waking the event loop through an internal unref'd uv_async_t (DF_SYS_EVENTFD)
 *  - uv_exepath via uv_setup_args capture + DinoFS binary fallback
 *  - uv_cpu_info, uv_resident_set_memory, uv_interface_addresses (loopback fallback)
 *  - Timer-backed uv_fs_event_* watcher for DinoFS files and directories
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "uv.h"
#include "internal.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <pthread.h>
#include <sched.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <ifaddrs.h>

extern char** environ;

/* -------------------------------------------------------------------------
 * Executable Path Capture (`uv_setup_args` -> `uv_exepath`)
 * ------------------------------------------------------------------------- */
static pthread_mutex_t g_exepath_mutex = PTHREAD_MUTEX_INITIALIZER;
static char g_recorded_exepath[PATH_MAX];
static int g_has_recorded_exepath = 0;

void uv__dinoforge_record_exepath(const char* argv0) {
  struct stat st;
  if (argv0 == NULL || argv0[0] == '\0')
    return;

  pthread_mutex_lock(&g_exepath_mutex);
  if (argv0[0] == '/') {
    snprintf(g_recorded_exepath, sizeof(g_recorded_exepath), "%s", argv0);
    g_has_recorded_exepath = 1;
  } else if (strchr(argv0, '/') != NULL) {
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) != NULL) {
      snprintf(g_recorded_exepath, sizeof(g_recorded_exepath), "%s/%s", cwd, argv0);
      g_has_recorded_exepath = 1;
    }
  } else {
    char cand[PATH_MAX];
    snprintf(cand, sizeof(cand), "/bin/%s", argv0);
    if (stat(cand, &st) == 0 && S_ISREG(st.st_mode)) {
      snprintf(g_recorded_exepath, sizeof(g_recorded_exepath), "%s", cand);
      g_has_recorded_exepath = 1;
    } else {
      snprintf(g_recorded_exepath, sizeof(g_recorded_exepath), "%s", argv0);
      g_has_recorded_exepath = 1;
    }
  }
  pthread_mutex_unlock(&g_exepath_mutex);
}

int uv_exepath(char* buffer, size_t* size) {
  const char* src = NULL;
  size_t len;
  struct stat st;

  if (buffer == NULL || size == NULL || *size == 0)
    return UV_EINVAL;

  pthread_mutex_lock(&g_exepath_mutex);
  if (g_has_recorded_exepath && g_recorded_exepath[0] != '\0')
    src = g_recorded_exepath;
  else if (stat("/bin/node", &st) == 0)
    src = "/bin/node";
  else
    src = "/bin/app";

  len = strlen(src);
  if (len >= *size)
    len = *size - 1;
  memcpy(buffer, src, len);
  buffer[len] = '\0';
  *size = len;
  pthread_mutex_unlock(&g_exepath_mutex);
  return 0;
}

/* -------------------------------------------------------------------------
 * Process Title / System & CPU Introspection (Zero `/proc` Assumption)
 * ------------------------------------------------------------------------- */
void uv__set_process_title(const char* title) {
  (void) title;
}

int uv_resident_set_memory(size_t* rss) {
  char buf[1024];
  long page_sz;
  struct rusage ru;
  struct sysinfo si;

  if (rss == NULL)
    return UV_EINVAL;

  page_sz = sysconf(_SC_PAGESIZE);
  if (page_sz <= 0)
    page_sz = 4096;

  /* 1. Try /proc/self/stat (field 24 = RSS pages) if procfs is available. */
  if (uv__slurp("/proc/self/stat", buf, sizeof(buf)) == 0) {
    const char* s = strrchr(buf, ')');
    int i;
    if (s != NULL) {
      for (i = 1; i <= 22; i++) {
        s = strchr(s + 1, ' ');
        if (s == NULL)
          break;
      }
      if (s != NULL) {
        char* endp = NULL;
        long pages;
        errno = 0;
        pages = strtol(s, &endp, 10);
        if (errno == 0 && endp != s && pages >= 0) {
          *rss = (size_t) pages * (size_t) page_sz;
          return 0;
        }
      }
    }
  }

  /* 2. Try /proc/self/statm (field 2 = resident pages). */
  if (uv__slurp("/proc/self/statm", buf, sizeof(buf)) == 0) {
    char* endp = NULL;
    unsigned long total_pages;
    unsigned long res_pages;
    errno = 0;
    total_pages = strtoul(buf, &endp, 10);
    (void) total_pages;
    if (errno == 0 && endp != buf) {
      res_pages = strtoul(endp, &endp, 10);
      if (errno == 0) {
        *rss = (size_t) res_pages * (size_t) page_sz;
        return 0;
      }
    }
  }

  /* 3. Try getrusage(RUSAGE_SELF) maxrss (KiB -> bytes). */
  memset(&ru, 0, sizeof(ru));
  if (getrusage(RUSAGE_SELF, &ru) == 0 && ru.ru_maxrss > 0) {
    *rss = (size_t) ru.ru_maxrss * 1024u;
    return 0;
  }

  /* 4. Honest fallback when kernel has no per-process RSS accounting. */
  memset(&si, 0, sizeof(si));
  (void) sysinfo(&si);
  *rss = 0;
  return 0;
}

uint64_t uv_get_constrained_memory(void) {
  return 0;
}

uint64_t uv_get_available_memory(void) {
  return uv_get_free_memory();
}

int uv__get_constrained_cpu(uv__cpu_constraint* constraint) {
  (void) constraint;
  return UV_ENOSYS;
}

int uv_cpu_info(uv_cpu_info_t** ci, int* count) {
  cpu_set_t cpuset;
  long ncpu = 0;
  int n;
  int i;
  const char* default_model;
  char parsed_model[128];
  const char* model_name;
  size_t model_len;
  size_t alloc_size;
  char* model_dst;
  char proc_buf[4096];
  int speed_mhz = 0;
  int have_proc_stat = 0;
  uint64_t user_ms = 0;
  uint64_t sys_ms = 0;
  uint64_t mono_ms = 0;
  struct rusage ru;
  struct timespec proc_ts;
  struct timespec mono_ts;
  struct sysinfo si;

  if (ci == NULL || count == NULL)
    return UV_EINVAL;

  CPU_ZERO(&cpuset);
  if (sched_getaffinity(0, sizeof(cpuset), &cpuset) == 0) {
    int c = CPU_COUNT(&cpuset);
    if (c > 0)
      ncpu = c;
  }
  if (ncpu <= 0)
    ncpu = sysconf(_SC_NPROCESSORS_ONLN);
  n = (ncpu > 0 && ncpu <= 256) ? (int) ncpu : 1;

#if defined(__aarch64__)
  default_model = "DinoForgeOS AArch64";
#elif defined(__x86_64__)
  default_model = "DinoForgeOS x86_64";
#else
  default_model = "DinoForgeOS CPU";
#endif
  model_name = default_model;

  /* Query /proc/cpuinfo if available for real model and clock frequency. */
  if (uv__slurp("/proc/cpuinfo", proc_buf, sizeof(proc_buf)) == 0) {
    const char* line = proc_buf;
    while (line != NULL && *line != '\0') {
      const char* nl = strchr(line, '\n');
      size_t llen = nl ? (size_t) (nl - line) : strlen(line);
      if (llen > 12 && strncmp(line, "model name\t:", 12) == 0) {
        const char* val = line + 12;
        while (*val == ' ' || *val == '\t') val++;
        if (val < line + llen) {
          size_t vlen = (size_t) ((line + llen) - val);
          if (vlen >= sizeof(parsed_model)) vlen = sizeof(parsed_model) - 1;
          memcpy(parsed_model, val, vlen);
          parsed_model[vlen] = '\0';
          model_name = parsed_model;
        }
      } else if (llen > 9 && strncmp(line, "cpu MHz\t:", 9) == 0) {
        double mhz = strtod(line + 9, NULL);
        if (mhz > 0.0)
          speed_mhz = (int) mhz;
      }
      line = nl ? (nl + 1) : NULL;
    }
  }

  model_len = strlen(model_name) + 1;
  alloc_size = (size_t) n * sizeof(uv_cpu_info_t) + model_len;
  *ci = uv__calloc(1, alloc_size);
  if (*ci == NULL) {
    *count = 0;
    return UV_ENOMEM;
  }

  model_dst = (char*) (*ci + n);
  memcpy(model_dst, model_name, model_len);

  /* Try /proc/stat first if procfs is available. */
  if (uv__slurp("/proc/stat", proc_buf, sizeof(proc_buf)) == 0) {
    const char* line = proc_buf;
    while (line != NULL && *line != '\0') {
      unsigned cpu_idx = 0;
      unsigned long long u = 0, ni = 0, s = 0, id = 0, iow = 0, ir = 0;
      if (sscanf(line, "cpu%u %llu %llu %llu %llu %llu %llu",
                 &cpu_idx, &u, &ni, &s, &id, &iow, &ir) == 7 &&
          (int) cpu_idx < n) {
        (*ci)[cpu_idx].cpu_times.user = (uint64_t) u;
        (*ci)[cpu_idx].cpu_times.nice = (uint64_t) ni;
        (*ci)[cpu_idx].cpu_times.sys = (uint64_t) s;
        (*ci)[cpu_idx].cpu_times.idle = (uint64_t) id;
        (*ci)[cpu_idx].cpu_times.irq = (uint64_t) ir;
        have_proc_stat = 1;
      }
      line = strchr(line, '\n');
      if (line != NULL) line++;
    }
  }

  if (!have_proc_stat) {
    memset(&ru, 0, sizeof(ru));
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
      user_ms = (uint64_t) ru.ru_utime.tv_sec * 1000ULL +
                (uint64_t) ru.ru_utime.tv_usec / 1000ULL;
      sys_ms = (uint64_t) ru.ru_stime.tv_sec * 1000ULL +
               (uint64_t) ru.ru_stime.tv_usec / 1000ULL;
    } else if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &proc_ts) == 0) {
      user_ms = (uint64_t) proc_ts.tv_sec * 1000ULL +
                (uint64_t) proc_ts.tv_nsec / 1000000ULL;
    }

    if (clock_gettime(CLOCK_MONOTONIC, &mono_ts) == 0) {
      mono_ms = (uint64_t) mono_ts.tv_sec * 1000ULL +
                (uint64_t) mono_ts.tv_nsec / 1000000ULL;
    } else if (sysinfo(&si) == 0 && si.uptime > 0) {
      mono_ms = (uint64_t) si.uptime * 1000ULL;
    }
  }

  for (i = 0; i < n; i++) {
    (*ci)[i].model = model_dst;
    (*ci)[i].speed = speed_mhz;
    if (!have_proc_stat) {
      uint64_t u_per = user_ms / (uint64_t) n;
      uint64_t s_per = sys_ms / (uint64_t) n;
      (*ci)[i].cpu_times.user = u_per;
      (*ci)[i].cpu_times.nice = 0;
      (*ci)[i].cpu_times.sys = s_per;
      (*ci)[i].cpu_times.idle = (mono_ms > u_per + s_per)
                                    ? (mono_ms - u_per - s_per)
                                    : 0;
      (*ci)[i].cpu_times.irq = 0;
    }
  }

  *count = n;
  return 0;
}

static int uv__df_ifaddr_exclude(struct ifaddrs* ent, int exclude_type) {
  if (!((ent->ifa_flags & IFF_UP) && (ent->ifa_flags & IFF_RUNNING)))
    return 1;
  if (ent->ifa_addr == NULL)
    return 1;
  if (ent->ifa_addr->sa_family != AF_INET && ent->ifa_addr->sa_family != AF_INET6)
    return 1;
  return !exclude_type;
}

int uv_interface_addresses(uv_interface_address_t** addresses, int* count) {
  struct ifaddrs* addrs = NULL;
  struct ifaddrs* ent;
  uv_interface_address_t* address;

  if (addresses == NULL || count == NULL)
    return UV_EINVAL;

  *count = 0;
  *addresses = NULL;

  if (getifaddrs(&addrs) == 0 && addrs != NULL) {
    for (ent = addrs; ent != NULL; ent = ent->ifa_next) {
      if (!uv__df_ifaddr_exclude(ent, UV__EXCLUDE_IFADDR))
        (*count)++;
    }
    if (*count > 0) {
      *addresses = uv__calloc((size_t) *count, sizeof(**addresses));
      if (*addresses == NULL) {
        freeifaddrs(addrs);
        *count = 0;
        return UV_ENOMEM;
      }
      address = *addresses;
      for (ent = addrs; ent != NULL; ent = ent->ifa_next) {
        if (uv__df_ifaddr_exclude(ent, UV__EXCLUDE_IFADDR))
          continue;
        address->name = uv__strdup(ent->ifa_name ? ent->ifa_name : "eth0");
        if (ent->ifa_addr->sa_family == AF_INET6) {
          address->address.address6 = *((struct sockaddr_in6*) ent->ifa_addr);
          if (ent->ifa_netmask)
            address->netmask.netmask6 = *((struct sockaddr_in6*) ent->ifa_netmask);
        } else {
          address->address.address4 = *((struct sockaddr_in*) ent->ifa_addr);
          if (ent->ifa_netmask)
            address->netmask.netmask4 = *((struct sockaddr_in*) ent->ifa_netmask);
        }
        address->is_internal = !!(ent->ifa_flags & IFF_LOOPBACK);
        address++;
      }
      freeifaddrs(addrs);
      return 0;
    }
    freeifaddrs(addrs);
  }

  /* Fallback: report standard 127.0.0.1 loopback interface */
  *addresses = uv__calloc(1, sizeof(**addresses));
  if (*addresses == NULL)
    return UV_ENOMEM;
  *count = 1;
  (*addresses)[0].name = uv__strdup("lo");
  (*addresses)[0].is_internal = 1;
  (*addresses)[0].address.address4.sin_family = AF_INET;
  (*addresses)[0].address.address4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  (*addresses)[0].netmask.netmask4.sin_family = AF_INET;
  (*addresses)[0].netmask.netmask4.sin_addr.s_addr = htonl(0xFF000000U);
  return 0;
}

void uv_free_interface_addresses(uv_interface_address_t* addresses, int count) {
  int i;
  if (addresses == NULL)
    return;
  for (i = 0; i < count; i++)
    uv__free(addresses[i].name);
  uv__free(addresses);
}

/* -------------------------------------------------------------------------
 * Zero-Fork Process Spawning (`posix_spawn` -> `DF_SYS_TASK_SPAWN_EX`)
 * and Asynchronous `waitpid` (`DF_SYS_TASK_WAIT`) Reaper
 * ------------------------------------------------------------------------- */
typedef struct df_reap_entry_s {
  pid_t pid;
  int status;
  int done;
  uv_process_t* process;
  struct df_reaper_s* reaper;
  struct df_reap_entry_s* next;
} df_reap_entry_t;

typedef struct df_reaper_s {
  uv_loop_t* loop;
  uv_async_t async;
  int async_initialized;
  int loop_alive;
  atomic_int refcount;
  pthread_mutex_t mutex;
  df_reap_entry_t* head;
} df_reaper_t;

static pthread_mutex_t g_spawn_cwd_mutex = PTHREAD_MUTEX_INITIALIZER;

static void df_reaper_release(df_reaper_t* reaper) {
  if (atomic_fetch_sub(&reaper->refcount, 1) == 1) {
    pthread_mutex_destroy(&reaper->mutex);
    uv__free(reaper);
  }
}

static void df_reaper_async_cb(uv_async_t* handle) {
  df_reaper_t* reaper = (df_reaper_t*) handle->data;
  df_reap_entry_t* ready_list = NULL;
  df_reap_entry_t** pp;
  df_reap_entry_t* cur;

  if (reaper == NULL)
    return;

  pthread_mutex_lock(&reaper->mutex);
  pp = &reaper->head;
  while (*pp != NULL) {
    cur = *pp;
    if (cur->done) {
      *pp = cur->next;
      cur->next = ready_list;
      ready_list = cur;
    } else {
      pp = &cur->next;
    }
  }
  pthread_mutex_unlock(&reaper->mutex);

  while (ready_list != NULL) {
    uv_process_t* proc;
    int exit_status = 0;
    int term_signal = 0;

    cur = ready_list;
    ready_list = cur->next;
    proc = cur->process;

    if (proc != NULL) {
      proc->status = cur->status;
      uv__queue_remove(&proc->queue);
      uv__queue_init(&proc->queue);
      uv__handle_stop(proc);

      if (proc->exit_cb != NULL) {
        if (WIFEXITED(proc->status))
          exit_status = WEXITSTATUS(proc->status);
        if (WIFSIGNALED(proc->status))
          term_signal = WTERMSIG(proc->status);
        proc->exit_cb(proc, exit_status, term_signal);
      }
    }
    uv__free(cur);
  }
}

static void* df_reap_worker(void* arg) {
  df_reap_entry_t* entry = (df_reap_entry_t*) arg;
  df_reaper_t* reaper = entry->reaper;
  int status = 0;
  pid_t rc;

  do {
    rc = waitpid(entry->pid, &status, 0);
  } while (rc == -1 && errno == EINTR);

  pthread_mutex_lock(&reaper->mutex);
  entry->status = (rc == entry->pid) ? status : 0;
  entry->done = 1;
  if (reaper->loop_alive && reaper->async_initialized) {
    uv_async_send(&reaper->async);
  } else {
    /* Loop already closed: unlink and free entry safely */
    df_reap_entry_t** pp = &reaper->head;
    while (*pp != NULL) {
      if (*pp == entry) {
        *pp = entry->next;
        break;
      }
      pp = &(*pp)->next;
    }
    uv__free(entry);
  }
  pthread_mutex_unlock(&reaper->mutex);

  df_reaper_release(reaper);
  return NULL;
}

static df_reaper_t* df_get_or_create_reaper(uv_loop_t* loop) {
  df_reaper_t* reaper = (df_reaper_t*) loop->df_reaper;
  if (reaper != NULL)
    return reaper;

  reaper = uv__calloc(1, sizeof(*reaper));
  if (reaper == NULL)
    return NULL;

  reaper->loop = loop;
  reaper->loop_alive = 1;
  atomic_init(&reaper->refcount, 1);
  if (pthread_mutex_init(&reaper->mutex, NULL) != 0) {
    uv__free(reaper);
    return NULL;
  }

  if (uv_async_init(loop, &reaper->async, df_reaper_async_cb) != 0) {
    pthread_mutex_destroy(&reaper->mutex);
    uv__free(reaper);
    return NULL;
  }
  reaper->async.data = reaper;
  reaper->async_initialized = 1;
  uv__handle_unref((uv_handle_t*) &reaper->async);
  reaper->async.flags |= UV_HANDLE_INTERNAL;

  loop->df_reaper = reaper;
  return reaper;
}

int uv__dinoforge_process_init(uv_loop_t* loop) {
  memset(&loop->child_watcher, 0, sizeof(loop->child_watcher));
  loop->df_reaper = NULL;
  return 0;
}

void uv__dinoforge_platform_loop_delete(uv_loop_t* loop) {
  df_reaper_t* reaper = (df_reaper_t*) loop->df_reaper;
  int was_async_initialized = 0;

  if (reaper == NULL)
    return;

  pthread_mutex_lock(&reaper->mutex);
  was_async_initialized = reaper->async_initialized;
  reaper->loop_alive = 0;
  reaper->async_initialized = 0;
  reaper->loop = NULL;
  while (reaper->head != NULL) {
    df_reap_entry_t* cur = reaper->head;
    cur->process = NULL;
    if (cur->done) {
      reaper->head = cur->next;
      uv__free(cur);
    } else {
      break;
    }
  }
  pthread_mutex_unlock(&reaper->mutex);

  if (was_async_initialized) {
    uv__async_close(&reaper->async);
    uv__queue_remove(&reaper->async.handle_queue);
    uv__queue_init(&reaper->async.handle_queue);
    uv__queue_init(&reaper->async.queue);
    reaper->async.async_cb = NULL;
    reaper->async.data = NULL;
    reaper->async.loop = NULL;
  }

  loop->df_reaper = NULL;
  df_reaper_release(reaper);
}

void uv__dinoforge_process_close(uv_process_t* handle) {
  uv_loop_t* loop = handle->loop;
  df_reaper_t* reaper = (df_reaper_t*) loop->df_reaper;

  uv__queue_remove(&handle->queue);
  uv__handle_stop(handle);

  if (reaper != NULL) {
    df_reap_entry_t* cur;
    pthread_mutex_lock(&reaper->mutex);
    for (cur = reaper->head; cur != NULL; cur = cur->next) {
      if (cur->process == handle) {
        cur->process = NULL;
      }
    }
    pthread_mutex_unlock(&reaper->mutex);
  }
}

void uv__wait_children(uv_loop_t* loop) {
  (void) loop;
}

static int df_resolve_exec_path(const char* file, char out[PATH_MAX]) {
  struct stat st;
  const char* path_env;
  char* copy;
  char* tok;
  char* save = NULL;

  if (file == NULL || file[0] == '\0')
    return UV_EINVAL;

  if (strchr(file, '/') != NULL) {
    if (stat(file, &st) != 0)
      return UV__ERR(errno);
    if (S_ISDIR(st.st_mode))
      return UV_EISDIR;
    snprintf(out, PATH_MAX, "%s", file);
    return 0;
  }

  path_env = getenv("PATH");
  if (path_env == NULL || path_env[0] == '\0')
    path_env = "/bin:/usr/bin:/apps";

  copy = uv__strdup(path_env);
  if (copy == NULL)
    return UV_ENOMEM;

  for (tok = strtok_r(copy, ":", &save); tok != NULL; tok = strtok_r(NULL, ":", &save)) {
    if (tok[0] == '\0')
      continue;
    snprintf(out, PATH_MAX, "%s/%s", tok, file);
    if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) {
      uv__free(copy);
      return 0;
    }
  }

  uv__free(copy);
  return UV_ENOENT;
}

int uv__dinoforge_spawn(uv_loop_t* loop,
                        uv_process_t* process,
                        const uv_process_options_t* options,
                        int stdio_count,
                        int (*pipes)[2],
                        pid_t* pid_out) {
  char resolved_file[PATH_MAX];
  char saved_cwd[PATH_MAX];
  int have_saved_cwd = 0;
  posix_spawn_file_actions_t fa;
  int temp_fds_stack[64];
  int* temp_fds = temp_fds_stack;
  int fa_inited = 0;
  df_reaper_t* reaper;
  df_reap_entry_t* entry = NULL;
  pthread_t thr;
  pthread_attr_t attr;
  pid_t pid = -1;
  int err;
  int i;

  err = df_resolve_exec_path(options->file, resolved_file);
  if (err != 0)
    return err;

  reaper = df_get_or_create_reaper(loop);
  if (reaper == NULL)
    return UV_ENOMEM;

  if (stdio_count > (int) (sizeof(temp_fds_stack) / sizeof(temp_fds_stack[0]))) {
    temp_fds = uv__malloc((size_t) stdio_count * sizeof(int));
    if (temp_fds == NULL)
      return UV_ENOMEM;
  }
  for (i = 0; i < stdio_count; i++)
    temp_fds[i] = -1;

  err = posix_spawn_file_actions_init(&fa);
  if (err != 0) {
    if (temp_fds != temp_fds_stack)
      uv__free(temp_fds);
    return -err;
  }
  fa_inited = 1;

  /* Pass 1: relocate any source fd that sits in [0, stdio_count) at a different
   * slot (src_fd != i) to >= stdio_count so later dup2(src, j) actions cannot
   * clobber it. */
  for (i = 0; i < stdio_count; i++) {
    int flags = (i < options->stdio_count) ? (int) options->stdio[i].flags : UV_IGNORE;
    int fd = pipes[i][1];

    if ((flags & UV_IGNORE) || fd < 0)
      continue;
    if (fd < stdio_count && fd != i) {
      int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, stdio_count);
      if (dup_fd < 0) {
        err = errno ? errno : EBADF;
        for (int j = 0; j < stdio_count; j++) {
          if (temp_fds[j] >= 0) close(temp_fds[j]);
        }
        if (temp_fds != temp_fds_stack)
          uv__free(temp_fds);
        posix_spawn_file_actions_destroy(&fa);
        return -err;
      }
      temp_fds[i] = dup_fd;
    }
  }

  /* Pass 2: wire all stdio slots [0, stdio_count) including fd >= 3 (e.g. Node
   * IPC channel NODE_CHANNEL_FD=3). Keep /dev/null for ignored 0..2 only. */
  for (i = 0; i < stdio_count; i++) {
    int flags = (i < options->stdio_count) ? (int) options->stdio[i].flags : UV_IGNORE;
    int fd = pipes[i][1];

    if ((flags & UV_IGNORE) || fd < 0) {
      if (i < 3) {
        err = posix_spawn_file_actions_addopen(&fa, i, "/dev/null",
                                               i == 0 ? O_RDONLY : O_RDWR, 0);
        if (err != 0) {
          for (int j = 0; j < stdio_count; j++) {
            if (temp_fds[j] >= 0) close(temp_fds[j]);
          }
          if (temp_fds != temp_fds_stack)
            uv__free(temp_fds);
          posix_spawn_file_actions_destroy(&fa);
          return -err;
        }
      }
      continue;
    }

    int src_fd = (temp_fds[i] >= 0) ? temp_fds[i] : fd;
    if (src_fd == i) {
      (void) fcntl(src_fd, F_SETFD, 0);
    }
    err = posix_spawn_file_actions_adddup2(&fa, src_fd, i);
    if (err != 0) {
      for (int j = 0; j < stdio_count; j++) {
        if (temp_fds[j] >= 0) close(temp_fds[j]);
      }
      if (temp_fds != temp_fds_stack)
        uv__free(temp_fds);
      posix_spawn_file_actions_destroy(&fa);
      return -err;
    }
  }

  if (options->cwd != NULL && options->cwd[0] != '\0') {
    pthread_mutex_lock(&g_spawn_cwd_mutex);
    if (getcwd(saved_cwd, sizeof(saved_cwd)) != NULL)
      have_saved_cwd = 1;
    if (chdir(options->cwd) != 0) {
      int chdir_err = UV__ERR(errno);
      pthread_mutex_unlock(&g_spawn_cwd_mutex);
      for (int j = 0; j < stdio_count; j++) {
        if (temp_fds[j] >= 0) close(temp_fds[j]);
      }
      if (temp_fds != temp_fds_stack)
        uv__free(temp_fds);
      posix_spawn_file_actions_destroy(&fa);
      return chdir_err;
    }
  }

  err = posix_spawn(&pid,
                    resolved_file,
                    fa_inited ? &fa : NULL,
                    NULL,
                    options->args,
                    options->env != NULL ? options->env : environ);

  if (options->cwd != NULL && options->cwd[0] != '\0') {
    if (have_saved_cwd)
      (void) chdir(saved_cwd);
    pthread_mutex_unlock(&g_spawn_cwd_mutex);
  }

  for (int j = 0; j < stdio_count; j++) {
    if (temp_fds[j] >= 0) close(temp_fds[j]);
  }
  if (temp_fds != temp_fds_stack)
    uv__free(temp_fds);
  if (fa_inited)
    posix_spawn_file_actions_destroy(&fa);

  if (err != 0)
    return -err;

  *pid_out = pid;

  entry = uv__calloc(1, sizeof(*entry));
  if (entry == NULL)
    return 0;

  entry->pid = pid;
  entry->process = process;
  entry->reaper = reaper;

  pthread_mutex_lock(&reaper->mutex);
  entry->next = reaper->head;
  reaper->head = entry;
  atomic_fetch_add(&reaper->refcount, 1);
  pthread_mutex_unlock(&reaper->mutex);

  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&attr, 65536);
  if (pthread_create(&thr, &attr, df_reap_worker, entry) != 0) {
    pthread_mutex_lock(&reaper->mutex);
    df_reap_entry_t** pp = &reaper->head;
    while (*pp != NULL) {
      if (*pp == entry) {
        *pp = entry->next;
        break;
      }
      pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&reaper->mutex);
    uv__free(entry);
    df_reaper_release(reaper);
  }
  pthread_attr_destroy(&attr);

  return 0;
}

/* -------------------------------------------------------------------------
 * Timer-Backed `uv_fs_event` Watcher for DinoFS
 * ------------------------------------------------------------------------- */
typedef struct df_fs_watch_s {
  uv_timer_t timer;
  uv_fs_event_t* handle;
  uv_fs_event_cb cb;
  char* path;
  char* base_name;
  int has_stat;
  off_t last_size;
  time_t last_mtime;
  mode_t last_mode;
} df_fs_watch_t;

static void df_fs_watch_timer_close_cb(uv_handle_t* timer_handle) {
  df_fs_watch_t* fw = (df_fs_watch_t*) timer_handle->data;
  if (fw != NULL) {
    uv__free(fw->path);
    uv__free(fw);
  }
}

static void df_fs_watch_poll_cb(uv_timer_t* timer_handle) {
  df_fs_watch_t* fw = (df_fs_watch_t*) timer_handle->data;
  struct stat st;
  int exists;

  if (fw == NULL || fw->handle == NULL || fw->cb == NULL)
    return;

  exists = (stat(fw->path, &st) == 0);
  if (!exists) {
    if (fw->has_stat) {
      fw->has_stat = 0;
      fw->cb(fw->handle, fw->base_name, UV_RENAME, 0);
    }
    return;
  }

  if (!fw->has_stat) {
    fw->has_stat = 1;
    fw->last_size = st.st_size;
    fw->last_mtime = st.st_mtime;
    fw->last_mode = st.st_mode;
    fw->cb(fw->handle, fw->base_name, UV_RENAME, 0);
    return;
  }

  if (st.st_size != fw->last_size ||
      st.st_mtime != fw->last_mtime ||
      st.st_mode != fw->last_mode) {
    fw->last_size = st.st_size;
    fw->last_mtime = st.st_mtime;
    fw->last_mode = st.st_mode;
    fw->cb(fw->handle, fw->base_name, UV_CHANGE, 0);
  }
}

int uv_fs_event_init(uv_loop_t* loop, uv_fs_event_t* handle) {
  uv__handle_init(loop, (uv_handle_t*) handle, UV_FS_EVENT);
  handle->df_fs_watch = NULL;
  handle->wd = -1;
  handle->path = NULL;
  return 0;
}

int uv_fs_event_start(uv_fs_event_t* handle,
                      uv_fs_event_cb cb,
                      const char* path,
                      unsigned int flags) {
  df_fs_watch_t* fw;
  struct stat st;
  const char* slash;
  int err;
  (void) flags;

  if (path == NULL || cb == NULL)
    return UV_EINVAL;
  if (uv__is_active(handle))
    return UV_EINVAL;

  fw = uv__calloc(1, sizeof(*fw));
  if (fw == NULL)
    return UV_ENOMEM;

  fw->path = uv__strdup(path);
  if (fw->path == NULL) {
    uv__free(fw);
    return UV_ENOMEM;
  }

  slash = strrchr(fw->path, '/');
  fw->base_name = slash ? (char*) (slash + 1) : fw->path;
  fw->handle = handle;
  fw->cb = cb;
  if (stat(fw->path, &st) == 0) {
    fw->has_stat = 1;
    fw->last_size = st.st_size;
    fw->last_mtime = st.st_mtime;
    fw->last_mode = st.st_mode;
  }

  err = uv_timer_init(handle->loop, &fw->timer);
  if (err != 0) {
    uv__free(fw->path);
    uv__free(fw);
    return err;
  }
  fw->timer.data = fw;
  uv__handle_unref((uv_handle_t*) &fw->timer);

  err = uv_timer_start(&fw->timer, df_fs_watch_poll_cb, 250, 250);
  if (err != 0) {
    uv_close((uv_handle_t*) &fw->timer, df_fs_watch_timer_close_cb);
    return err;
  }

  handle->df_fs_watch = fw;
  handle->path = fw->path;
  handle->cb = cb;
  handle->wd = 1;
  uv__handle_start(handle);
  return 0;
}

int uv_fs_event_stop(uv_fs_event_t* handle) {
  df_fs_watch_t* fw;

  if (!uv__is_active(handle))
    return 0;

  fw = (df_fs_watch_t*) handle->df_fs_watch;
  handle->df_fs_watch = NULL;
  handle->path = NULL;
  handle->wd = -1;
  uv__handle_stop(handle);

  if (fw != NULL) {
    fw->handle = NULL;
    uv_timer_stop(&fw->timer);
    uv_close((uv_handle_t*) &fw->timer, df_fs_watch_timer_close_cb);
  }
  return 0;
}

void uv__fs_event_close(uv_fs_event_t* handle) {
  (void) uv_fs_event_stop(handle);
}

/* -------------------------------------------------------------------------
 * libuv 1.50+ Compatibility Helpers Required by Node.js v22 LTS
 * ------------------------------------------------------------------------- */
static _Thread_local char df_tls_thread_name[16];

int uv_getrusage_thread(uv_rusage_t* rusage) {
  struct timespec ts;

  if (rusage == NULL)
    return UV_EINVAL;

  memset(rusage, 0, sizeof(*rusage));
  if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0) {
    rusage->ru_utime.tv_sec = (long) ts.tv_sec;
    rusage->ru_utime.tv_usec = (long) (ts.tv_nsec / 1000L);
    return 0;
  }

  return uv_getrusage(rusage);
}

int uv_thread_setname(const char* name) {
  size_t len;

  if (name == NULL)
    return UV_EINVAL;

  len = strnlen(name, sizeof(df_tls_thread_name) - 1);
  memcpy(df_tls_thread_name, name, len);
  df_tls_thread_name[len] = '\0';
  (void) pthread_setname_np(pthread_self(), df_tls_thread_name);
  return 0;
}

int uv_thread_getname(uv_thread_t* tid, char* name, size_t size) {
  if (tid == NULL || name == NULL || size == 0)
    return UV_EINVAL;

  if (pthread_equal(*tid, pthread_self()) && df_tls_thread_name[0] != '\0') {
    snprintf(name, size, "%s", df_tls_thread_name);
    return 0;
  }

  if (pthread_getname_np(*tid, name, size) == 0)
    return 0;

  snprintf(name, size, "dinoforge");
  return 0;
}
