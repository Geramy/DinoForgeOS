// DinoForgeOS platform support for V8:
// - Strict W^X JIT memory management (PROT_R|PROT_W <-> PROT_R|PROT_X via VmoProtect)
// - Main-thread stack top detection avoiding musl pthread_getattr_np mremap loop

#ifdef __dinoforge__

#include "src/base/platform/platform-dinoforge.h"

#include <pthread.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <unordered_map>
#include <vector>

namespace v8 {
namespace base {

namespace {

long df_raw_syscall3(long nr, long a0, long a1, long a2) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = nr;
  register long x0 __asm__("x0") = a0;
  register long x1 __asm__("x1") = a1;
  register long x2 __asm__("x2") = a2;
  __asm__ __volatile__("svc #0"
                       : "+r"(x0)
                       : "r"(x8), "r"(x1), "r"(x2)
                       : "memory", "cc");
  return x0;
#elif defined(__x86_64__)
  long ret;
  __asm__ __volatile__("syscall"
                       : "=a"(ret)
                       : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
                       : "rcx", "r11", "memory");
  return ret;
#else
  (void)nr; (void)a0; (void)a1; (void)a2;
  return -1;
#endif
}

void df_dbg_str(const char* s) {
  size_t n = 0;
  while (s[n]) n++;
  df_raw_syscall3(0L, reinterpret_cast<long>(s), static_cast<long>(n), 0L);
}

void df_dbg_hex(uint64_t v) {
  char buf[19];
  buf[0] = '0';
  buf[1] = 'x';
  for (int i = 0; i < 16; ++i) {
    unsigned d = static_cast<unsigned>((v >> ((15 - i) * 4)) & 0xFU);
    buf[2 + i] = static_cast<char>(d < 10 ? ('0' + d) : ('a' + d - 10));
  }
  buf[18] = '\0';
  df_dbg_str(buf);
}

int g_fault_busy = 0;

struct DfFaultCtx {
  uint64_t fault_va;
  uint64_t fault_code;
  uint64_t pc;
  uint64_t sp;
  uint64_t lr;
  uint64_t _pad;
};

void df_fault_handler(uint64_t va, uint64_t code, uint64_t pc, const void* ctx_p) {
  for (int wait_iters = 0;
       __atomic_exchange_n(&g_fault_busy, 1, __ATOMIC_ACQ_REL) != 0;
       ++wait_iters) {
    if (wait_iters >= 10000) {
      df_raw_syscall3(1L, 139L, 0L, 0L);
      for (;;) {}
    }
    df_raw_syscall3(2L, 0L, 0L, 0L);
  }
  df_dbg_str("\n[df] FAULT va=");
  df_dbg_hex(va);
  df_dbg_str(" code=");
  df_dbg_hex(code);
  df_dbg_str(" pc=");
  df_dbg_hex(pc);
#if defined(__aarch64__)
  if (ctx_p != nullptr) {
    const auto* ctx = reinterpret_cast<const DfFaultCtx*>(ctx_p);
    df_dbg_str(" sp=");
    df_dbg_hex(ctx->sp);
    df_dbg_str(" lr=");
    df_dbg_hex(ctx->lr);
  }
#else
  (void)ctx_p;
#endif
  df_dbg_str("\n");
  df_raw_syscall3(1L, 139L, 0L, 0L);
  for (;;) {}
}

constexpr uintptr_t kWxPageSize = 4096;

struct JitRange {
  uintptr_t start;
  uintptr_t end;
};

pthread_mutex_t g_wx_mutex = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, uint32_t>* g_wx_page_depth = nullptr;

pthread_t g_main_thread;
bool g_main_thread_recorded = false;

__attribute__((constructor(101))) void RecordMainThread() {
  df_raw_syscall3(28L,
                  reinterpret_cast<long>(&df_fault_handler),
                  0L,
                  ~0L);
  g_main_thread = pthread_self();
  g_main_thread_recorded = true;
}

std::unordered_map<uintptr_t, uint32_t>& PageDepthMap() {
  if (g_wx_page_depth == nullptr) {
    g_wx_page_depth = new std::unordered_map<uintptr_t, uint32_t>();
  }
  return *g_wx_page_depth;
}

void AlignPageRange(uintptr_t addr, size_t size, uintptr_t* p_start, uintptr_t* p_end) {
  uintptr_t start = addr & ~(kWxPageSize - 1);
  uintptr_t raw_end = addr + size;
  if (raw_end < addr) {
    raw_end = ~uintptr_t{0} & ~(kWxPageSize - 1);
  }
  uintptr_t end = (raw_end + (kWxPageSize - 1)) & ~(kWxPageSize - 1);
  *p_start = start;
  *p_end = end;
}

void WxAbort(const char* tag, uintptr_t addr, size_t len, int prot, int err) {
  df_dbg_str(tag);
  df_dbg_str(" addr=");
  df_dbg_hex(addr);
  df_dbg_str(" len=");
  df_dbg_hex(len);
  df_dbg_str(" prot=");
  df_dbg_hex(static_cast<uint64_t>(prot));
  df_dbg_str(" errno=");
  df_dbg_hex(static_cast<uint64_t>(err));
  df_dbg_str("\n");
  __builtin_trap();
}

}  // namespace

void DinoForgeWxBeginWriteRange(uintptr_t addr, size_t size) {
  if (size == 0) return;
  uintptr_t p_start = 0, p_end = 0;
  AlignPageRange(addr, size, &p_start, &p_end);
  if (p_end <= p_start) return;

  pthread_mutex_lock(&g_wx_mutex);
  auto& map = PageDepthMap();
  uintptr_t run_start = 0;
  size_t run_len = 0;

  for (uintptr_t p = p_start; p < p_end; p += kWxPageSize) {
    uint32_t& depth = map[p];
    depth++;
    if (depth == 1) {
      if (run_len == 0) {
        run_start = p;
        run_len = kWxPageSize;
      } else {
        run_len += kWxPageSize;
      }
    } else if (run_len > 0) {
      if (mprotect(reinterpret_cast<void*>(run_start), run_len,
                   PROT_READ | PROT_WRITE) != 0) {
        int err = errno;
        pthread_mutex_unlock(&g_wx_mutex);
        WxAbort("[v8-df] WxBeginWrite mprotect failed", run_start, run_len,
                PROT_READ | PROT_WRITE, err);
      }
      run_len = 0;
    }
  }
  if (run_len > 0) {
    if (mprotect(reinterpret_cast<void*>(run_start), run_len,
                 PROT_READ | PROT_WRITE) != 0) {
      int err = errno;
      pthread_mutex_unlock(&g_wx_mutex);
      WxAbort("[v8-df] WxBeginWrite mprotect failed", run_start, run_len,
              PROT_READ | PROT_WRITE, err);
    }
  }
  pthread_mutex_unlock(&g_wx_mutex);
}

void DinoForgeWxEndWriteRange(uintptr_t addr, size_t size) {
  if (size == 0) return;
  uintptr_t p_start = 0, p_end = 0;
  AlignPageRange(addr, size, &p_start, &p_end);
  if (p_end <= p_start) return;

  pthread_mutex_lock(&g_wx_mutex);
  auto& map = PageDepthMap();
  uintptr_t run_start = 0;
  size_t run_len = 0;

  for (uintptr_t p = p_start; p < p_end; p += kWxPageSize) {
    auto it = map.find(p);
    if (it == map.end()) continue;
    if (it->second > 1) {
      it->second--;
      if (run_len > 0) {
        if (mprotect(reinterpret_cast<void*>(run_start), run_len,
                     PROT_READ | PROT_EXEC) != 0) {
          int err = errno;
          pthread_mutex_unlock(&g_wx_mutex);
          WxAbort("[v8-df] WxEndWrite mprotect failed", run_start, run_len,
                  PROT_READ | PROT_EXEC, err);
        }
        run_len = 0;
      }
    } else {
      map.erase(it);
      if (run_len == 0) {
        run_start = p;
        run_len = kWxPageSize;
      } else {
        run_len += kWxPageSize;
      }
    }
  }
  if (run_len > 0) {
    if (mprotect(reinterpret_cast<void*>(run_start), run_len,
                 PROT_READ | PROT_EXEC) != 0) {
      int err = errno;
      pthread_mutex_unlock(&g_wx_mutex);
      WxAbort("[v8-df] WxEndWrite mprotect failed", run_start, run_len,
              PROT_READ | PROT_EXEC, err);
    }
  }
  pthread_mutex_unlock(&g_wx_mutex);
}

void DinoForgeWxClearRange(uintptr_t addr, size_t size) {
  if (size == 0) return;
  uintptr_t p_start = 0, p_end = 0;
  AlignPageRange(addr, size, &p_start, &p_end);
  if (p_end <= p_start) return;

  pthread_mutex_lock(&g_wx_mutex);
  if (g_wx_page_depth != nullptr && !g_wx_page_depth->empty()) {
    for (uintptr_t p = p_start; p < p_end; p += kWxPageSize) {
      g_wx_page_depth->erase(p);
    }
  }
  pthread_mutex_unlock(&g_wx_mutex);
}

int DinoForgeWxApplyExecProtect(uintptr_t addr, size_t size) {
  if (size == 0) return 0;
  uintptr_t p_start = 0, p_end = 0;
  AlignPageRange(addr, size, &p_start, &p_end);
  if (p_end <= p_start) return 0;

  pthread_mutex_lock(&g_wx_mutex);
  if (g_wx_page_depth == nullptr || g_wx_page_depth->empty()) {
    int rc = mprotect(reinterpret_cast<void*>(p_start), p_end - p_start,
                      PROT_READ | PROT_EXEC);
    int saved = errno;
    pthread_mutex_unlock(&g_wx_mutex);
    errno = saved;
    return rc;
  }

  auto& map = *g_wx_page_depth;
  uintptr_t run_start = p_start;
  size_t run_len = 0;
  int run_prot = 0;

  for (uintptr_t p = p_start; p < p_end; p += kWxPageSize) {
    auto it = map.find(p);
    int want_prot = (it != map.end() && it->second > 0)
                        ? (PROT_READ | PROT_WRITE)
                        : (PROT_READ | PROT_EXEC);
    if (run_len == 0) {
      run_start = p;
      run_len = kWxPageSize;
      run_prot = want_prot;
    } else if (want_prot == run_prot) {
      run_len += kWxPageSize;
    } else {
      if (mprotect(reinterpret_cast<void*>(run_start), run_len, run_prot) != 0) {
        int saved = errno;
        pthread_mutex_unlock(&g_wx_mutex);
        errno = saved;
        return -1;
      }
      run_start = p;
      run_len = kWxPageSize;
      run_prot = want_prot;
    }
  }
  int rc = 0;
  int saved = 0;
  if (run_len > 0) {
    rc = mprotect(reinterpret_cast<void*>(run_start), run_len, run_prot);
    saved = errno;
  }
  pthread_mutex_unlock(&g_wx_mutex);
  errno = saved;
  return rc;
}

bool DinoForgeIsMainThread() {
  if (!g_main_thread_recorded) {
    g_main_thread = pthread_self();
    g_main_thread_recorded = true;
    return true;
  }
  return pthread_equal(pthread_self(), g_main_thread) != 0;
}

void* DinoForgeMainThreadStackStart() {
  // DinoForgeOS kernel maps the main thread stack directly below USER_VA_MAX.
  return reinterpret_cast<void*>(uintptr_t{0x00007FFF00000000ULL});
}

namespace {
struct TrackedVma {
  uintptr_t kstart;
  uintptr_t kend;
  std::vector<JitRange> live;
};

pthread_mutex_t g_mmap_mutex = PTHREAD_MUTEX_INITIALIZER;
std::vector<TrackedVma>* g_tracked_vmas = nullptr;

std::vector<TrackedVma>& TrackedVmas() {
  if (g_tracked_vmas == nullptr) {
    g_tracked_vmas = new std::vector<TrackedVma>();
  }
  return *g_tracked_vmas;
}
}  // namespace

void DinoForgeTrackMmap(void* addr, size_t size) {
  if (addr == nullptr || size == 0) return;
  uintptr_t start = reinterpret_cast<uintptr_t>(addr);
  uintptr_t end = start + size;
  pthread_mutex_lock(&g_mmap_mutex);
  TrackedVmas().push_back({start, end, {{start, end}}});
  pthread_mutex_unlock(&g_mmap_mutex);
}

int DinoForgeMunmapSafe(void* addr, size_t size) {
  if (addr == nullptr || size == 0) return 0;
  uintptr_t start = reinterpret_cast<uintptr_t>(addr);
  uintptr_t end = start + size;

  pthread_mutex_lock(&g_mmap_mutex);
  auto& vmas = TrackedVmas();
  bool matched_any = false;
  int rc = 0;

  for (size_t i = 0; i < vmas.size();) {
    auto& tv = vmas[i];
    if (tv.kend <= start || tv.kstart >= end) {
      ++i;
      continue;
    }
    matched_any = true;
    uintptr_t ov_start = std::max(start, tv.kstart);
    uintptr_t ov_end = std::min(end, tv.kend);

    std::vector<JitRange> next_live;
    next_live.reserve(tv.live.size());
    for (const auto& r : tv.live) {
      if (r.end <= ov_start || r.start >= ov_end) {
        next_live.push_back(r);
      } else {
        if (r.start < ov_start) next_live.push_back({r.start, ov_start});
        if (r.end > ov_end) next_live.push_back({ov_end, r.end});
      }
    }
    tv.live.swap(next_live);

    if (tv.live.empty()) {
      uintptr_t ks = tv.kstart;
      uintptr_t ke = tv.kend;
      vmas.erase(vmas.begin() + static_cast<ptrdiff_t>(i));
      if (munmap(reinterpret_cast<void*>(ks), ke - ks) != 0) {
        rc = -1;
      }
    } else {
      (void)mprotect(reinterpret_cast<void*>(ov_start), ov_end - ov_start,
                     PROT_NONE);
      ++i;
    }
  }
  pthread_mutex_unlock(&g_mmap_mutex);

  if (!matched_any) {
    return munmap(addr, size);
  }
  return rc;
}

}  // namespace base
}  // namespace v8

#endif  // __dinoforge__
