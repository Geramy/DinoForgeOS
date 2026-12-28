/*
 * Host verification suite for DinoForgeOS Optimal POSIX / C++23 Compatibility Shim:
 *  - Faithful in-process mock kernel syscall dispatcher covering all 11 Wave 1 syscalls
 *    (TaskWait=14, ThreadCreate=15, VmoMapFile=23, ThreadJoin=26, TaskSpawnEx=27,
 *     FaultHandlerRegister=28, PipeCreate=38, FsSeek=59, FsTruncate=60, FsGetCwd=61, FsChdir=62)
 *    plus core Fs/Vmo/Debug/Task syscalls.
 *  - Verifies unified 256-FD refcounted table, open/lseek/ftruncate/stat/fstat/pipe/dup/dup2/
 *    getcwd/chdir/mkdir/rename/unlink/opendir/readdir/closedir, zero-copy file-backed mmap(fd)
 *    with W^X enforcement, fork-free posix_spawn + waitpid, shared-address-space pthread_create/join
 *    with VMO stacks & TLS blocks, structured crash/signal bridge, thread-local errno, and LIFO atexit.
 */
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <dinoforge/posix_shim.h>

namespace {

enum MockSysNr : uint64_t {
    SYS_DEBUG_WRITE       = 0,
    SYS_TASK_EXIT         = 1,
    SYS_TASK_YIELD        = 2,
    SYS_DEBUG_READ        = 8,
    SYS_TASK_WAIT         = 14,
    SYS_THREAD_CREATE     = 15,
    SYS_VMO_CREATE        = 16,
    SYS_VMO_MAP           = 17,
    SYS_VMO_UNMAP         = 18,
    SYS_VMO_MAP_FILE      = 23,
    SYS_THREAD_JOIN       = 26,
    SYS_TASK_SPAWN_EX     = 27,
    SYS_FAULT_HANDLER_REG = 28,
    SYS_PIPE_CREATE       = 38,
    SYS_FS_OPEN           = 48,
    SYS_FS_READ           = 49,
    SYS_FS_WRITE          = 50,
    SYS_FS_CLOSE          = 51,
    SYS_FS_STAT           = 52,
    SYS_FS_LIST           = 53,
    SYS_FS_MKDIR          = 54,
    SYS_FS_UNLINK         = 55,
    SYS_FS_RENAME         = 56,
    SYS_FS_SEEK           = 59,
    SYS_FS_TRUNCATE       = 60,
    SYS_FS_GETCWD         = 61,
    SYS_FS_CHDIR          = 62,
};

struct KernelFileStat {
    uint64_t size_bytes;
    uint32_t crc32c;
    uint32_t kind; /* 1=file, 2=dir */
};

struct MockFile {
    bool is_dir = false;
    std::vector<uint8_t> data;
};

struct MockPipe {
    std::deque<uint8_t> buf;
    bool read_open = true;
    bool write_open = true;
};

enum class CapKind { File, PipeRead, PipeWrite, Vmo };

struct MockCap {
    CapKind kind = CapKind::File;
    std::string path;
    uint64_t offset = 0;
    uint32_t pipe_id = 0;
    size_t vmo_size = 0;
    void* vmo_mem = nullptr;
};

struct MockChild {
    int pid = 0;
    int polls_until_exit = 0;
    int exit_code = 0;
    bool reaped = false;
    std::string path;
    std::string argv;
    std::vector<uint8_t> envp;
    uint32_t stdin_h = 0;
    uint32_t stdout_h = 0;
    uint32_t stderr_h = 0;
};

struct MockThread {
    uint64_t tid = 0;
    uint64_t entry_pc = 0;
    uint64_t stack_top = 0;
    uint64_t tls_ptr = 0;
    uint64_t arg = 0;
    std::atomic<bool> exited{false};
    std::atomic<intptr_t> exit_val{0};
    std::thread runner;
};

struct MockKernel {
    std::mutex mu;
    std::string cwd = "/";
    std::map<std::string, MockFile> fs;
    std::map<uint32_t, MockCap> caps;
    std::map<uint32_t, MockPipe> pipes;
    std::map<void*, size_t> mapped_vmos;
    std::map<int, MockChild> children;
    std::map<uint64_t, MockThread*> threads;

    uint32_t next_cap = 10;
    uint32_t next_pipe = 1;
    int next_pid = 100;
    uint64_t next_tid = 1000;

    uint64_t fault_handler_va = 0;
    uint64_t fault_mask = 0;
    int fault_reg_calls = 0;
    int vmo_create_count = 0;
    int vmo_map_count = 0;
    int vmo_unmap_count = 0;
    int vmo_map_file_count = 0;
    int last_task_exit_code = -1;
    std::string console_out;

    void reset() {
        std::lock_guard<std::mutex> lk(mu);
        for (auto& kv : threads) {
            if (kv.second->runner.joinable()) kv.second->runner.join();
            delete kv.second;
        }
        threads.clear();
        for (auto& kv : mapped_vmos) {
            std::free(kv.first);
        }
        mapped_vmos.clear();
        cwd = "/";
        fs.clear();
        caps.clear();
        pipes.clear();
        children.clear();
        next_cap = 10;
        next_pipe = 1;
        next_pid = 100;
        next_tid = 1000;
        fault_handler_va = 0;
        fault_mask = 0;
        fault_reg_calls = 0;
        vmo_create_count = 0;
        vmo_map_count = 0;
        vmo_unmap_count = 0;
        vmo_map_file_count = 0;
        last_task_exit_code = -1;
        console_out.clear();
    }

    std::string resolve_rel(const std::string& raw) const {
        std::string full;
        if (!raw.empty() && raw[0] == '/') {
            full = raw;
        } else {
            full = (cwd == "/") ? ("/" + raw) : (cwd + "/" + raw);
        }
        std::vector<std::string> parts;
        size_t i = 0;
        while (i < full.size()) {
            while (i < full.size() && full[i] == '/') ++i;
            size_t j = i;
            while (j < full.size() && full[j] != '/') ++j;
            if (j > i) {
                std::string seg = full.substr(i, j - i);
                if (seg == "..") {
                    if (!parts.empty()) parts.pop_back();
                } else if (seg != ".") {
                    parts.push_back(seg);
                }
            }
            i = j;
        }
        std::string out;
        for (size_t k = 0; k < parts.size(); ++k) {
            if (k > 0) out.push_back('/');
            out += parts[k];
        }
        return out;
    }
};

MockKernel g_kern;
thread_local uint64_t g_current_mock_tid = 0;

df_ssize_t mock_syscall(
    uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
    uint64_t a3, uint64_t a4, uint64_t a5
) {
    (void)a4;
    (void)a5;
    switch (nr) {
        case SYS_DEBUG_WRITE: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            const char* p = reinterpret_cast<const char*>(static_cast<uintptr_t>(a0));
            g_kern.console_out.append(p, static_cast<size_t>(a1));
            return static_cast<df_ssize_t>(a1);
        }
        case SYS_TASK_EXIT: {
            if (g_current_mock_tid != 0) {
                std::lock_guard<std::mutex> lk(g_kern.mu);
                auto it = g_kern.threads.find(g_current_mock_tid);
                if (it != g_kern.threads.end()) {
                    it->second->exit_val.store(static_cast<intptr_t>(a0), std::memory_order_release);
                    it->second->exited.store(true, std::memory_order_release);
                }
                return 0;
            }
            std::lock_guard<std::mutex> lk(g_kern.mu);
            g_kern.last_task_exit_code = static_cast<int>(a0);
            return 0;
        }
        case SYS_TASK_YIELD:
            std::this_thread::yield();
            return 0;

        case SYS_FS_OPEN: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            std::string raw(reinterpret_cast<const char*>(static_cast<uintptr_t>(a0)),
                            static_cast<size_t>(a1));
            std::string rel = g_kern.resolve_rel(raw);
            uint64_t kflags = a2;
            auto it = g_kern.fs.find(rel);
            if (it == g_kern.fs.end()) {
                if ((kflags & (1u << 2)) == 0) return -DF_ENOENT;
                g_kern.fs[rel] = MockFile{false, {}};
            } else if ((kflags & (1u << 3)) != 0) {
                it->second.data.clear();
            }
            uint32_t cid = g_kern.next_cap++;
            g_kern.caps[cid] = MockCap{CapKind::File, rel, 0, 0, 0, nullptr};
            return static_cast<df_ssize_t>(cid);
        }
        case SYS_FS_READ: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            auto it = g_kern.caps.find(static_cast<uint32_t>(a0));
            if (it == g_kern.caps.end()) return -DF_EBADF;
            uint8_t* dst = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(a1));
            size_t want = static_cast<size_t>(a2);
            if (it->second.kind == CapKind::PipeRead) {
                auto& p = g_kern.pipes[it->second.pipe_id];
                if (p.buf.empty()) return p.write_open ? -DF_EAGAIN : 0;
                size_t n = std::min(want, p.buf.size());
                for (size_t i = 0; i < n; ++i) {
                    dst[i] = p.buf.front();
                    p.buf.pop_front();
                }
                return static_cast<df_ssize_t>(n);
            }
            if (it->second.kind != CapKind::File) return -DF_EBADF;
            auto fit = g_kern.fs.find(it->second.path);
            if (fit == g_kern.fs.end()) return -DF_ENOENT;
            bool use_cursor = (a3 == 0 || a3 == UINT64_MAX);
            size_t off = use_cursor ? static_cast<size_t>(it->second.offset)
                                    : static_cast<size_t>(a3);
            if (off >= fit->second.data.size()) return 0;
            size_t avail = fit->second.data.size() - off;
            size_t n = std::min(want, avail);
            std::memcpy(dst, fit->second.data.data() + off, n);
            if (use_cursor) it->second.offset += n;
            return static_cast<df_ssize_t>(n);
        }
        case SYS_FS_WRITE: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            auto it = g_kern.caps.find(static_cast<uint32_t>(a0));
            if (it == g_kern.caps.end()) return -DF_EBADF;
            const uint8_t* src = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(a1));
            size_t len = static_cast<size_t>(a2);
            if (it->second.kind == CapKind::PipeWrite) {
                auto& p = g_kern.pipes[it->second.pipe_id];
                if (!p.read_open) return -DF_EPIPE;
                for (size_t i = 0; i < len; ++i) p.buf.push_back(src[i]);
                return static_cast<df_ssize_t>(len);
            }
            if (it->second.kind != CapKind::File) return -DF_EBADF;
            auto& file = g_kern.fs[it->second.path];
            size_t pos = static_cast<size_t>(it->second.offset);
            if (pos + len > file.data.size()) file.data.resize(pos + len, 0);
            std::memcpy(file.data.data() + pos, src, len);
            it->second.offset += len;
            return static_cast<df_ssize_t>(len);
        }
        case SYS_FS_CLOSE: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            auto it = g_kern.caps.find(static_cast<uint32_t>(a0));
            if (it == g_kern.caps.end()) return -DF_EBADF;
            if (it->second.kind == CapKind::PipeRead) {
                g_kern.pipes[it->second.pipe_id].read_open = false;
            } else if (it->second.kind == CapKind::PipeWrite) {
                g_kern.pipes[it->second.pipe_id].write_open = false;
            }
            g_kern.caps.erase(it);
            return 0;
        }
        case SYS_FS_SEEK: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            auto it = g_kern.caps.find(static_cast<uint32_t>(a0));
            if (it == g_kern.caps.end() || it->second.kind != CapKind::File) return -DF_EBADF;
            int64_t delta = static_cast<int64_t>(a1);
            uint32_t whence = static_cast<uint32_t>(a2);
            int64_t base = 0;
            if (whence == DF_POSIX_SEEK_SET) base = 0;
            else if (whence == DF_POSIX_SEEK_CUR) base = static_cast<int64_t>(it->second.offset);
            else if (whence == DF_POSIX_SEEK_END) base = static_cast<int64_t>(g_kern.fs[it->second.path].data.size());
            else return -DF_EINVAL;
            int64_t next = base + delta;
            if (next < 0) return -DF_EINVAL;
            it->second.offset = static_cast<uint64_t>(next);
            return static_cast<df_ssize_t>(next);
        }
        case SYS_FS_TRUNCATE: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            auto it = g_kern.caps.find(static_cast<uint32_t>(a0));
            if (it == g_kern.caps.end() || it->second.kind != CapKind::File) return -DF_EBADF;
            g_kern.fs[it->second.path].data.resize(static_cast<size_t>(a1), 0);
            return 0;
        }
        case SYS_FS_STAT: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            std::string raw(reinterpret_cast<const char*>(static_cast<uintptr_t>(a0)),
                            static_cast<size_t>(a1));
            std::string rel = g_kern.resolve_rel(raw);
            auto it = g_kern.fs.find(rel);
            if (it == g_kern.fs.end()) return -DF_ENOENT;
            KernelFileStat ks{};
            ks.size_bytes = it->second.data.size();
            ks.crc32c = 0x12345678u;
            ks.kind = it->second.is_dir ? 2u : 1u;
            std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(a2)), &ks, sizeof(ks));
            return 0;
        }
        case SYS_FS_MKDIR: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            std::string raw(reinterpret_cast<const char*>(static_cast<uintptr_t>(a0)),
                            static_cast<size_t>(a1));
            std::string rel = g_kern.resolve_rel(raw);
            g_kern.fs[rel] = MockFile{true, {}};
            return 0;
        }
        case SYS_FS_UNLINK: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            std::string raw(reinterpret_cast<const char*>(static_cast<uintptr_t>(a0)),
                            static_cast<size_t>(a1));
            std::string rel = g_kern.resolve_rel(raw);
            auto it = g_kern.fs.find(rel);
            if (it == g_kern.fs.end()) return -DF_ENOENT;
            g_kern.fs.erase(it);
            return 0;
        }
        case SYS_FS_RENAME: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            std::string old_s(reinterpret_cast<const char*>(static_cast<uintptr_t>(a0)),
                              static_cast<size_t>(a1));
            std::string new_s(reinterpret_cast<const char*>(static_cast<uintptr_t>(a2)),
                              static_cast<size_t>(a3));
            std::string old_rel = g_kern.resolve_rel(old_s);
            std::string new_rel = g_kern.resolve_rel(new_s);
            auto it = g_kern.fs.find(old_rel);
            if (it == g_kern.fs.end()) return -DF_ENOENT;
            g_kern.fs[new_rel] = std::move(it->second);
            g_kern.fs.erase(it);
            return 0;
        }
        case SYS_FS_LIST: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            char* out = reinterpret_cast<char*>(static_cast<uintptr_t>(a0));
            size_t cap = static_cast<size_t>(a1);
            std::string dir = (a2 && a3)
                ? g_kern.resolve_rel(std::string(reinterpret_cast<const char*>(static_cast<uintptr_t>(a2)),
                                                 static_cast<size_t>(a3)))
                : "";
            std::string listing;
            for (const auto& kv : g_kern.fs) {
                const std::string& name = kv.first;
                std::string child;
                if (dir.empty()) {
                    if (name.find('/') == std::string::npos) child = name;
                } else {
                    std::string pfx = dir + "/";
                    if (name.rfind(pfx, 0) == 0) {
                        std::string rest = name.substr(pfx.size());
                        if (rest.find('/') == std::string::npos) child = rest;
                    }
                }
                if (!child.empty()) {
                    listing += child;
                    if (kv.second.is_dir) listing.push_back('/');
                    listing.push_back('\n');
                }
            }
            size_t n = std::min(cap, listing.size());
            std::memcpy(out, listing.data(), n);
            return static_cast<df_ssize_t>(n);
        }
        case SYS_FS_GETCWD: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            if (a1 < g_kern.cwd.size()) return -DF_EINVAL;
            std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(a0)),
                        g_kern.cwd.data(), g_kern.cwd.size());
            return static_cast<df_ssize_t>(g_kern.cwd.size());
        }
        case SYS_FS_CHDIR: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            std::string raw(reinterpret_cast<const char*>(static_cast<uintptr_t>(a0)),
                            static_cast<size_t>(a1));
            std::string rel = g_kern.resolve_rel(raw);
            if (rel.empty()) {
                g_kern.cwd = "/";
                return 0;
            }
            auto it = g_kern.fs.find(rel);
            if (it == g_kern.fs.end()) return -DF_ENOENT;
            if (!it->second.is_dir) return -DF_EINVAL;
            g_kern.cwd = "/" + rel;
            return 0;
        }
        case SYS_PIPE_CREATE: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            uint32_t pid = g_kern.next_pipe++;
            g_kern.pipes[pid] = MockPipe{};
            uint32_t rcap = g_kern.next_cap++;
            uint32_t wcap = g_kern.next_cap++;
            g_kern.caps[rcap] = MockCap{CapKind::PipeRead, "", 0, pid, 0, nullptr};
            g_kern.caps[wcap] = MockCap{CapKind::PipeWrite, "", 0, pid, 0, nullptr};
            uint32_t pair[2] = { rcap, wcap };
            std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(a0)), pair, sizeof(pair));
            return 0;
        }
        case SYS_VMO_CREATE: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            size_t sz = (static_cast<size_t>(a0) + 4095u) & ~static_cast<size_t>(4095u);
            uint32_t cid = g_kern.next_cap++;
            g_kern.caps[cid] = MockCap{CapKind::Vmo, "", 0, 0, sz, nullptr};
            g_kern.vmo_create_count++;
            return static_cast<df_ssize_t>(cid);
        }
        case SYS_VMO_MAP: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            auto it = g_kern.caps.find(static_cast<uint32_t>(a0));
            if (it == g_kern.caps.end() || it->second.kind != CapKind::Vmo) return -DF_EBADF;
            void* mem = nullptr;
            if (posix_memalign(&mem, 4096, it->second.vmo_size) != 0) return -DF_ENOMEM;
            std::memset(mem, 0, it->second.vmo_size);
            it->second.vmo_mem = mem;
            g_kern.mapped_vmos[mem] = it->second.vmo_size;
            g_kern.vmo_map_count++;
            return static_cast<df_ssize_t>(reinterpret_cast<uintptr_t>(mem));
        }
        case SYS_VMO_UNMAP: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            void* va = reinterpret_cast<void*>(static_cast<uintptr_t>(a0));
            auto it = g_kern.mapped_vmos.find(va);
            if (it == g_kern.mapped_vmos.end()) return -DF_EINVAL;
            std::free(it->first);
            g_kern.mapped_vmos.erase(it);
            g_kern.vmo_unmap_count++;
            return 0;
        }
        case SYS_VMO_MAP_FILE: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            uint32_t fcap = static_cast<uint32_t>(a0);
            uint64_t foff = a1;
            size_t len = static_cast<size_t>(a2);
            uint32_t prot = static_cast<uint32_t>(a3);
            if ((prot & 2u) && (prot & 4u)) return -DF_EPERM;
            auto it = g_kern.caps.find(fcap);
            if (it == g_kern.caps.end() || it->second.kind != CapKind::File) return -DF_EBADF;
            auto fit = g_kern.fs.find(it->second.path);
            if (fit == g_kern.fs.end()) return -DF_ENOENT;
            size_t sz = (len + 4095u) & ~static_cast<size_t>(4095u);
            void* mem = nullptr;
            if (posix_memalign(&mem, 4096, sz) != 0) return -DF_ENOMEM;
            std::memset(mem, 0, sz);
            if (foff < fit->second.data.size()) {
                size_t n = std::min(len, fit->second.data.size() - static_cast<size_t>(foff));
                std::memcpy(mem, fit->second.data.data() + foff, n);
            }
            g_kern.mapped_vmos[mem] = sz;
            g_kern.vmo_map_file_count++;
            return static_cast<df_ssize_t>(reinterpret_cast<uintptr_t>(mem));
        }
        case SYS_TASK_SPAWN_EX: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            df_spawn_ex_desc_t desc{};
            std::memcpy(&desc, reinterpret_cast<const void*>(static_cast<uintptr_t>(a0)), sizeof(desc));
            int pid = g_kern.next_pid++;
            MockChild ch{};
            ch.pid = pid;
            ch.polls_until_exit = 1; /* First WNOHANG poll returns EAGAIN, second reaps! */
            ch.exit_code = 42;
            ch.path.assign(reinterpret_cast<const char*>(static_cast<uintptr_t>(desc.path_ptr)),
                           static_cast<size_t>(desc.path_len));
            if (desc.argv_ptr && desc.argv_len) {
                ch.argv.assign(reinterpret_cast<const char*>(static_cast<uintptr_t>(desc.argv_ptr)),
                               static_cast<size_t>(desc.argv_len));
            }
            if (desc.envp_ptr && desc.envp_len) {
                const uint8_t* ep = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(desc.envp_ptr));
                ch.envp.assign(ep, ep + desc.envp_len);
            }
            ch.stdin_h = desc.stdin_h;
            ch.stdout_h = desc.stdout_h;
            ch.stderr_h = desc.stderr_h;
            /* If child stdout was redirected to a pipe cap, simulate child writing greeting! */
            if (desc.stdout_h != 0 && desc.stdout_h != 0xFFFFFFFFu) {
                auto cit = g_kern.caps.find(desc.stdout_h);
                if (cit != g_kern.caps.end() && cit->second.kind == CapKind::PipeWrite) {
                    const char msg[] = "spawned-ok";
                    auto& p = g_kern.pipes[cit->second.pipe_id];
                    for (size_t i = 0; i < sizeof(msg) - 1; ++i) {
                        p.buf.push_back(static_cast<uint8_t>(msg[i]));
                    }
                }
            }
            g_kern.children[pid] = std::move(ch);
            return static_cast<df_ssize_t>(pid);
        }
        case SYS_TASK_WAIT: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            int target = static_cast<int>(a0);
            auto it = (target == 0) ? g_kern.children.begin() : g_kern.children.find(target);
            if (it == g_kern.children.end() || it->second.reaped) return -DF_ENOENT;
            if (it->second.polls_until_exit > 0) {
                it->second.polls_until_exit--;
                return -DF_EAGAIN;
            }
            it->second.reaped = true;
            return static_cast<df_ssize_t>(it->second.exit_code);
        }
        case SYS_THREAD_CREATE: {
            auto* th = new MockThread();
            {
                std::lock_guard<std::mutex> lk(g_kern.mu);
                th->tid = g_kern.next_tid++;
                th->entry_pc = a0;
                th->stack_top = a1;
                th->tls_ptr = a2;
                th->arg = a3;
                g_kern.threads[th->tid] = th;
            }
            /* Verify 16-byte stack alignment and valid TLS block pointer */
            assert((th->stack_top & 15ULL) == 0);
            assert(th->tls_ptr != 0);
            uint64_t tid = th->tid;
            th->runner = std::thread([th]() {
                g_current_mock_tid = th->tid;
                using TrampFn = void (*)(void*);
                TrampFn fn = reinterpret_cast<TrampFn>(static_cast<uintptr_t>(th->entry_pc));
                fn(reinterpret_cast<void*>(static_cast<uintptr_t>(th->arg)));
                g_current_mock_tid = 0;
            });
            return static_cast<df_ssize_t>(tid);
        }
        case SYS_THREAD_JOIN: {
            MockThread* th = nullptr;
            {
                std::lock_guard<std::mutex> lk(g_kern.mu);
                auto it = g_kern.threads.find(a0);
                if (it == g_kern.threads.end()) return -DF_ENOENT;
                th = it->second;
            }
            if (!th->exited.load(std::memory_order_acquire)) {
                return -DF_EAGAIN;
            }
            if (th->runner.joinable()) th->runner.join();
            intptr_t rv = th->exit_val.load(std::memory_order_acquire);
            {
                std::lock_guard<std::mutex> lk(g_kern.mu);
                g_kern.threads.erase(a0);
            }
            delete th;
            return static_cast<df_ssize_t>(rv);
        }
        case SYS_FAULT_HANDLER_REG: {
            std::lock_guard<std::mutex> lk(g_kern.mu);
            uint64_t prev = g_kern.fault_handler_va;
            g_kern.fault_handler_va = a0;
            g_kern.fault_mask = a2;
            g_kern.fault_reg_calls++;
            return static_cast<df_ssize_t>(prev);
        }
        default:
            return -DF_ENOSYS;
    }
}

static int g_sig_hits[DF_NSIG];
static void test_sig_handler(int sig) {
    if (sig > 0 && sig < DF_NSIG) g_sig_hits[sig]++;
}

static std::vector<int> g_atexit_order;
static void atexit_first(void)  { g_atexit_order.push_back(1); }
static void atexit_second(void) { g_atexit_order.push_back(2); }
static void atexit_third(void)  { g_atexit_order.push_back(3); }

static void* thread_worker_fn(void* arg) {
    int* val = static_cast<int*>(arg);
    /* Verify thread-local df_errno() isolation */
    *df_errno() = DF_EACCES;
    assert(*df_errno() == DF_EACCES);
    *val = (*val) * 3 + 7;
    return static_cast<void*>(val);
}

int g_tests_passed = 0;

void test_open_lseek_ftruncate_stat() {
    g_kern.reset();
    df_posix_reset_state();

    int fd = df_open("/hello.txt", DF_POSIX_O_RDWR | DF_POSIX_O_CREAT | DF_POSIX_O_TRUNC);
    assert(fd >= 3);
    const char payload[] = "DinoForgeOS-POSIX-2026";
    assert(df_write(fd, payload, sizeof(payload) - 1) == static_cast<df_ssize_t>(sizeof(payload) - 1));

    assert(df_lseek(fd, 0, DF_POSIX_SEEK_SET) == 0);
    assert(df_lseek(fd, 12, DF_POSIX_SEEK_CUR) == 12);
    char tail[16] = {};
    assert(df_read(fd, tail, 5) == 5);
    assert(std::strcmp(tail, "POSIX") == 0);
    assert(df_lseek(fd, -4, DF_POSIX_SEEK_END) == static_cast<df_off_t>(sizeof(payload) - 1 - 4));
    char year[8] = {};
    assert(df_read(fd, year, 4) == 4);
    assert(std::strcmp(year, "2026") == 0);

    df_stat_t st{};
    assert(df_fstat(fd, &st) == 0);
    assert(DF_S_ISREG(st.st_mode));
    assert(st.st_size == static_cast<int64_t>(sizeof(payload) - 1));

    /* Truncate down to 11 bytes ("DinoForgeOS"), then verify stat + read */
    assert(df_ftruncate(fd, 11) == 0);
    assert(df_stat("/hello.txt", &st) == 0);
    assert(st.st_size == 11);
    assert(df_lseek(fd, 0, DF_POSIX_SEEK_SET) == 0);
    char shrunk[16] = {};
    assert(df_read(fd, shrunk, sizeof(shrunk)) == 11);
    assert(std::strcmp(shrunk, "DinoForgeOS") == 0);

    assert(df_close(fd) == 0);
    assert(df_close(fd) == -1 && *df_errno() == DF_EBADF);
    g_tests_passed++;
}

void test_pipe_and_dup2_refcounting() {
    g_kern.reset();
    df_posix_reset_state();

    int pfd[2] = {-1, -1};
    assert(df_pipe(pfd) == 0);
    assert(pfd[0] >= 3 && pfd[1] >= 3 && pfd[0] != pfd[1]);

    /* lseek on pipe must fail with ESPIPE */
    assert(df_lseek(pfd[0], 0, DF_POSIX_SEEK_CUR) == -1);
    assert(*df_errno() == DF_ESPIPE);

    /* fstat reports FIFO */
    df_stat_t pst{};
    assert(df_fstat(pfd[0], &pst) == 0);
    assert(DF_S_ISFIFO(pst.st_mode));

    /* dup & dup2 refcounting: closing original writer keeps dup'd writer alive! */
    int wdup = df_dup(pfd[1]);
    assert(wdup >= 3 && wdup != pfd[1]);
    assert(df_dup2(pfd[0], 20) == 20);
    assert(df_close(pfd[1]) == 0); /* refcount 2 -> 1; kernel pipe write end stays open! */
    assert(df_close(pfd[0]) == 0); /* refcount 2 -> 1; kernel pipe read end stays open! */

    const char msg[] = "ringbuf-ipc!";
    assert(df_write(wdup, msg, sizeof(msg) - 1) == static_cast<df_ssize_t>(sizeof(msg) - 1));
    char got[32] = {};
    assert(df_read(20, got, sizeof(got)) == static_cast<df_ssize_t>(sizeof(msg) - 1));
    assert(std::strcmp(got, msg) == 0);

    /* Closing last writer produces EOF (0 bytes) on reader */
    assert(df_close(wdup) == 0);
    assert(df_read(20, got, sizeof(got)) == 0);
    assert(df_close(20) == 0);
    g_tests_passed++;
}

void test_cwd_chdir_dir_ops() {
    g_kern.reset();
    df_posix_reset_state();

    char cwd[64] = {};
    assert(df_getcwd(cwd, sizeof(cwd)) == cwd);
    assert(std::strcmp(cwd, "/") == 0);
    assert(df_getcwd(cwd, 1) == nullptr && *df_errno() == DF_ERANGE);

    assert(df_mkdir("/work", 0755) == 0);
    assert(df_chdir("/work") == 0);
    assert(df_getcwd(cwd, sizeof(cwd)) == cwd);
    assert(std::strcmp(cwd, "/work") == 0);

    int f1 = df_open("alpha.o", DF_POSIX_O_RDWR | DF_POSIX_O_CREAT | DF_POSIX_O_TRUNC);
    assert(f1 >= 3);
    assert(df_write(f1, "OBJ1", 4) == 4);
    assert(df_close(f1) == 0);

    int f2 = df_open("beta.o", DF_POSIX_O_RDWR | DF_POSIX_O_CREAT | DF_POSIX_O_TRUNC);
    assert(f2 >= 3);
    assert(df_write(f2, "OBJ2", 4) == 4);
    assert(df_close(f2) == 0);

    assert(df_rename("beta.o", "gamma.o") == 0);

    df_DIR* dir = df_opendir("/work");
    assert(dir != nullptr);
    std::vector<std::string> names;
    while (df_dirent_t* ent = df_readdir(dir)) {
        names.emplace_back(ent->d_name);
    }
    assert(df_closedir(dir) == 0);
    assert(names.size() == 2);
    assert(names[0] == "alpha.o" && names[1] == "gamma.o");

    assert(df_unlink("alpha.o") == 0);
    df_stat_t st{};
    assert(df_stat("alpha.o", &st) == -1 && *df_errno() == DF_ENOENT);
    g_tests_passed++;
}

void test_zero_copy_mmap_file() {
    g_kern.reset();
    df_posix_reset_state();

    int fd = df_open("/libclang.a", DF_POSIX_O_RDWR | DF_POSIX_O_CREAT | DF_POSIX_O_TRUNC);
    assert(fd >= 3);
    std::vector<uint8_t> blob(8192, 0);
    for (size_t i = 0; i < blob.size(); ++i) blob[i] = static_cast<uint8_t>(i & 0xFF);
    assert(df_write(fd, blob.data(), blob.size()) == static_cast<df_ssize_t>(blob.size()));

    /* W^X violation must be rejected with DF_EPERM */
    void* bad = df_mmap_file(nullptr, 4096, DF_MMAP_PROT_READ | DF_MMAP_PROT_WRITE | DF_MMAP_PROT_EXEC,
                             DF_MMAP_PRIVATE, fd, 0);
    assert(bad == DF_MMAP_FAILED && *df_errno() == DF_EPERM);

    /* Zero-copy file-backed map at 4096-byte offset via VmoMapFile = 23 */
    void* mapped = df_mmap_file(nullptr, 4096, DF_MMAP_PROT_READ, DF_MMAP_PRIVATE, fd, 4096);
    assert(mapped != DF_MMAP_FAILED);
    assert(g_kern.vmo_map_file_count == 1);
    const uint8_t* bytes = static_cast<const uint8_t*>(mapped);
    assert(bytes[0] == 0x00 && bytes[1] == 0x01 && bytes[255] == 0xFF);

    assert(df_munmap_file(mapped, 4096) == 0);
    assert(g_kern.mapped_vmos.empty());
    assert(df_close(fd) == 0);
    g_tests_passed++;
}

void test_posix_spawn_and_waitpid() {
    g_kern.reset();
    df_posix_reset_state();

    int pipe_fds[2] = {-1, -1};
    assert(df_pipe(pipe_fds) == 0);

    df_posix_spawn_file_actions_t fa;
    assert(df_posix_spawn_file_actions_init(&fa) == 0);
    assert(df_posix_spawn_file_actions_adddup2(&fa, pipe_fds[1], DF_STDOUT_FILENO) == 0);
    assert(df_posix_spawn_file_actions_addclose(&fa, DF_STDERR_FILENO) == 0);

    char a0[] = "clang";
    char a1[] = "-O2";
    char a2[] = "main.c";
    char* argv[] = { a0, a1, a2, nullptr };
    char e0[] = "PATH=/bin";
    char e1[] = "CC=clang";
    char* envp[] = { e0, e1, nullptr };

    int child_pid = -1;
    assert(df_posix_spawn(&child_pid, "/bin/clang", &fa, argv, envp) == 0);
    assert(child_pid >= 100);
    assert(df_posix_spawn_file_actions_destroy(&fa) == 0);

    /* Verify SpawnExDesc marshaled path, argv, envp, and redirected stdout/closed stderr */
    const auto& rec = g_kern.children[child_pid];
    assert(rec.path == "/bin/clang");
    assert(rec.argv == "clang -O2 main.c");
    assert(rec.stdout_h != 0 && rec.stdout_h != 0xFFFFFFFFu);
    assert(rec.stderr_h == 0xFFFFFFFFu);
    assert(rec.envp.size() == (std::strlen(e0) + 1 + std::strlen(e1) + 1));

    /* Verify child output arrived via redirected kernel pipe */
    char out_buf[32] = {};
    assert(df_read(pipe_fds[0], out_buf, sizeof(out_buf)) == 10);
    assert(std::strcmp(out_buf, "spawned-ok") == 0);

    /* First WNOHANG poll observes running child -> returns 0; blocking waitpid reaps exit 42 */
    int status = 0;
    assert(df_waitpid(child_pid, &status, DF_WNOHANG) == 0);
    assert(df_waitpid(child_pid, &status, 0) == child_pid);
    assert(DF_WIFEXITED(status) && DF_WEXITSTATUS(status) == 42);

    assert(df_close(pipe_fds[0]) == 0);
    assert(df_close(pipe_fds[1]) == 0);
    g_tests_passed++;
}

void test_pthread_create_and_join() {
    g_kern.reset();
    df_posix_reset_state();

    *df_errno() = DF_ENOENT; /* Main thread errno must remain undisturbed */
    int input_val = 10;
    uint64_t tid = 0;
    assert(df_pthread_create(&tid, thread_worker_fn, &input_val) == 0);
    assert(tid >= 1000);
    /* Stack VMO + TLS VMO = 2 VMO creates and 2 maps */
    assert(g_kern.vmo_create_count == 2);
    assert(g_kern.vmo_map_count == 2);

    void* rv = nullptr;
    assert(df_pthread_join(tid, &rv) == 0);
    assert(rv == static_cast<void*>(&input_val));
    assert(input_val == 37);
    assert(*df_errno() == DF_ENOENT); /* Thread-local errno stayed isolated! */

    /* Stack VMO + TLS VMO must both be unmapped cleanly on join */
    assert(g_kern.vmo_unmap_count == 2);
    assert(g_kern.mapped_vmos.empty());
    g_tests_passed++;
}

void test_signals_and_fault_handler_bridge() {
    g_kern.reset();
    df_posix_reset_state();
    std::memset(g_sig_hits, 0, sizeof(g_sig_hits));

    assert(df_sigaction(DF_SIGKILL, test_sig_handler) == -1 && *df_errno() == DF_EINVAL);
    assert(df_sigaction(DF_SIGSEGV, test_sig_handler) == 0);
    assert(g_kern.fault_handler_va != 0);
    assert((g_kern.fault_mask & (1ULL << DF_SIGSEGV)) != 0);
    assert(df_sigget(DF_SIGSEGV) == test_sig_handler);

    assert(df_raise(DF_SIGSEGV) == 0);
    assert(g_sig_hits[DF_SIGSEGV] == 1);

    df_sighandler_t prev = df_signal(DF_SIGUSR1, DF_SIG_IGN);
    assert(prev == DF_SIG_DFL);
    assert(df_raise(DF_SIGUSR1) == 0);
    assert(g_sig_hits[DF_SIGUSR1] == 0);

    /* Restoring all signals to SIG_DFL clears kernel fault handler to 0 */
    assert(df_sigaction(DF_SIGSEGV, DF_SIG_DFL) == 0);
    assert(df_sigaction(DF_SIGUSR1, DF_SIG_DFL) == 0);
    assert(g_kern.fault_handler_va == 0);
    assert(g_kern.fault_mask == 0);
    g_tests_passed++;
}

void test_atexit_lifo_and_abi_layout() {
    g_kern.reset();
    df_posix_reset_state();
    g_atexit_order.clear();

    static_assert(sizeof(df_spawn_ex_desc_t) == 64, "SpawnExDesc ABI must be 64 bytes");
    assert(df_atexit(nullptr) == -1 && *df_errno() == DF_EINVAL);
    assert(df_atexit(atexit_first) == 0);
    assert(df_atexit(atexit_second) == 0);
    assert(df_atexit(atexit_third) == 0);

    df_exit(7);
    assert(g_atexit_order.size() == 3);
    assert(g_atexit_order[0] == 3 && g_atexit_order[1] == 2 && g_atexit_order[2] == 1);
    assert(g_kern.last_task_exit_code == 7);
    g_tests_passed++;
}

} // namespace

int main() {
    df_posix_set_mock_syscall(mock_syscall);

    test_open_lseek_ftruncate_stat();
    test_pipe_and_dup2_refcounting();
    test_cwd_chdir_dir_ops();
    test_zero_copy_mmap_file();
    test_posix_spawn_and_waitpid();
    test_pthread_create_and_join();
    test_signals_and_fault_handler_bridge();
    test_atexit_lifo_and_abi_layout();

    g_kern.reset();
    std::printf("[sysroot-posix] ALL %d test suites PASSED (0 warnings, 11/11 Wave 1 syscalls verified)!\n",
                g_tests_passed);
    return 0;
}
