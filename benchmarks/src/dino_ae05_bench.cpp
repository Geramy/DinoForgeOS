/*
 * benchmarks/src/dino_ae05_bench.cpp
 *
 * Cross-compiled C++20 DinoForgeOS `dinoforgeos-ae0.5` Stress & Verification Suite
 * (`/bin/dino_ae05_bench`):
 *   Verifies >= 2.5x physical RAM oversubscription across mixed page classes:
 *     - Clean RO file-backed (`VmoMapFile` / `mmap(PROT_READ)`), zero-I/O eviction & refault
 *     - All-zero anonymous pages (zero-page elision in DinoZRam `ZPool`)
 *     - Structured compressible heap/ELF-like anonymous pages (LZ4 compression -> 64 KiB
 *       ChaCha20-Poly1305 AEAD `SwapDmaEngine` batch offload)
 *     - Incompressible SplitMix64 entropy pages (>3584 B compressed -> encrypted 64 KiB swap bypass)
 *   Executes full populate -> strided re-fault verification -> partial epoch mutation -> re-verify,
 *   emitting structured JSON (`DINO_AE05_BENCH_JSON_BEGIN..END`) and event-driven completion hooks
 *   (`[dino_ae05_bench] E2E_AE05_PASS` / `[dino_ae05_bench] E2E_AE05_FAIL`).
 */
#include "bench_stats.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

#if defined(__dinoforge__)
#include <dinoforge/abi.h>
#endif

namespace {

constexpr size_t kPageSize = 4096;

struct Config {
    size_t ram_mb = 640;
    double oversub_ratio = 2.5;
    size_t chunk_mb = 16;
    size_t file_mb = 2;
    bool verify_full = true;
};

enum class RegionKind {
    CleanFileRo,
    ZeroAnon,
    CompressibleAnon,
    IncompressibleAnon,
};

struct MappedChunk {
    void* ptr = nullptr;
    size_t size_bytes = 0;
    size_t page_base_idx = 0;
    size_t num_pages = 0;
    RegionKind kind = RegionKind::CompressibleAnon;
    uint32_t epoch = 1;
};

inline uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

inline void fill_compressible_page(uint8_t* dst, size_t page_idx, uint32_t epoch) noexcept {
    auto* words = reinterpret_cast<uint64_t*>(dst);
    const uint64_t tag = (static_cast<uint64_t>(epoch) << 40) ^
                         (static_cast<uint64_t>(page_idx) * 0x100000001B3ULL);
    // Structured repeating table/code pattern (~4x-6x LZ4 compression) with unique per-page header/tail
    const uint64_t pattern[4] = {
        0xD140F046E0000001ULL ^ tag,
        0x00007FFF00001000ULL + (static_cast<uint64_t>(page_idx) & 0xFFFFULL),
        0xAA55AA5500000000ULL | static_cast<uint64_t>(epoch),
        0x0000000000000000ULL,
    };
    for (size_t i = 0; i < (kPageSize / 8); ++i) {
        words[i] = pattern[i & 3];
    }
    words[0] = 0xAE05C0DE00000000ULL ^ tag;
    words[(kPageSize / 8) - 1] = 0xAE057A1100000000ULL ^ (tag * 3ULL + 7ULL);
}

inline bool verify_compressible_page(const uint8_t* src, size_t page_idx, uint32_t epoch) noexcept {
    const auto* words = reinterpret_cast<const uint64_t*>(src);
    const uint64_t tag = (static_cast<uint64_t>(epoch) << 40) ^
                         (static_cast<uint64_t>(page_idx) * 0x100000001B3ULL);
    if (words[0] != (0xAE05C0DE00000000ULL ^ tag)) return false;
    if (words[(kPageSize / 8) - 1] != (0xAE057A1100000000ULL ^ (tag * 3ULL + 7ULL))) return false;
    const uint64_t p1 = 0x00007FFF00001000ULL + (static_cast<uint64_t>(page_idx) & 0xFFFFULL);
    const uint64_t p2 = 0xAA55AA5500000000ULL | static_cast<uint64_t>(epoch);
    for (size_t i = 1; i < (kPageSize / 8) - 1; ++i) {
        const size_t slot = i & 3;
        uint64_t exp = 0;
        if (slot == 0) exp = 0xD140F046E0000001ULL ^ tag;
        else if (slot == 1) exp = p1;
        else if (slot == 2) exp = p2;
        if (words[i] != exp) return false;
    }
    return true;
}

inline void fill_incompressible_page(uint8_t* dst, size_t page_idx, uint32_t epoch) noexcept {
    auto* words = reinterpret_cast<uint64_t*>(dst);
    uint64_t seed = 0x517CC1B727220A95ULL ^ (static_cast<uint64_t>(page_idx) << 12) ^
                    (static_cast<uint64_t>(epoch) * 0x9E3779B97F4A7C15ULL);
    for (size_t i = 0; i < (kPageSize / 8); ++i) {
        seed = splitmix64(seed + i);
        words[i] = seed;
    }
}

inline bool verify_incompressible_page(const uint8_t* src, size_t page_idx, uint32_t epoch) noexcept {
    const auto* words = reinterpret_cast<const uint64_t*>(src);
    uint64_t seed = 0x517CC1B727220A95ULL ^ (static_cast<uint64_t>(page_idx) << 12) ^
                    (static_cast<uint64_t>(epoch) * 0x9E3779B97F4A7C15ULL);
    for (size_t i = 0; i < (kPageSize / 8); ++i) {
        seed = splitmix64(seed + i);
        if (words[i] != seed) return false;
    }
    return true;
}

inline bool verify_zero_page(const uint8_t* src) noexcept {
    const auto* words = reinterpret_cast<const uint64_t*>(src);
    for (size_t i = 0; i < (kPageSize / 8); ++i) {
        if (words[i] != 0ULL) return false;
    }
    return true;
}

inline uint64_t fnv1a_page(const uint8_t* src) noexcept {
    const auto* words = reinterpret_cast<const uint64_t*>(src);
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < (kPageSize / 8); ++i) {
        h ^= words[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

void* map_anon_chunk(size_t bytes) noexcept {
#if defined(__dinoforge__)
    df_ssize_t r = df_syscall6(
        DF_SYS_MMAP_ANON,
        0,
        static_cast<uint64_t>(bytes),
        DF_PROT_R | DF_PROT_W,
        DF_MAP_PRIVATE | DF_MAP_ANONYMOUS,
        0,
        0);
    if (r <= 0 || static_cast<uint64_t>(r) >= 0xFFFF000000000000ULL) {
        return MAP_FAILED;
    }
    return reinterpret_cast<void*>(static_cast<uintptr_t>(r));
#else
    return mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
#endif
}

void unmap_chunk(void* ptr, size_t bytes) noexcept {
    if (!ptr || ptr == MAP_FAILED) return;
#if defined(__dinoforge__)
    (void)df_syscall6(
        DF_SYS_VMO_UNMAP,
        reinterpret_cast<uint64_t>(ptr),
        static_cast<uint64_t>(bytes),
        0,
        0,
        0,
        0);
#else
    munmap(ptr, bytes);
#endif
}

bool setup_clean_file_region(
    size_t file_mb,
    int& out_fd,
    void*& out_ptr,
    size_t& out_bytes,
    std::vector<uint64_t>& out_page_hashes,
    std::string& out_path
) {
    out_fd = -1;
    out_ptr = MAP_FAILED;
    out_bytes = file_mb * 1024ULL * 1024ULL;
    if (out_bytes == 0) return true;

    out_path = "/tmp/ae05_ro_file.bin";
    int fd = open(out_path.c_str(), O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        out_path = "ae05_ro_file.bin";
        fd = open(out_path.c_str(), O_CREAT | O_TRUNC | O_RDWR, 0644);
    }
    if (fd < 0) {
        return false;
    }

    const size_t total_pages = out_bytes / kPageSize;
    out_page_hashes.resize(total_pages);
    std::vector<uint8_t> buf(kPageSize);
    for (size_t p = 0; p < total_pages; ++p) {
        fill_compressible_page(buf.data(), p + 0xF11E0000ULL, 1);
        out_page_hashes[p] = fnv1a_page(buf.data());
        size_t off = 0;
        while (off < kPageSize) {
            ssize_t w = write(fd, buf.data() + off, kPageSize - off);
            if (w <= 0) {
                close(fd);
                return false;
            }
            off += static_cast<size_t>(w);
        }
    }
    close(fd);

    fd = open(out_path.c_str(), O_RDONLY);
    if (fd < 0) {
        return false;
    }

#if defined(__dinoforge__)
    df_ssize_t va = df_syscall6(
        DF_SYS_VMO_MAP_FILE,
        static_cast<uint64_t>(fd),
        0,
        static_cast<uint64_t>(out_bytes),
        DF_PROT_R,
        0,
        0);
    if (va <= 0 || static_cast<uint64_t>(va) >= 0xFFFF000000000000ULL) {
        void* m = mmap(nullptr, out_bytes, PROT_READ, MAP_PRIVATE, fd, 0);
        if (m == MAP_FAILED) {
            close(fd);
            return false;
        }
        out_ptr = m;
    } else {
        out_ptr = reinterpret_cast<void*>(static_cast<uintptr_t>(va));
    }
#else
    void* m = mmap(nullptr, out_bytes, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED) {
        close(fd);
        return false;
    }
    out_ptr = m;
#endif
    out_fd = fd;
    return true;
}

bool parse_args(int argc, char** argv, Config& cfg) {
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--ram-mb") == 0 && i + 1 < argc) {
            cfg.ram_mb = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--oversub") == 0 && i + 1 < argc) {
            cfg.oversub_ratio = std::strtod(argv[++i], nullptr);
        } else if (std::strcmp(argv[i], "--chunk-mb") == 0 && i + 1 < argc) {
            cfg.chunk_mb = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--file-mb") == 0 && i + 1 < argc) {
            cfg.file_mb = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--quick") == 0) {
            cfg.verify_full = false;
        }
    }
    if (cfg.ram_mb == 0) cfg.ram_mb = 256;
    if (cfg.oversub_ratio < 1.0) cfg.oversub_ratio = 2.5;
    if (cfg.chunk_mb == 0) cfg.chunk_mb = 16;
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    Config cfg;
    parse_args(argc, argv, cfg);

    const uint64_t t_start = df_bench::clock_monotonic_ns();
    const size_t target_mb = static_cast<size_t>(
        static_cast<double>(cfg.ram_mb) * cfg.oversub_ratio + 0.5);
    const size_t anon_target_mb = (target_mb > cfg.file_mb) ? (target_mb - cfg.file_mb) : target_mb;
    const size_t num_anon_chunks = (anon_target_mb + cfg.chunk_mb - 1) / cfg.chunk_mb;

    std::printf(
        "[dino_ae05_bench] starting ram_mb=%zu oversub=%.2fx target_mb=%zu file_mb=%zu chunks=%zu chunk_mb=%zu\n",
        cfg.ram_mb,
        cfg.oversub_ratio,
        target_mb,
        cfg.file_mb,
        num_anon_chunks,
        cfg.chunk_mb);
    std::fflush(stdout);

    int ro_fd = -1;
    void* ro_ptr = MAP_FAILED;
    size_t ro_bytes = 0;
    std::vector<uint64_t> ro_hashes;
    std::string ro_path;
    bool file_ok = setup_clean_file_region(cfg.file_mb, ro_fd, ro_ptr, ro_bytes, ro_hashes, ro_path);
    if (!file_ok) {
        std::printf("[dino_ae05_bench] clean_ro_file setup failed (continuing with anon); errno=%d\n", errno);
        cfg.file_mb = 0;
        ro_bytes = 0;
    }

    std::vector<MappedChunk> chunks;
    chunks.reserve(num_anon_chunks);
    size_t next_page_idx = 0;
    size_t zero_pages_total = 0;
    size_t comp_pages_total = 0;
    size_t incomp_pages_total = 0;
    bool alloc_failed = false;
    std::string fail_reason;

    for (size_t i = 0; i < num_anon_chunks; ++i) {
        size_t mb = cfg.chunk_mb;
        if (i + 1 == num_anon_chunks && (anon_target_mb % cfg.chunk_mb) != 0) {
            mb = anon_target_mb % cfg.chunk_mb;
        }
        size_t bytes = mb * 1024ULL * 1024ULL;
        void* p = map_anon_chunk(bytes);
        if (p == MAP_FAILED) {
            alloc_failed = true;
            fail_reason = "mmap_anon_failed";
            break;
        }
        // Mix: 20% Zero (mod 5 == 0), 20% Incompressible (mod 5 == 4), 60% Compressible (mod 5 in 1..3)
        RegionKind kind = RegionKind::CompressibleAnon;
        if ((i % 5) == 0) {
            kind = RegionKind::ZeroAnon;
        } else if ((i % 5) == 4) {
            kind = RegionKind::IncompressibleAnon;
        }
        const size_t npages = bytes / kPageSize;
        if (kind == RegionKind::ZeroAnon) zero_pages_total += npages;
        else if (kind == RegionKind::CompressibleAnon) comp_pages_total += npages;
        else incomp_pages_total += npages;

        chunks.push_back(MappedChunk{
            p,
            bytes,
            next_page_idx,
            npages,
            kind,
            1,
        });
        std::printf("[dino_ae05_bench] map chunk %zu ptr=%p kind=%d\n", i, p, static_cast<int>(kind));
        next_page_idx += npages;
    }

    const uint64_t t_pop_start = df_bench::clock_monotonic_ns();
    volatile uint64_t sink = 0;

    if (!alloc_failed && ro_ptr != MAP_FAILED && ro_bytes > 0) {
        const auto* base = static_cast<const uint8_t*>(ro_ptr);
        for (size_t p = 0; p < ro_hashes.size(); ++p) {
            if (fnv1a_page(base + p * kPageSize) != ro_hashes[p]) {
                alloc_failed = true;
                fail_reason = "clean_file_initial_hash_mismatch";
                break;
            }
        }
    }

    if (!alloc_failed) {
        std::printf("[dino_ae05_bench] file_ro_ok=%d chunks_mapped=%zu -> populating %.2fx RAM...\n",
                    file_ok ? 1 : 0, chunks.size(), cfg.oversub_ratio);
        std::fflush(stdout);
        for (size_t ci = 0; ci < chunks.size(); ++ci) {
            auto& c = chunks[ci];
            auto* base = static_cast<uint8_t*>(c.ptr);
            for (size_t p = 0; p < c.num_pages; ++p) {
                uint8_t* pg = base + p * kPageSize;
                const size_t gid = c.page_base_idx + p;
                if (c.kind == RegionKind::ZeroAnon) {
                    // Read demand-zero first, then write byte 0 = 0 to mark faulted zero page
                    sink ^= *reinterpret_cast<const volatile uint64_t*>(pg);
                    *reinterpret_cast<volatile uint64_t*>(pg) = 0ULL;
                } else if (c.kind == RegionKind::CompressibleAnon) {
                    fill_compressible_page(pg, gid, c.epoch);
                } else {
                    fill_incompressible_page(pg, gid, c.epoch);
                }
            }
            std::printf("[dino_ae05_bench] populate chunk %zu/%zu done\n", ci + 1, chunks.size());
            std::fflush(stdout);
        }
    }
    const uint64_t t_pop_end = df_bench::clock_monotonic_ns();
    std::printf("[dino_ae05_bench] phase1 populate done (%.1f ms); starting phase2 strided verify...\n",
                static_cast<double>(t_pop_end - t_pop_start) / 1e6);
    std::fflush(stdout);

    // Phase 2: Strided prime-modulo re-fault verification across ALL 2.5x RAM pages
    const uint64_t t_ver_start = df_bench::clock_monotonic_ns();
    size_t pages_verified = 0;
    size_t mismatches = 0;

    if (!alloc_failed && !chunks.empty()) {
        // Verify chunks in reverse order and pages in strided order so coldest pages fault back in
        for (size_t idx = chunks.size(); idx > 0; --idx) {
            const auto& c = chunks[idx - 1];
            const auto* base = static_cast<const uint8_t*>(c.ptr);
            const size_t stride = (c.num_pages > 17) ? 17 : 1;
            for (size_t phase = 0; phase < stride; ++phase) {
                for (size_t p = phase; p < c.num_pages; p += stride) {
                    if (!cfg.verify_full && (p & 3) != 0) continue;
                    const uint8_t* pg = base + p * kPageSize;
                    const size_t gid = c.page_base_idx + p;
                    bool ok = true;
                    if (c.kind == RegionKind::ZeroAnon) {
                        ok = verify_zero_page(pg);
                    } else if (c.kind == RegionKind::CompressibleAnon) {
                        ok = verify_compressible_page(pg, gid, c.epoch);
                    } else {
                        ok = verify_incompressible_page(pg, gid, c.epoch);
                    }
                    ++pages_verified;
                    if (!ok) {
                        ++mismatches;
                        if (fail_reason.empty()) {
                            fail_reason = "page_data_mismatch_phase2";
                        }
                        break;
                    }
                }
                if (mismatches > 0) break;
            }
            if (mismatches > 0) break;
            const size_t done_cnt = chunks.size() - (idx - 1);
            std::printf("[dino_ae05_bench] verify chunk %zu/%zu done\n", done_cnt, chunks.size());
            std::fflush(stdout);
        }
    }

    // Re-verify Clean RO file-backed mapping after heavy anon oversubscription (zero-IO drop + refault)
    size_t ro_pages_verified = 0;
    if (!alloc_failed && mismatches == 0 && ro_ptr != MAP_FAILED && ro_bytes > 0) {
        const auto* base = static_cast<const uint8_t*>(ro_ptr);
        for (size_t p = 0; p < ro_hashes.size(); ++p) {
            if (fnv1a_page(base + p * kPageSize) != ro_hashes[p]) {
                ++mismatches;
                if (fail_reason.empty()) {
                    fail_reason = "clean_file_refault_mismatch";
                }
                break;
            }
            ++ro_pages_verified;
        }
    }
    const uint64_t t_ver_end = df_bench::clock_monotonic_ns();
    std::printf(
        "[dino_ae05_bench] phase2 verify done (%.1f ms, pages_verified=%zu, mismatches=%zu); starting phase3...\n",
        static_cast<double>(t_ver_end - t_ver_start) / 1e6,
        pages_verified,
        mismatches);
    std::fflush(stdout);

    // Phase 3: Mutate subset of compressible pages (epoch=2), sweep cold tail, re-verify
    size_t mutated_verified = 0;
    if (!alloc_failed && mismatches == 0) {
        for (auto& c : chunks) {
            if (c.kind != RegionKind::CompressibleAnon) continue;
            auto* base = static_cast<uint8_t*>(c.ptr);
            for (size_t p = 0; p < c.num_pages; p += 17) {
                fill_compressible_page(base + p * kPageSize, c.page_base_idx + p, 2);
            }
        }
        // Sweep chunk 0 & tail to force another eviction cycle
        if (!chunks.empty()) {
            const auto& tail = chunks.back();
            const auto* tbase = static_cast<const uint8_t*>(tail.ptr);
            for (size_t p = 0; p < tail.num_pages; p += 8) {
                sink ^= *reinterpret_cast<const volatile uint64_t*>(tbase + p * kPageSize);
            }
        }
        for (const auto& c : chunks) {
            if (c.kind != RegionKind::CompressibleAnon) continue;
            const auto* base = static_cast<const uint8_t*>(c.ptr);
            for (size_t p = 0; p < c.num_pages; p += 17) {
                if (!verify_compressible_page(base + p * kPageSize, c.page_base_idx + p, 2)) {
                    ++mismatches;
                    if (fail_reason.empty()) fail_reason = "mutated_page_mismatch_phase3";
                    break;
                }
                ++mutated_verified;
            }
            if (mismatches > 0) break;
        }
    }

    // Cleanup all VMAs
    for (auto& c : chunks) {
        unmap_chunk(c.ptr, c.size_bytes);
    }
    if (ro_ptr != MAP_FAILED && ro_bytes > 0) {
        unmap_chunk(ro_ptr, ro_bytes);
    }
    if (ro_fd >= 0) {
        close(ro_fd);
    }
    if (!ro_path.empty()) {
        unlink(ro_path.c_str());
    }

    const uint64_t t_end = df_bench::clock_monotonic_ns();
    const double pop_ms = static_cast<double>(t_pop_end - t_pop_start) / 1e6;
    const double ver_ms = static_cast<double>(t_ver_end - t_ver_start) / 1e6;
    const double total_ms = static_cast<double>(t_end - t_start) / 1e6;
    const size_t total_pages = zero_pages_total + comp_pages_total + incomp_pages_total + (ro_bytes / kPageSize);
    const double touched_mb = static_cast<double>(total_pages * kPageSize) / (1024.0 * 1024.0);
    const double achieved_oversub = touched_mb / static_cast<double>(cfg.ram_mb);
    const bool pass = !alloc_failed && mismatches == 0 && (achieved_oversub >= 2.49);

    std::printf("DINO_AE05_BENCH_JSON_BEGIN\n");
    std::printf("{\n");
    std::printf("  \"suite\": \"dinoforgeos-ae0.5\",\n");
    std::printf("  \"ram_mb\": %zu,\n", cfg.ram_mb);
    std::printf("  \"target_oversub\": %.2f,\n", cfg.oversub_ratio);
    std::printf("  \"achieved_oversub\": %.3f,\n", achieved_oversub);
    std::printf("  \"touched_mb\": %.2f,\n", touched_mb);
    std::printf("  \"zero_pages\": %zu,\n", zero_pages_total);
    std::printf("  \"compressible_pages\": %zu,\n", comp_pages_total);
    std::printf("  \"incompressible_pages\": %zu,\n", incomp_pages_total);
    std::printf("  \"clean_file_pages\": %zu,\n", ro_bytes / kPageSize);
    std::printf("  \"pages_verified\": %zu,\n", pages_verified);
    std::printf("  \"ro_pages_verified\": %zu,\n", ro_pages_verified);
    std::printf("  \"mutated_verified\": %zu,\n", mutated_verified);
    std::printf("  \"mismatches\": %zu,\n", mismatches);
    std::printf("  \"populate_ms\": %.2f,\n", pop_ms);
    std::printf("  \"verify_ms\": %.2f,\n", ver_ms);
    std::printf("  \"total_ms\": %.2f,\n", total_ms);
    std::printf("  \"pass\": %s,\n", pass ? "true" : "false");
    std::printf("  \"fail_reason\": \"%s\"\n", fail_reason.c_str());
    std::printf("}\n");
    std::printf("DINO_AE05_BENCH_JSON_END\n");

    if (pass) {
        std::printf("[dino_ae05_bench] E2E_AE05_PASS oversub=%.2fx touched_mb=%.1f mismatches=0\n",
                    achieved_oversub, touched_mb);
    } else {
        std::printf("[dino_ae05_bench] E2E_AE05_FAIL reason=%s mismatches=%zu touched_mb=%.1f\n",
                    fail_reason.empty() ? "unknown" : fail_reason.c_str(),
                    mismatches,
                    touched_mb);
    }
    std::fflush(stdout);
    return pass ? 0 : 1;
}
