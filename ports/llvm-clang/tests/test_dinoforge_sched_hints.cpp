/*
 * Host & Cross-Toolchain Verification Suite for `-fdinoforge-sched-hints`
 * and `.dinoforge.sched` (`DFSC` v1) instrumentation:
 *
 *  1. Validates `DFSC` v1 binary format constants, `PreemptControlPage` ABI
 *     offsets/sizes (`dinoforge/runtime/abi/src/sched.rs`), and Castagnoli
 *     CRC32C (`0x82F63B78`).
 *  2. Validates `ports/llvm-clang/patches/0004-llvm-clang-dinoforge-sched-hints.patch`,
 *     `passes/DinoForgeSchedHints.{h,cpp}`, `tools/dinoforge-sched-finalize.cpp`,
 *     and `ports/rust-dinoforge/bin/dinoforge-{rustc,lld}` wiring on disk.
 *  3. Compiles and executes a live host C++23 program with the real
 *     `DinoForgeSchedHints` LLVM pass plugin (`libDinoForgeSchedHints-llvm21.dylib`,
 *     plus in-tree `-fdinoforge-sched-hints` when `host-llvm-build/bin/clang++`
 *     is built) and asserts:
 *       - `__df_preempt_ctl_ptr` defaults to a valid v1 `PreemptControlPage`
 *         (`version == 1`, `struct_size == 128`).
 *       - `std::mutex` critical section increments `in_critical_section` on lock
 *         and clears it on unlock.
 *       - Setting `preempt_requested = 1` inside a critical section does NOT
 *         yield before unlock, and triggers `__df_yield_safepoint_thunk`
 *         (`yield_seq_hint += 1`) immediately at the post-unlock safe point.
 *       - Outer loop back-edges poll `preempt_requested` and trigger
 *         `__df_yield_safepoint_thunk` cooperatively.
 *  4. Measures uncontended single-threaded overhead of tight SIMD loops and
 *     outer-over-SIMD loops at `-O2` (baseline vs instrumented) and asserts
 *     `< 1.0%` overhead (zero instrumentation inside tight inner SIMD loops).
 */
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr uint32_t DF_SCHED_MAGIC = 0x43534644u; // "DFSC"
constexpr uint16_t DF_SCHED_VERSION = 1u;
constexpr size_t DF_SCHED_HEADER_SIZE = 64u;
constexpr size_t DF_SCHED_RANGE_SIZE = 24u;
constexpr size_t DF_SCHED_SAFE_POINT_SIZE = 16u;
constexpr size_t DF_SCHED_CHECKSUM_OFFSET = 36u;

constexpr size_t DF_PREEMPT_PAGE_SIZE = 128u;
constexpr size_t DF_PREEMPT_PAGE_ALIGN = 64u;
constexpr size_t DF_OFFSET_PREEMPT_REQ = 0u;
constexpr size_t DF_OFFSET_VERSION = 32u;
constexpr size_t DF_OFFSET_STRUCT_SIZE = 36u;
constexpr size_t DF_OFFSET_IN_CRIT = 64u;
constexpr size_t DF_OFFSET_YIELD_SEQ = 80u;

struct SchedHeaderCheck {
    uint32_t magic;
    uint16_t version;
    uint16_t profile;
    uint32_t flags;
    uint32_t reserved0;
    uint64_t image_base;
    uint32_t crit_count;
    uint32_t safe_point_count;
    uint32_t sched_hint_count;
    uint32_t crc32c;
    uint64_t crit_offset;
    uint64_t sp_offset;
    uint64_t total_size;
};
static_assert(sizeof(SchedHeaderCheck) == DF_SCHED_HEADER_SIZE,
              "DFSC header must be 64 bytes");

struct SchedCritRangeCheck {
    uint64_t start_pc;
    uint64_t end_pc;
    uint32_t flags;
    uint32_t max_hold_us;
};
static_assert(sizeof(SchedCritRangeCheck) == DF_SCHED_RANGE_SIZE,
              "SchedCriticalRange must be 24 bytes");

struct SchedSafePointCheck {
    uint64_t pc;
    uint32_t cost_hint;
    uint32_t flags;
};
static_assert(sizeof(SchedSafePointCheck) == DF_SCHED_SAFE_POINT_SIZE,
              "SchedSafePoint must be 16 bytes");

struct alignas(DF_PREEMPT_PAGE_ALIGN) PreemptPageCheck {
    uint32_t preempt_requested;
    uint32_t reason;
    uint64_t deadline_ns;
    uint64_t cpu_id;
    uint64_t quantum_remaining_ns;
    uint32_t version;
    uint32_t struct_size;
    uint8_t reserved0[24];
    uint32_t in_critical_section;
    uint32_t pad0;
    uint64_t last_safe_point_pc;
    uint64_t yield_seq_hint;
    uint8_t reserved1[40];
};
static_assert(sizeof(PreemptPageCheck) == DF_PREEMPT_PAGE_SIZE,
              "PreemptControlPage must be 128 bytes");
static_assert(alignof(PreemptPageCheck) == DF_PREEMPT_PAGE_ALIGN,
              "PreemptControlPage must be 64-byte aligned");
static_assert(offsetof(PreemptPageCheck, preempt_requested) == DF_OFFSET_PREEMPT_REQ);
static_assert(offsetof(PreemptPageCheck, version) == DF_OFFSET_VERSION);
static_assert(offsetof(PreemptPageCheck, struct_size) == DF_OFFSET_STRUCT_SIZE);
static_assert(offsetof(PreemptPageCheck, in_critical_section) == DF_OFFSET_IN_CRIT);
static_assert(offsetof(PreemptPageCheck, yield_seq_hint) == DF_OFFSET_YIELD_SEQ);

uint32_t crc32c(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

std::string readFileText(const fs::path &p) {
    std::ifstream ifs(p);
    assert(ifs.is_open() && "Failed to open file");
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

fs::path findRepoRoot() {
    fs::path cur = fs::current_path();
    while (!cur.empty()) {
        if (fs::exists(cur / "ports" / "llvm-clang" / "passes" / "DinoForgeSchedHints.cpp"))
            return cur;
        fs::path parent = cur.parent_path();
        if (parent == cur)
            break;
        cur = parent;
    }
    assert(false && "Must run from inside DinoForgeOS repository");
    return {};
}

std::string shellQuote(const fs::path &p) {
    std::string s = p.string();
    std::string out = "'";
    for (char c : s) {
        if (c == '\'')
            out += "'\\''";
        else
            out += c;
    }
    out += "'";
    return out;
}

std::string runAndCapture(const std::string &cmd) {
    FILE *fp = popen(cmd.c_str(), "r");
    assert(fp != nullptr && "popen failed");
    std::string out;
    std::array<char, 4096> buf{};
    while (size_t n = std::fread(buf.data(), 1, buf.size(), fp)) {
        out.append(buf.data(), n);
    }
    int rc = pclose(fp);
    if (rc != 0) {
        std::fprintf(stderr, "Command failed (rc=%d): %s\nOutput:\n%s\n",
                     rc, cmd.c_str(), out.c_str());
        assert(false && "Subcommand failed");
    }
    return out;
}

void testAbiAndChecksums() {
    const uint8_t vec[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    uint32_t c = crc32c(vec, sizeof(vec));
    assert(c == 0xE3069283u);
    assert(DF_SCHED_MAGIC == 0x43534644u);
    assert(DF_SCHED_VERSION == 1u);
    assert(DF_SCHED_CHECKSUM_OFFSET == 36u);
    std::puts("[sched-hints-test] ABI layout + CRC32C vector checks PASSED");
}

void testArtifactsAndPatch0004(const fs::path &repoRoot) {
    fs::path patch4 = repoRoot / "ports" / "llvm-clang" / "patches" /
                      "0004-llvm-clang-dinoforge-sched-hints.patch";
    assert(fs::exists(patch4));
    std::string p4 = readFileText(patch4);
    assert(p4.find("fdinoforge_sched_hints") != std::string::npos);
    assert(p4.find("DinoForgeSchedHintsPass") != std::string::npos);
    assert(p4.find("DinoForgeSchedSection") != std::string::npos);
    assert(p4.find("Options.td") != std::string::npos);
    assert(p4.find("BackendUtil.cpp") != std::string::npos);
    assert(p4.find("lld/ELF/Writer.cpp") != std::string::npos);

    fs::path passCpp = repoRoot / "ports" / "llvm-clang" / "passes" / "DinoForgeSchedHints.cpp";
    std::string passSrc = readFileText(passCpp);
    assert(passSrc.find("isRustMutexLockContended") != std::string::npos);
    assert(passSrc.find("isRustMutexWake") != std::string::npos);
    assert(passSrc.find("mov x1, x30") != std::string::npos);
    assert(passSrc.find("movl $$127, %eax") != std::string::npos);

    fs::path rustcWrap = repoRoot / "ports" / "rust-dinoforge" / "bin" / "dinoforge-rustc";
    fs::path lldWrap = repoRoot / "ports" / "rust-dinoforge" / "bin" / "dinoforge-lld";
    std::string rSrc = readFileText(rustcWrap);
    std::string lSrc = readFileText(lldWrap);
    assert(rSrc.find("llvm-plugins") != std::string::npos);
    assert(rSrc.find("DINOFORGE_SCHED_HINTS") != std::string::npos);
    assert(lSrc.find("dinoforge-sched-finalize") != std::string::npos);

    std::puts("[sched-hints-test] Patch 0004 + LLVM/Rust pass artifact checks PASSED");
}

void writeRuntimeAndBenchProgram(const fs::path &srcPath) {
    std::ofstream ofs(srcPath);
    assert(ofs.is_open());
    ofs << R"CPP(#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <vector>

struct alignas(64) PreemptPage {
    std::atomic<uint32_t> preempt_requested;
    uint32_t reason;
    uint64_t deadline_ns;
    uint64_t cpu_id;
    uint64_t quantum_remaining_ns;
    uint32_t version;
    uint32_t struct_size;
    uint8_t reserved0[24];
    std::atomic<uint32_t> in_critical_section;
    uint32_t pad0;
    uint64_t last_safe_point_pc;
    std::atomic<uint64_t> yield_seq_hint;
    uint8_t reserved1[40];
};

#ifdef ENABLE_VERIFY
#ifdef __ELF__
extern "C" __thread PreemptPage *__df_preempt_ctl_ptr;
#else
extern "C" PreemptPage *__df_preempt_ctl_ptr;
#endif
#endif

__attribute__((noinline))
static float tight_simd_saxpy(float *__restrict dst,
                              const float *__restrict a,
                              const float *__restrict b,
                              size_t n) {
    float acc = 0.0f;
    for (size_t i = 0; i < n; ++i) {
        float v = a[i] * 2.0f + b[i];
        dst[i] = v;
        acc += v;
    }
    return acc;
}

__attribute__((noinline))
static float outer_over_simd(float *__restrict dst,
                             const float *__restrict a,
                             const float *__restrict b,
                             size_t chunk_len,
                             size_t outer_iters) {
    float total = 0.0f;
    for (size_t iter = 0; iter < outer_iters; ++iter) {
        size_t off = (iter & 15u) * chunk_len;
        total += tight_simd_saxpy(dst + off, a + off, b + off, chunk_len);
    }
    return total;
}

#ifdef ENABLE_VERIFY
__attribute__((noinline))
static uint32_t read_in_crit() {
    return __df_preempt_ctl_ptr->in_critical_section.load(std::memory_order_relaxed);
}

static std::mutex g_mtx;
static volatile double g_sink = 0.0;

__attribute__((noinline))
static void verify_live_behavior() {
    PreemptPage *page = __df_preempt_ctl_ptr;
    assert(page != nullptr);
    assert(page->version == 1u);
    assert(page->struct_size == 128u);
    assert(page->in_critical_section.load(std::memory_order_relaxed) == 0u);

    uint64_t before_seq = page->yield_seq_hint.load(std::memory_order_relaxed);

    // 1. Mutex critical section sets in_critical_section > 0 and defers yield until unlock.
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        uint32_t depth = read_in_crit();
        assert(depth >= 1u);
        page->preempt_requested.store(1u, std::memory_order_relaxed);
        g_sink += 1.0;
        assert(page->yield_seq_hint.load(std::memory_order_relaxed) == before_seq);
    }
    // Post-unlock safe point must have cleared in_critical_section and yielded once.
    assert(page->in_critical_section.load(std::memory_order_relaxed) == 0u);
    assert(page->preempt_requested.load(std::memory_order_relaxed) == 0u);
    assert(page->yield_seq_hint.load(std::memory_order_relaxed) == before_seq + 1u);

    // 2. Outer loop back-edge polls preempt_requested cooperatively.
    uint64_t loop_before = page->yield_seq_hint.load(std::memory_order_relaxed);
    std::vector<float> a(4096, 1.5f), b(4096, 0.5f), d(4096, 0.0f);
    float acc = 0.0f;
    volatile int outer_iters = 16;
    for (int iter = 0; iter < outer_iters; ++iter) {
        acc += tight_simd_saxpy(d.data(), a.data(), b.data(), 256u);
        if (iter == 5) {
            page->preempt_requested.store(1u, std::memory_order_relaxed);
        }
    }
    g_sink += acc;
    assert(page->preempt_requested.load(std::memory_order_relaxed) == 0u);
    assert(page->yield_seq_hint.load(std::memory_order_relaxed) == loop_before + 1u);
}
#else
static volatile double g_sink = 0.0;
#endif

int main(int argc, char **argv) {
#ifdef ENABLE_VERIFY
    if (argc > 1 && std::strcmp(argv[1], "--verify") == 0) {
        verify_live_behavior();
        std::puts("BEHAVIOR_OK");
        return 0;
    }
#else
    (void)argc;
    (void)argv;
#endif

    constexpr size_t N_TIGHT = 65536u;
    std::vector<float> a(N_TIGHT, 1.25f), b(N_TIGHT, 0.75f), d(N_TIGHT, 0.0f);

    // Warmup
    volatile float warm = tight_simd_saxpy(d.data(), a.data(), b.data(), N_TIGHT);
    g_sink += warm;

    double best_tight_ns = 1e30;
    for (int trial = 0; trial < 5; ++trial) {
        auto t0 = std::chrono::steady_clock::now();
        float acc = 0.0f;
        for (size_t r = 0; r < 6000u; ++r) {
            acc += tight_simd_saxpy(d.data(), a.data(), b.data(), N_TIGHT);
            d[0] = acc * 1e-6f;
        }
        auto t1 = std::chrono::steady_clock::now();
        g_sink += acc;
        double ns = std::chrono::duration<double, std::nano>(t1 - t0).count();
        if (ns < best_tight_ns)
            best_tight_ns = ns;
    }

    double best_outer_ns = 1e30;
    for (int trial = 0; trial < 5; ++trial) {
        auto t0 = std::chrono::steady_clock::now();
        float acc = 0.0f;
        for (size_t r = 0; r < 6000u; ++r) {
            acc += outer_over_simd(d.data(), a.data(), b.data(), 4096u, 16u);
            d[0] = acc * 1e-6f;
        }
        auto t1 = std::chrono::steady_clock::now();
        g_sink += acc;
        double ns = std::chrono::duration<double, std::nano>(t1 - t0).count();
        if (ns < best_outer_ns)
            best_outer_ns = ns;
    }

    std::printf("BENCH_NS %.0f %.0f\n", best_tight_ns, best_outer_ns);
    return 0;
}
)CPP";
}

void parseBenchOutput(const std::string &out, double &tightNs, double &outerNs) {
    std::istringstream iss(out);
    std::string tag;
    assert((iss >> tag >> tightNs >> outerNs) && tag == "BENCH_NS");
}

void testLiveCompilerAndOverhead(const fs::path &repoRoot) {
    fs::path workDir = repoRoot / "target" / "36u5-work" / "sched_cpp_test";
    fs::create_directories(workDir);
    fs::path src = workDir / "sched_bench.cpp";
    writeRuntimeAndBenchProgram(src);

    fs::path plugin = repoRoot / "target" / "36u5-work" / "plugins" / "libDinoForgeSchedHints-llvm23.dylib";
    assert(fs::exists(plugin) && "Run build-sched-hints-tools.sh first");

    fs::path clang23 = "/opt/homebrew/opt/llvm/bin/clang++";
    if (!fs::exists(clang23)) {
        fs::path builtClang = repoRoot / "target" / "36u5-work" / "host-llvm-build" / "bin" / "clang++";
        assert(fs::exists(builtClang));
        clang23 = builtClang;
        plugin = repoRoot / "target" / "36u5-work" / "plugins" / "libDinoForgeSchedHints-llvm21.dylib";
    }

    fs::path baseBin = workDir / "bench_base";
    fs::path pluginBin = workDir / "bench_plugin";
    fs::path verifyBin = workDir / "bench_verify";

    std::string cmdBase = shellQuote(clang23) + " -std=c++23 -O2 -Wall -Wextra -Werror " +
                          shellQuote(src) + " -o " + shellQuote(baseBin);
    std::string cmdPlugin = shellQuote(clang23) + " -std=c++23 -O2 -Wall -Wextra -Werror -fpass-plugin=" +
                            shellQuote(plugin) + " " + shellQuote(src) + " -o " + shellQuote(pluginBin);
    std::string cmdVerify = shellQuote(clang23) + " -std=c++23 -O2 -DENABLE_VERIFY -Wall -Wextra -Werror -fpass-plugin=" +
                            shellQuote(plugin) + " " + shellQuote(src) + " -o " + shellQuote(verifyBin);

    runAndCapture(cmdBase);
    runAndCapture("DINOFORGE_SCHED_HINTS=1 " + cmdPlugin);
    runAndCapture("DINOFORGE_SCHED_HINTS=1 " + cmdVerify);

    // 1. Live runtime preemption + critical section check
    std::string behOut = runAndCapture(shellQuote(verifyBin) + " --verify");
    assert(behOut.find("BEHAVIOR_OK") != std::string::npos);
    std::puts("[sched-hints-test] Live mutex in_critical_section + deferred post-unlock/loop yield PASSED");

    // 2. If in-tree host-llvm-build clang++ exists, also verify `-fdinoforge-sched-hints`!
    fs::path inTreeClang = repoRoot / "target" / "36u5-work" / "host-llvm-build" / "bin" / "clang++";
    fs::path activeInstBin = pluginBin;
    if (fs::exists(inTreeClang)) {
        std::string sdkFlag;
#ifdef __APPLE__
        std::string sdk = runAndCapture("xcrun --show-sdk-path");
        while (!sdk.empty() && (sdk.back() == '\n' || sdk.back() == '\r'))
            sdk.pop_back();
        if (!sdk.empty())
            sdkFlag = " -isysroot " + shellQuote(sdk);
#endif
        fs::path flagBin = workDir / "bench_flag";
        fs::path flagVerify = workDir / "bench_flag_verify";
        std::string cmdFlag = shellQuote(inTreeClang) + sdkFlag +
                              " -std=c++23 -O2 -Wall -Wextra -Werror -fdinoforge-sched-hints " +
                              shellQuote(src) + " -o " + shellQuote(flagBin);
        std::string cmdFlagVerify = shellQuote(inTreeClang) + sdkFlag +
                                    " -std=c++23 -O2 -DENABLE_VERIFY -Wall -Wextra -Werror -fdinoforge-sched-hints " +
                                    shellQuote(src) + " -o " + shellQuote(flagVerify);
        runAndCapture(cmdFlag);
        runAndCapture(cmdFlagVerify);
        std::string flagBeh = runAndCapture(shellQuote(flagVerify) + " --verify");
        assert(flagBeh.find("BEHAVIOR_OK") != std::string::npos);
        std::puts("[sched-hints-test] In-tree clang++ -fdinoforge-sched-hints live behavior PASSED");
        activeInstBin = flagBin;
    }

    // 3. Uncontended SIMD overhead benchmark (< 1.0%): interleave trials to cancel drift.
    double baseTight = 1e30, baseOuter = 1e30;
    double instTight = 1e30, instOuter = 1e30;
    for (int round = 0; round < 3; ++round) {
        double bt = 0.0, bo = 0.0, it = 0.0, io = 0.0;
        parseBenchOutput(runAndCapture(shellQuote(baseBin)), bt, bo);
        parseBenchOutput(runAndCapture(shellQuote(activeInstBin)), it, io);
        baseTight = std::min(baseTight, bt);
        baseOuter = std::min(baseOuter, bo);
        instTight = std::min(instTight, it);
        instOuter = std::min(instOuter, io);
    }

    double tightPct = ((instTight - baseTight) / baseTight) * 100.0;
    double outerPct = ((instOuter - baseOuter) / baseOuter) * 100.0;
    std::printf("[sched-hints-bench] tight_simd: base=%.3f ms, inst=%.3f ms (%.3f%% overhead)\n",
                baseTight / 1e6, instTight / 1e6, tightPct);
    std::printf("[sched-hints-bench] outer_over_simd: base=%.3f ms, inst=%.3f ms (%.3f%% overhead)\n",
                baseOuter / 1e6, instOuter / 1e6, outerPct);

    assert(tightPct < 1.0 && "Tight SIMD loop overhead must be < 1.0%");
    assert(outerPct < 1.0 && "Outer-over-SIMD loop overhead must be < 1.0%");
    std::puts("[sched-hints-test] Uncontended SIMD loop overhead (< 1.0%) PASSED");
}

} // namespace

int main() {
    fs::path repoRoot = findRepoRoot();
    testAbiAndChecksums();
    testArtifactsAndPatch0004(repoRoot);
    testLiveCompilerAndOverhead(repoRoot);
    std::puts("[dinoforge-sched-hints] ALL tests and <1% SIMD overhead benchmarks PASSED!");
    return 0;
}
