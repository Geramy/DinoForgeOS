/*
 * Host verification suite for the DinoForgeOS LLVM/Clang Target Toolchain Port:
 *  1. Simulates `llvm::Triple` parsing for `aarch64-unknown-dinoforge`,
 *     `x86_64-unknown-dinoforge`, and `riscv64-unknown-dinoforge` (plus negative cases).
 *  2. Simulates `clang::driver::toolchains::DinoForge` include, startup, runtime,
 *     linker script, and W^X flag construction (both native zero-flag and `--sysroot=`).
 *  3. Validates both upstream patch files (`0001-llvm-triple-dinoforge.patch`,
 *     `0002-clang-toolchain-dinoforge.patch`) including exact unified-diff hunk
 *     line-count integrity and required symbols.
 *  4. Validates both CMake toolchain files (`dinoforge-aarch64.cmake`,
 *     `dinoforge-x86_64.cmake`), `scripts/build-native-clang.sh`, and `PORTING_PLAN.md`.
 */
#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace sim_llvm {

enum class ArchType { Unknown, AArch64, X86_64, RISCV64 };
enum class VendorType { Unknown, Apple, PC };
enum class OSType { Unknown, Linux, Darwin, Fuchsia, DinoForge };
enum class ObjectFormatType { Unknown, ELF, MachO, COFF };

struct Triple {
    ArchType Arch = ArchType::Unknown;
    VendorType Vendor = VendorType::Unknown;
    OSType OS = OSType::Unknown;
    ObjectFormatType Format = ObjectFormatType::Unknown;

    static Triple parse(std::string_view Str) {
        Triple T;
        std::vector<std::string_view> Parts;
        size_t Start = 0;
        while (Start <= Str.size()) {
            size_t Dash = Str.find('-', Start);
            if (Dash == std::string_view::npos) {
                Parts.push_back(Str.substr(Start));
                break;
            }
            Parts.push_back(Str.substr(Start, Dash - Start));
            Start = Dash + 1;
        }

        if (!Parts.empty()) {
            if (Parts[0] == "aarch64" || Parts[0] == "arm64")
                T.Arch = ArchType::AArch64;
            else if (Parts[0] == "x86_64")
                T.Arch = ArchType::X86_64;
            else if (Parts[0] == "riscv64")
                T.Arch = ArchType::RISCV64;
        }
        if (Parts.size() >= 2) {
            if (Parts[1] == "apple")
                T.Vendor = VendorType::Apple;
            else if (Parts[1] == "pc")
                T.Vendor = VendorType::PC;
            else
                T.Vendor = VendorType::Unknown;
        }
        if (Parts.size() >= 3) {
            if (Parts[2].starts_with("dinoforge"))
                T.OS = OSType::DinoForge;
            else if (Parts[2].starts_with("linux"))
                T.OS = OSType::Linux;
            else if (Parts[2].starts_with("darwin"))
                T.OS = OSType::Darwin;
            else if (Parts[2].starts_with("fuchsia"))
                T.OS = OSType::Fuchsia;
        }

        switch (T.OS) {
        case OSType::Darwin:
            T.Format = ObjectFormatType::MachO;
            break;
        case OSType::DinoForge:
        case OSType::Linux:
        case OSType::Fuchsia:
            T.Format = ObjectFormatType::ELF;
            break;
        default:
            T.Format = ObjectFormatType::Unknown;
            break;
        }
        return T;
    }

    bool isOSDinoForge() const { return OS == OSType::DinoForge; }

    std::string_view getOSTypeName() const {
        switch (OS) {
        case OSType::DinoForge: return "dinoforge";
        case OSType::Linux:     return "linux";
        case OSType::Darwin:    return "darwin";
        case OSType::Fuchsia:   return "fuchsia";
        default:                return "unknown";
        }
    }

    const char* getArchName() const {
        switch (Arch) {
        case ArchType::AArch64: return "aarch64";
        case ArchType::X86_64:  return "x86_64";
        case ArchType::RISCV64: return "riscv64";
        default:                return "unknown";
        }
    }
};

} // namespace sim_llvm

namespace sim_clang {

struct DriverOptions {
    std::string SysRoot;
    bool IsCXX = true;
    bool NoStdInc = false;
    bool NoStdIncXX = false;
    bool NoStdLib = false;
    bool NoStartFiles = false;
    bool NoDefaultLibs = false;
    std::string CustomLinkerScript;
    std::string Output = "a.out";
    std::vector<std::string> Inputs;
};

struct LinkJob {
    std::string LinkerExecutable;
    std::vector<std::string> Args;
};

class DinoForgeToolChain {
public:
    explicit DinoForgeToolChain(sim_llvm::Triple Target, std::string SysRoot = "")
        : Triple_(Target), SysRoot_(std::move(SysRoot)) {}

    std::string getDefaultLinker() const { return "ld.lld"; }
    std::string getDefaultCXXStdlib() const { return "libc++"; }
    std::string getDefaultRuntimeLib() const { return "compiler-rt"; }
    std::string getDefaultUnwindLib() const { return "libunwind"; }

    std::vector<std::string> buildIncludeArgs(const DriverOptions& Opts) const {
        std::vector<std::string> Args;
        if (Opts.NoStdInc)
            return Args;

        if (Opts.IsCXX && !Opts.NoStdIncXX) {
            Args.push_back("-isystem");
            Args.push_back(joinSysRoot("/sdk/include/c++/v1"));
        }
        Args.push_back("-isystem");
        Args.push_back(joinSysRoot("/sdk/sysroot/include"));
        Args.push_back("-isystem");
        Args.push_back(joinSysRoot("/sdk/include"));
        return Args;
    }

    LinkJob buildLinkJob(const DriverOptions& Opts) const {
        LinkJob Job;
        Job.LinkerExecutable = getDefaultLinker();

        Job.Args.push_back("-m");
        Job.Args.push_back(getLLDEmulation());
        Job.Args.push_back("-static");
        Job.Args.push_back("--gc-sections");
        Job.Args.push_back("-z");
        Job.Args.push_back("noexecstack");
        Job.Args.push_back("-z");
        Job.Args.push_back("max-page-size=4096");

        if (!Opts.NoStdLib) {
            if (!Opts.CustomLinkerScript.empty()) {
                Job.Args.push_back("-T" + Opts.CustomLinkerScript);
            } else {
                Job.Args.push_back("-T" + joinSysRoot("/sdk/targets/user-linker.ld"));
            }
        }

        Job.Args.push_back("-o");
        Job.Args.push_back(Opts.Output);

        Job.Args.push_back("-L" + joinSysRoot("/sdk/lib"));
        Job.Args.push_back("-L" + joinSysRoot("/sdk/sysroot/lib"));

        if (!Opts.NoStdLib && !Opts.NoStartFiles) {
            Job.Args.push_back(joinSysRoot("/sdk/lib/crt0.o"));
        }

        for (const auto& In : Opts.Inputs) {
            Job.Args.push_back(In);
        }

        if (!Opts.NoStdLib && !Opts.NoDefaultLibs) {
            if (Opts.IsCXX) {
                Job.Args.push_back("-lc++");
                Job.Args.push_back("-lc++abi");
                Job.Args.push_back("-lunwind");
            }
            Job.Args.push_back("--start-group");
            Job.Args.push_back("-ldino");
            Job.Args.push_back(joinSysRoot(std::string("/sdk/lib/libclang_rt.builtins-") +
                                           Triple_.getArchName() + ".a"));
            Job.Args.push_back("--end-group");
        }

        return Job;
    }

private:
    sim_llvm::Triple Triple_;
    std::string SysRoot_;

    std::string joinSysRoot(std::string_view SubPath) const {
        if (SysRoot_.empty())
            return std::string(SubPath);
        if (SysRoot_.back() == '/' && !SubPath.empty() && SubPath.front() == '/')
            return SysRoot_.substr(0, SysRoot_.size() - 1) + std::string(SubPath);
        return SysRoot_ + std::string(SubPath);
    }

    std::string getLLDEmulation() const {
        switch (Triple_.Arch) {
        case sim_llvm::ArchType::AArch64: return "aarch64elf";
        case sim_llvm::ArchType::X86_64:  return "elf_x86_64";
        case sim_llvm::ArchType::RISCV64: return "elf64lriscv";
        default:                          return "aarch64elf";
        }
    }
};

} // namespace sim_clang

namespace {

bool containsArg(const std::vector<std::string>& Args, std::string_view Needle) {
    return std::find(Args.begin(), Args.end(), Needle) != Args.end();
}

bool containsArgPair(const std::vector<std::string>& Args,
                     std::string_view First,
                     std::string_view Second) {
    for (size_t i = 0; i + 1 < Args.size(); ++i) {
        if (Args[i] == First && Args[i + 1] == Second)
            return true;
    }
    return false;
}

std::string readFileText(const fs::path& Path) {
    std::ifstream In(Path, std::ios::binary);
    assert(In.is_open() && "Expected file to exist and be readable");
    std::ostringstream Buf;
    Buf << In.rdbuf();
    return Buf.str();
}

// Parse unified diff hunk headers `@@ -old_start,old_count +new_start,new_count @@`
// and verify that every hunk's line counts match the exact body lines.
size_t verifyUnifiedDiffStructure(const fs::path& PatchPath, const std::string& Content) {
    std::istringstream Stream(Content);
    std::string Line;
    size_t DiffFiles = 0;
    size_t Hunks = 0;
    bool InHunk = false;
    int ExpectedOld = 0;
    int ExpectedNew = 0;
    int ActualOld = 0;
    int ActualNew = 0;

    auto finishHunk = [&]() {
        if (!InHunk)
            return;
        if (ActualOld != ExpectedOld || ActualNew != ExpectedNew) {
            std::fprintf(stderr,
                         "FAIL: Unified diff hunk mismatch in %s: expected -%d/+%d, got -%d/+%d\n",
                         PatchPath.c_str(), ExpectedOld, ExpectedNew, ActualOld, ActualNew);
            std::abort();
        }
        InHunk = false;
    };

    while (std::getline(Stream, Line)) {
        if (!Line.empty() && Line.back() == '\r')
            Line.pop_back();

        if (Line.starts_with("diff --git ")) {
            finishHunk();
            ++DiffFiles;
            continue;
        }
        if (Line.starts_with("@@ ")) {
            finishHunk();
            size_t PlusPos = Line.find(" +");
            size_t EndAt = Line.find(" @@", 3);
            assert(PlusPos != std::string::npos && EndAt != std::string::npos);

            auto parseCount = [](std::string_view Spec) -> int {
                size_t Comma = Spec.find(',');
                if (Comma == std::string_view::npos)
                    return 1;
                return std::stoi(std::string(Spec.substr(Comma + 1)));
            };

            std::string_view OldSpec = std::string_view(Line).substr(4, PlusPos - 4);
            std::string_view NewSpec =
                std::string_view(Line).substr(PlusPos + 2, EndAt - (PlusPos + 2));

            ExpectedOld = parseCount(OldSpec);
            ExpectedNew = parseCount(NewSpec);
            ActualOld = 0;
            ActualNew = 0;
            InHunk = true;
            ++Hunks;
            continue;
        }
        if (InHunk) {
            if (Line == "-- ") {
                // git format-patch footer
                finishHunk();
                continue;
            }
            if (Line.starts_with("\\ No newline at end of file"))
                continue;
            if (!Line.empty() && Line[0] == '-') {
                ++ActualOld;
            } else if (!Line.empty() && Line[0] == '+') {
                ++ActualNew;
            } else if (!Line.empty() && Line[0] == ' ') {
                ++ActualOld;
                ++ActualNew;
            } else if (Line.empty()) {
                // Empty line inside hunk counts as context only if still expecting lines
                if (ActualOld < ExpectedOld && ActualNew < ExpectedNew) {
                    ++ActualOld;
                    ++ActualNew;
                } else {
                    finishHunk();
                }
            }
            if (ActualOld == ExpectedOld && ActualNew == ExpectedNew) {
                finishHunk();
            }
        }
    }
    finishHunk();
    assert(DiffFiles > 0 && Hunks > 0);
    return Hunks;
}

fs::path locatePortDir() {
    fs::path Here = fs::path(__FILE__).parent_path().parent_path();
    if (fs::exists(Here / "patches" / "0001-llvm-triple-dinoforge.patch"))
        return Here;
    fs::path CwdRel = fs::current_path() / "ports" / "llvm-clang";
    if (fs::exists(CwdRel / "patches" / "0001-llvm-triple-dinoforge.patch"))
        return CwdRel;
    assert(false && "Could not locate ports/llvm-clang directory");
    return {};
}

void testTripleParsing() {
    using namespace sim_llvm;

    Triple Arm64 = Triple::parse("aarch64-unknown-dinoforge");
    assert(Arm64.Arch == ArchType::AArch64);
    assert(Arm64.Vendor == VendorType::Unknown);
    assert(Arm64.OS == OSType::DinoForge);
    assert(Arm64.Format == ObjectFormatType::ELF);
    assert(Arm64.isOSDinoForge());
    assert(Arm64.getOSTypeName() == "dinoforge");

    Triple X64 = Triple::parse("x86_64-unknown-dinoforge");
    assert(X64.Arch == ArchType::X86_64);
    assert(X64.OS == OSType::DinoForge);
    assert(X64.Format == ObjectFormatType::ELF);
    assert(X64.isOSDinoForge());

    Triple Rv64 = Triple::parse("riscv64-unknown-dinoforge");
    assert(Rv64.Arch == ArchType::RISCV64);
    assert(Rv64.OS == OSType::DinoForge);
    assert(Rv64.Format == ObjectFormatType::ELF);
    assert(Rv64.isOSDinoForge());

    Triple Linux = Triple::parse("aarch64-unknown-linux-gnu");
    assert(!Linux.isOSDinoForge());
    assert(Linux.OS == OSType::Linux);

    Triple Darwin = Triple::parse("aarch64-apple-darwin25.6.0");
    assert(!Darwin.isOSDinoForge());
    assert(Darwin.Format == ObjectFormatType::MachO);
}

void testDinoForgeToolChain() {
    using namespace sim_llvm;
    using namespace sim_clang;

    // 1. Native zero-flag C++ compile (`clang++ hello.cpp -o hello`) on AArch64
    {
        DinoForgeToolChain TC(Triple::parse("aarch64-unknown-dinoforge"));
        assert(TC.getDefaultLinker() == "ld.lld");
        assert(TC.getDefaultCXXStdlib() == "libc++");
        assert(TC.getDefaultRuntimeLib() == "compiler-rt");
        assert(TC.getDefaultUnwindLib() == "libunwind");

        DriverOptions Opts;
        Opts.IsCXX = true;
        Opts.Output = "hello";
        Opts.Inputs = {"hello.o"};

        auto IncArgs = TC.buildIncludeArgs(Opts);
        assert(containsArgPair(IncArgs, "-isystem", "/sdk/include/c++/v1"));
        assert(containsArgPair(IncArgs, "-isystem", "/sdk/sysroot/include"));
        assert(containsArgPair(IncArgs, "-isystem", "/sdk/include"));

        auto Job = TC.buildLinkJob(Opts);
        assert(Job.LinkerExecutable == "ld.lld");
        assert(containsArgPair(Job.Args, "-m", "aarch64elf"));
        assert(containsArg(Job.Args, "-static"));
        assert(containsArg(Job.Args, "--gc-sections"));
        assert(containsArgPair(Job.Args, "-z", "noexecstack"));
        assert(containsArgPair(Job.Args, "-z", "max-page-size=4096"));
        assert(containsArg(Job.Args, "-T/sdk/targets/user-linker.ld"));
        assert(containsArg(Job.Args, "/sdk/lib/crt0.o"));
        assert(containsArg(Job.Args, "-L/sdk/lib"));
        assert(containsArg(Job.Args, "-L/sdk/sysroot/lib"));
        assert(containsArg(Job.Args, "hello.o"));
        assert(containsArg(Job.Args, "-lc++"));
        assert(containsArg(Job.Args, "-lc++abi"));
        assert(containsArg(Job.Args, "-lunwind"));
        assert(containsArg(Job.Args, "-ldino"));
        assert(containsArg(Job.Args, "/sdk/lib/libclang_rt.builtins-aarch64.a"));
    }

    // 2. Cross-compile with `--sysroot=/opt/dinoforge-x86_64` in C mode (no libc++)
    {
        DinoForgeToolChain TC(Triple::parse("x86_64-unknown-dinoforge"), "/opt/dinoforge-x86_64");
        DriverOptions Opts;
        Opts.IsCXX = false;
        Opts.Output = "tool.elf";
        Opts.Inputs = {"tool.o"};

        auto IncArgs = TC.buildIncludeArgs(Opts);
        assert(!containsArgPair(IncArgs, "-isystem", "/opt/dinoforge-x86_64/sdk/include/c++/v1"));
        assert(containsArgPair(IncArgs, "-isystem", "/opt/dinoforge-x86_64/sdk/sysroot/include"));
        assert(containsArgPair(IncArgs, "-isystem", "/opt/dinoforge-x86_64/sdk/include"));

        auto Job = TC.buildLinkJob(Opts);
        assert(containsArgPair(Job.Args, "-m", "elf_x86_64"));
        assert(containsArg(Job.Args, "-T/opt/dinoforge-x86_64/sdk/targets/user-linker.ld"));
        assert(containsArg(Job.Args, "/opt/dinoforge-x86_64/sdk/lib/crt0.o"));
        assert(!containsArg(Job.Args, "-lc++"));
        assert(containsArg(Job.Args, "-ldino"));
        assert(containsArg(Job.Args,
                           "/opt/dinoforge-x86_64/sdk/lib/libclang_rt.builtins-x86_64.a"));
    }

    // 3. RISC-V 64 target & `-nostdlib` / `-nostdinc` overrides
    {
        DinoForgeToolChain TC(Triple::parse("riscv64-unknown-dinoforge"));
        DriverOptions Opts;
        Opts.IsCXX = true;
        Opts.NoStdInc = true;
        Opts.NoStdLib = true;
        Opts.Output = "kernel_stub.elf";
        Opts.Inputs = {"stub.o"};

        assert(TC.buildIncludeArgs(Opts).empty());
        auto Job = TC.buildLinkJob(Opts);
        assert(containsArgPair(Job.Args, "-m", "elf64lriscv"));
        assert(!containsArg(Job.Args, "/sdk/lib/crt0.o"));
        assert(!containsArg(Job.Args, "-ldino"));
        assert(!containsArg(Job.Args, "-lc++"));
        assert(!containsArg(Job.Args, "-T/sdk/targets/user-linker.ld"));
    }
}

void testPortArtifactsOnDisk() {
    fs::path PortDir = locatePortDir();

    // Patch 0001: LLVM Triple + Program.inc + Memory.inc
    fs::path Patch1Path = PortDir / "patches" / "0001-llvm-triple-dinoforge.patch";
    std::string Patch1 = readFileText(Patch1Path);
    size_t Patch1Hunks = verifyUnifiedDiffStructure(Patch1Path, Patch1);
    assert(Patch1Hunks >= 10);
    assert(Patch1.find("llvm/include/llvm/TargetParser/Triple.h") != std::string::npos);
    assert(Patch1.find("llvm/lib/TargetParser/Triple.cpp") != std::string::npos);
    assert(Patch1.find("llvm/lib/Support/Unix/Program.inc") != std::string::npos);
    assert(Patch1.find("llvm/lib/Support/Unix/Memory.inc") != std::string::npos);
    assert(Patch1.find("DinoForge,") != std::string::npos);
    assert(Patch1.find("isOSDinoForge()") != std::string::npos);
    assert(Patch1.find("\"dinoforge\"") != std::string::npos);
    assert(Patch1.find("df_task_spawn_ex") != std::string::npos);
    assert(Patch1.find("df_task_wait") != std::string::npos);
    assert(Patch1.find("VmoMapFile") != std::string::npos);
    assert(Patch1.find("df_mmap") != std::string::npos);
    assert(Patch1.find("df_mprotect") != std::string::npos);

    // Patch 0002: Clang DinoForge toolchain + Driver.cpp
    fs::path Patch2Path = PortDir / "patches" / "0002-clang-toolchain-dinoforge.patch";
    std::string Patch2 = readFileText(Patch2Path);
    size_t Patch2Hunks = verifyUnifiedDiffStructure(Patch2Path, Patch2);
    assert(Patch2Hunks >= 8);
    assert(Patch2.find("clang/lib/Driver/ToolChains/DinoForge.h") != std::string::npos);
    assert(Patch2.find("clang/lib/Driver/ToolChains/DinoForge.cpp") != std::string::npos);
    assert(Patch2.find("clang/lib/Driver/Driver.cpp") != std::string::npos);
    assert(Patch2.find("llvm::Triple::DinoForge") != std::string::npos);
    assert(Patch2.find("ld.lld") != std::string::npos);
    assert(Patch2.find("CST_Libcxx") != std::string::npos);
    assert(Patch2.find("RLT_CompilerRT") != std::string::npos);
    assert(Patch2.find("UNW_Libunwind") != std::string::npos);
    assert(Patch2.find("/sdk/include/c++/v1") != std::string::npos);
    assert(Patch2.find("/sdk/sysroot/include") != std::string::npos);
    assert(containsArg({Patch2.find("/sdk/lib/crt0.o") != std::string::npos ? "ok" : "bad"}, "ok"));
    assert(Patch2.find("-ldino") != std::string::npos);
    assert(Patch2.find("-lc++") != std::string::npos);
    assert(Patch2.find("-lc++abi") != std::string::npos);
    assert(Patch2.find("-lunwind") != std::string::npos);
    assert(Patch2.find("/sdk/targets/user-linker.ld") != std::string::npos);

    // CMake toolchains (AArch64 + x86_64)
    for (const auto& [FileName, Arch, TripleStr] : std::vector<std::tuple<const char*, const char*, const char*>>{
             {"dinoforge-aarch64.cmake", "aarch64", "aarch64-unknown-dinoforge"},
             {"dinoforge-x86_64.cmake", "x86_64", "x86_64-unknown-dinoforge"},
         }) {
        fs::path CmakePath = PortDir / "cmake" / FileName;
        std::string Cmake = readFileText(CmakePath);
        assert(Cmake.find("CMAKE_SYSTEM_NAME DinoForge") != std::string::npos);
        assert(Cmake.find(std::string("CMAKE_SYSTEM_PROCESSOR ") + Arch) != std::string::npos);
        assert(Cmake.find(TripleStr) != std::string::npos);
        assert(Cmake.find("CMAKE_C_COMPILER clang") != std::string::npos);
        assert(Cmake.find("CMAKE_CXX_COMPILER clang++") != std::string::npos);
        assert(Cmake.find("-fuse-ld=lld") != std::string::npos);
        assert(Cmake.find("runtime/sdk/sysroot") != std::string::npos);
        assert(Cmake.find("runtime/sdk/libdino") != std::string::npos);
        assert(Cmake.find("linker.ld") != std::string::npos);
    }

    // Build script & Porting Plan
    fs::path ScriptPath = PortDir / "scripts" / "build-native-clang.sh";
    std::string Script = readFileText(ScriptPath);
    assert(Script.find("--arch") != std::string::npos);
    assert(Script.find("--llvm-src") != std::string::npos);
    assert(Script.find("--stage") != std::string::npos);
    assert(Script.find("apply --check") != std::string::npos);

    fs::path PlanPath = PortDir / "PORTING_PLAN.md";
    std::string Plan = readFileText(PlanPath);
    assert(Plan.find("TaskSpawnEx") != std::string::npos);
    assert(Plan.find("VmoMapFile") != std::string::npos);
    assert(Plan.find("Self-Hosting Verification Checklist") != std::string::npos);
}

} // namespace

int main() {
    testTripleParsing();
    testDinoForgeToolChain();
    testPortArtifactsOnDisk();
    std::puts("[llvm-clang-port] ALL Triple::DinoForge, DinoForgeToolChain, Patch Diff & CMake checks PASSED!");
    return 0;
}
