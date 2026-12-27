/*
 * /bin/hello-cpp — Real Clang C++23 Standalone ELF64 Binary running on DinoForgeOS!
 *
 * Demonstrates:
 *  1. Dynamic heap allocation via libdino malloc() -> kernel VmoCreate + VmoMap
 *  2. Standard file I/O (df_fopen / df_fwrite / df_fread) over DinoFS
 *  3. 1:1 machine.toml <-> <dinoforge/devices.hpp> DeviceId constants & runtime DevLookup
 *  4. File-path-to-GPU DMA (dma::load_file_to) + zero-copy DMA remapping (gpu0 -> net0)
 */
#include <libdino.h>
#include <dinoforge/devices.hpp>
#include <dinoforge/dma.hpp>

using namespace dinoforge;

int main(int argc, char** argv) {
    (void)argc;
    (void)argv;

    // 1. Dynamic heap via VmoCreate + VmoMap
    char* dyn = static_cast<char*>(malloc(256));
    if (!dyn) {
        df_puts("[/bin/hello-cpp] malloc failed!");
        return 1;
    }
    const char* msg = "Hello from Clang C++23 + libdino on DinoFS!";
    size_t mlen = strlen(msg);
    memcpy(dyn, msg, mlen + 1);

    // 2. Write & read back via POSIX/stdio file layer over DinoFS
    if (DF_FILE* f = df_fopen("cpp_note.txt", "w")) {
        df_fwrite(dyn, 1, mlen, f);
        df_fclose(f);
    }
    char readback[64];
    memset(readback, 0, sizeof(readback));
    if (DF_FILE* f = df_fopen("cpp_note.txt", "r")) {
        df_fread(readback, 1, sizeof(readback) - 1, f);
        df_fclose(f);
    }

    // 3. Verify 1:1 DeviceId consistency between compile-time <devices.hpp> & runtime /etc/devices.toml
    DeviceId live_gpu = DeviceId::by_name("gpu0");
    DeviceId live_net = DeviceId::by_name("net0");
    bool one_to_one = (live_gpu.raw == devices::gpu0.raw) && (live_net.raw == devices::net0.raw);

    // 4. File-path -> GPU DMA by 1:1 DeviceId
    df_dma_report_t frep{};
    bool file_dma_ok = dma::load_file_to("cpp_note.txt", devices::gpu0, &frep);

    // 5. Allocate CPU+Device DMA buffer, map to gpu0, then zero-copy remap in-place to net0!
    auto buf = dma::Buffer::alloc(8192);
    auto mapping = buf.map_to(devices::gpu0, dma::Access::ReadWrite);
    uint64_t gpu_iova = mapping.iova();
    uint32_t gpu_dev = mapping.device().raw;
    bool remapped = mapping.remap_to(devices::net0, dma::Access::Read);
    uint64_t net_iova = mapping.iova();
    uint32_t net_dev = mapping.device().raw;

    df_printf("[/bin/hello-cpp] clang C++23 OK! heap=%p fs=%s\n", dyn, readback);
    df_printf(
        "[/bin/hello-cpp] 1:1 devices=%s (gpu0=#%u net0=#%u) file->gpu=%s(%luB iova=0x%lx)\n",
        one_to_one ? "MATCH" : "MISMATCH",
        live_gpu.raw,
        live_net.raw,
        file_dma_ok ? "OK" : "FAIL",
        frep.bytes,
        frep.gpu_iova
    );
    df_printf(
        "[/bin/hello-cpp] dma-remap: dev#%u(0x%lx) -> dev#%u(0x%lx) remap=%s path=%s\n",
        gpu_dev,
        gpu_iova,
        net_dev,
        net_iova,
        remapped ? "OK" : "FAIL",
        dma::path_kind_name(mapping.path_kind())
    );
    free(dyn);
    return (one_to_one && file_dma_ok && remapped) ? 0 : 1;
}
