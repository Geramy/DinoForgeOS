// Example freestanding C++23 DinoForgeOS userspace program:
// Creates & reads a DinoFS file, acquires an exclusive P-core lease, and dispatches a GPU packet.
#include <dinoforge/accel.hpp>
#include <dinoforge/core.hpp>
#include <dinoforge/fs.hpp>

extern "C" [[noreturn]] void _start() {
    df::debug_write("[cpp-app] Starting DinoForgeOS C++23 program...\n");

    // 1. Create and write a persistent CoW+CRC32C file on DinoFS
    if (auto f = df::File::create("cpp_demo.txt"); f.ok()) {
        (void)f.value.write("Hello from C++23 on DinoForgeOS!\n");
    }

    // 2. Read it back and stat it
    if (auto f = df::File::open("cpp_demo.txt"); f.ok()) {
        char buf[64]{};
        auto n = f.value.read(buf, sizeof(buf));
        if (n.ok()) {
            df::debug_write(df::StrView{buf, n.value});
        }
    }

    // 3. Pin an exclusive tickless P-core for low-jitter compute
    auto lease = df::CoreLease::acquire_exclusive(1);

    // 4. Query GPU/NPU accelerator and dispatch a 64-byte AQL packet
    if (auto desc = df::accel::query(); desc.ok()) {
        if (auto vmo = df::Vmo::create(4096); vmo.ok()) {
            if (auto iova = df::accel::map_vmo(vmo.value, true); iova.ok()) {
                (void)df::accel::submit(0, iova.value, sizeof(df::AqlDispatchPacket));
            }
        }
    }

    df::exit(lease.ok() ? 0 : 1);
}
