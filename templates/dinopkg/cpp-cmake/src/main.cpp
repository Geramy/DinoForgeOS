#include <cstdint>
#include <iostream>

#if defined(__dinoforge__)
#include <dinoforge/core.hpp>
#include <dinoforge/fs.hpp>
#endif

int main() {
    std::cout << "[dinoforge-cpp-app] Hello from DinoForgeOS C++23!\n";
#if defined(__dinoforge__)
    auto lease = df::CoreLease::acquire_exclusive(1);
    if (!lease.ok()) {
        df::debug_write("[dinoforge-cpp-app] Core lease unavailable; continuing in shared mode.\n");
    }
#endif
    return 0;
}
