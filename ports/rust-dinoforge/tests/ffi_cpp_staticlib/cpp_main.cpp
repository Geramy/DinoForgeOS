#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

extern "C" uint64_t rust_std_compute(uint32_t n);

int main() {
    // For n = 16:
    // worker 0: sum_{k=0..15} k = 120
    // worker 1: sum_{k=0..15} (k + 1) = 136
    // total = 256
    uint64_t val = rust_std_compute(16);
    std::vector<std::string> tags = {"C++23", "Rust-std-staticlib"};
    std::cout << "[rust_cpp_ffi] " << tags[0] << " + " << tags[1]
              << " rust_std_compute(16)=" << val << std::endl;
    if (val != 256) {
        std::cerr << "[rust_cpp_ffi] FAIL: expected 256, got " << val << std::endl;
        return 1;
    }
    std::cout << "[rust_cpp_ffi] ALL_FFI_TESTS_PASSED" << std::endl;
    return 0;
}
