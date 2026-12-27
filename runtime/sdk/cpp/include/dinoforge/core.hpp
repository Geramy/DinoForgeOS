#pragma once
/*
 * DinoForgeOS C++23 Freestanding Core SDK (zero exceptions, zero RTTI, move-only RAII handles).
 */
#include "abi.h"

namespace df {

template <typename T>
struct Result {
    T value{};
    df_ssize_t error{0};

    constexpr bool ok() const noexcept { return error == 0; }
    static constexpr Result Ok(T v) noexcept { return Result{static_cast<T&&>(v), 0}; }
    static constexpr Result Err(df_ssize_t e) noexcept { return Result{T{}, e}; }
};

struct StrView {
    const char* data;
    size_t len;

    template <size_t N>
    constexpr StrView(const char (&lit)[N]) noexcept : data(lit), len(N - 1) {}
    constexpr StrView(const char* p, size_t n) noexcept : data(p), len(n) {}
};

inline void debug_write(StrView s) noexcept {
    df_syscall6(DF_SYS_DEBUG_WRITE, reinterpret_cast<uint64_t>(s.data), s.len, 0, 0, 0, 0);
}

inline uint64_t clock_now_ns() noexcept {
    const auto r = df_syscall6(DF_SYS_CLOCK_NOW_NS, 0, 0, 0, 0, 0, 0);
    return r < 0 ? 0 : static_cast<uint64_t>(r);
}

[[noreturn]] inline void exit(int code) noexcept {
    df_syscall6(DF_SYS_TASK_EXIT, static_cast<uint64_t>(code), 0, 0, 0, 0, 0);
    for (;;) {}
}

class Vmo {
public:
    constexpr Vmo() noexcept = default;
    constexpr explicit Vmo(df_cap_t cap, uint64_t size) noexcept
        : cap_(cap), size_(size), mapped_va_(0), valid_(true) {}

    Vmo(const Vmo&) = delete;
    Vmo& operator=(const Vmo&) = delete;

    Vmo(Vmo&& other) noexcept
        : cap_(other.cap_), size_(other.size_), mapped_va_(other.mapped_va_), valid_(other.valid_) {
        other.mapped_va_ = 0;
        other.valid_ = false;
    }

    Vmo& operator=(Vmo&& other) noexcept {
        if (this != &other) {
            close();
            cap_ = other.cap_;
            size_ = other.size_;
            mapped_va_ = other.mapped_va_;
            valid_ = other.valid_;
            other.mapped_va_ = 0;
            other.valid_ = false;
        }
        return *this;
    }

    ~Vmo() noexcept { close(); }

    static Result<Vmo> create(uint64_t size_bytes) noexcept {
        const auto r = df_syscall6(DF_SYS_VMO_CREATE, size_bytes, 0, 0, 0, 0, 0);
        if (r < 0) return Result<Vmo>::Err(r);
        return Result<Vmo>::Ok(Vmo{static_cast<df_cap_t>(r), size_bytes});
    }

    Result<void*> map() noexcept {
        if (!valid_) return Result<void*>::Err(-9);
        const auto r = df_syscall6(DF_SYS_VMO_MAP, cap_, 0, 0, 0, 0, 0);
        if (r < 0) return Result<void*>::Err(r);
        mapped_va_ = static_cast<uint64_t>(r);
        return Result<void*>::Ok(reinterpret_cast<void*>(static_cast<uintptr_t>(r)));
    }

    Result<uint64_t> pin_dma() const noexcept {
        if (!valid_) return Result<uint64_t>::Err(-9);
        const auto r = df_syscall6(DF_SYS_VMO_PIN_DMA, cap_, 0, 0, 0, 0, 0);
        if (r < 0) return Result<uint64_t>::Err(r);
        return Result<uint64_t>::Ok(static_cast<uint64_t>(r));
    }

    void close() noexcept {
        if (valid_) {
            if (mapped_va_ != 0) {
                df_syscall6(DF_SYS_VMO_UNMAP, mapped_va_, size_, 0, 0, 0, 0);
                mapped_va_ = 0;
            }
            df_syscall6(DF_SYS_FS_CLOSE, cap_, 0, 0, 0, 0, 0);
            valid_ = false;
        }
    }

    constexpr bool valid() const noexcept { return valid_; }
    constexpr df_cap_t cap() const noexcept { return cap_; }
    constexpr uint64_t size_bytes() const noexcept { return size_; }

private:
    df_cap_t cap_{0};
    uint64_t size_{0};
    uint64_t mapped_va_{0};
    bool     valid_{false};
};

class CoreLease {
public:
    constexpr CoreLease() noexcept = default;
    constexpr explicit CoreLease(df_cap_t cap) noexcept : cap_(cap), valid_(true) {}

    CoreLease(const CoreLease&) = delete;
    CoreLease& operator=(const CoreLease&) = delete;

    CoreLease(CoreLease&& other) noexcept : cap_(other.cap_), valid_(other.valid_) {
        other.valid_ = false;
    }

    CoreLease& operator=(CoreLease&& other) noexcept {
        if (this != &other) {
            release();
            cap_ = other.cap_;
            valid_ = other.valid_;
            other.valid_ = false;
        }
        return *this;
    }

    ~CoreLease() noexcept { release(); }

    static Result<CoreLease> acquire_exclusive(uint32_t core_class = 1) noexcept {
        df_core_lease_req_t req{0xFFFFFFFFu, core_class, 1u, 0u};
        const auto r = df_syscall6(
            DF_SYS_CORE_LEASE_ACQ, reinterpret_cast<uint64_t>(&req), 0, 0, 0, 0, 0
        );
        if (r < 0) return Result<CoreLease>::Err(r);
        return Result<CoreLease>::Ok(CoreLease{static_cast<df_cap_t>(r)});
    }

    void release() noexcept {
        if (valid_) {
            df_syscall6(DF_SYS_CORE_LEASE_REL, cap_, 0, 0, 0, 0, 0);
            valid_ = false;
        }
    }

    constexpr bool valid() const noexcept { return valid_; }
    constexpr df_cap_t cap() const noexcept { return cap_; }

private:
    df_cap_t cap_{0};
    bool     valid_{false};
};

} // namespace df
