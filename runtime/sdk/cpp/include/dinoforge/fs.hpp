#pragma once
/*
 * DinoForgeOS C++23 DinoFS File API (move-only RAII capability handle).
 */
#include "core.hpp"

namespace df {

class File {
public:
    constexpr File() noexcept = default;
    constexpr explicit File(df_cap_t cap) noexcept : cap_(cap), valid_(true) {}

    File(const File&) = delete;
    File& operator=(const File&) = delete;

    File(File&& other) noexcept : cap_(other.cap_), valid_(other.valid_) {
        other.valid_ = false;
    }

    File& operator=(File&& other) noexcept {
        if (this != &other) {
            close();
            cap_ = other.cap_;
            valid_ = other.valid_;
            other.valid_ = false;
        }
        return *this;
    }

    ~File() noexcept { close(); }

    static Result<File> open(StrView path, uint64_t flags = DF_O_READ) noexcept {
        const auto r = df_syscall6(
            DF_SYS_FS_OPEN, reinterpret_cast<uint64_t>(path.data), path.len, flags, 0, 0, 0
        );
        if (r < 0) return Result<File>::Err(r);
        return Result<File>::Ok(File{static_cast<df_cap_t>(r)});
    }

    static Result<File> create(StrView path) noexcept {
        return open(path, DF_O_READ | DF_O_WRITE | DF_O_CREATE | DF_O_TRUNC);
    }

    Result<size_t> write(const void* data, size_t len) const noexcept {
        const auto r = df_syscall6(
            DF_SYS_FS_WRITE, cap_, reinterpret_cast<uint64_t>(data), len, 0, 0, 0
        );
        if (r < 0) return Result<size_t>::Err(r);
        return Result<size_t>::Ok(static_cast<size_t>(r));
    }

    Result<size_t> write(StrView text) const noexcept {
        return write(text.data, text.len);
    }

    Result<size_t> read(void* out, size_t max_len, uint64_t offset = 0) const noexcept {
        const auto r = df_syscall6(
            DF_SYS_FS_READ, cap_, reinterpret_cast<uint64_t>(out), max_len, offset, 0, 0
        );
        if (r < 0) return Result<size_t>::Err(r);
        return Result<size_t>::Ok(static_cast<size_t>(r));
    }

    void close() noexcept {
        if (valid_) {
            df_syscall6(DF_SYS_FS_CLOSE, cap_, 0, 0, 0, 0, 0);
            valid_ = false;
        }
    }

private:
    df_cap_t cap_{0};
    bool valid_{false};
};

namespace fs {

inline Result<df_file_stat_t> stat(StrView path) noexcept {
    df_file_stat_t st{};
    const auto r = df_syscall6(
        DF_SYS_FS_STAT,
        reinterpret_cast<uint64_t>(path.data),
        path.len,
        reinterpret_cast<uint64_t>(&st),
        0,
        0,
        0
    );
    if (r < 0) return Result<df_file_stat_t>::Err(r);
    return Result<df_file_stat_t>::Ok(st);
}

inline Result<size_t> list(char* out, size_t max_len) noexcept {
    const auto r = df_syscall6(
        DF_SYS_FS_LIST, reinterpret_cast<uint64_t>(out), max_len, 0, 0, 0, 0
    );
    if (r < 0) return Result<size_t>::Err(r);
    return Result<size_t>::Ok(static_cast<size_t>(r));
}

} // namespace fs

} // namespace df
