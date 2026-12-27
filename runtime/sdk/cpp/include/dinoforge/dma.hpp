#pragma once
/*
 * DinoForgeOS Ergonomic C++23 DMA Mapping, Remapping & 1:1 Device-ID Targeting Library.
 *
 * Uses 1:1 DeviceId constants auto-generated from machine.toml (<dinoforge/devices.hpp>)
 * and normal file paths for storage/NVMe transfers — zero manual sector math or ioctls.
 */
#include <dinoforge/abi.h>
#include <dinoforge/devices.hpp>

namespace dinoforge::dma {

enum class Access : uint32_t {
    Read      = DF_DMA_READ,
    Write     = DF_DMA_WRITE,
    ReadWrite = DF_DMA_RW,
};

inline const char* path_kind_name(uint32_t kind) {
    switch (kind) {
        case 0: return "ZeroCopyUnified";
        case 1: return "PciePeerToPeer";
        default: return "StagedVmoDma";
    }
}

/// RAII hardware DMA mapping bound to a 1:1 DeviceId; supports zero-copy in-place remapping!
class Mapping {
    df_dma_mapping_info_t info_{};
    bool valid_{false};

public:
    Mapping() = default;
    explicit Mapping(df_dma_mapping_info_t info) : info_(info), valid_(true) {}
    Mapping(const Mapping&) = delete;
    Mapping& operator=(const Mapping&) = delete;
    Mapping(Mapping&& o) noexcept : info_(o.info_), valid_(o.valid_) { o.valid_ = false; }
    Mapping& operator=(Mapping&& o) noexcept {
        if (this != &o) {
            unmap();
            info_ = o.info_;
            valid_ = o.valid_;
            o.valid_ = false;
        }
        return *this;
    }
    ~Mapping() { unmap(); }

    void unmap() {
        if (valid_) {
            df_syscall6(DF_SYS_DMA_UNMAP, info_.dma_cap, 0, 0, 0, 0, 0);
            valid_ = false;
        }
    }

    /// Retargets the exact same physical VMO pages to a new 1:1 DeviceId with zero data copy.
    bool remap_to(DeviceId new_target, Access access = Access::ReadWrite) {
        if (!valid_ || !new_target.valid()) return false;
        df_dma_mapping_info_t updated{};
        df_ssize_t r = df_syscall6(
            DF_SYS_DMA_REMAP,
            info_.dma_cap,
            new_target.raw,
            static_cast<uint32_t>(access),
            reinterpret_cast<uint64_t>(&updated),
            0, 0
        );
        if (r < 0) return false;
        info_ = updated;
        return true;
    }

    bool valid() const { return valid_; }
    DeviceId device() const { return DeviceId{info_.device_id}; }
    uint64_t iova() const { return info_.dev_iova; }
    uint64_t size() const { return info_.size_bytes; }
    uint32_t path_kind() const { return info_.path_kind; }
};

/// RAII CPU+Device shared DMA buffer backed by VmoCreate + VmoMap.
class Buffer {
    df_cap_t vmo_cap_{0};
    void*    cpu_ptr_{nullptr};
    size_t   size_{0};
    bool     valid_{false};

    Buffer(df_cap_t cap, void* ptr, size_t sz)
        : vmo_cap_(cap), cpu_ptr_(ptr), size_(sz), valid_(true) {}

public:
    Buffer() = default;
    Buffer(const Buffer&) = delete;
    Buffer& operator=(const Buffer&) = delete;
    Buffer(Buffer&& o) noexcept
        : vmo_cap_(o.vmo_cap_), cpu_ptr_(o.cpu_ptr_), size_(o.size_), valid_(o.valid_) {
        o.valid_ = false;
        o.cpu_ptr_ = nullptr;
    }
    ~Buffer() {
        if (valid_ && cpu_ptr_) {
            df_syscall6(DF_SYS_VMO_UNMAP, reinterpret_cast<uint64_t>(cpu_ptr_), size_, 0, 0, 0, 0);
        }
    }

    static Buffer alloc(size_t bytes) {
        df_ssize_t cap = df_syscall6(DF_SYS_VMO_CREATE, bytes, 0, 0, 0, 0, 0);
        if (cap < 0) return Buffer{};
        df_ssize_t va = df_syscall6(DF_SYS_VMO_MAP, static_cast<uint64_t>(cap), 0, 0, 0, 0, 0);
        if (va < 0) return Buffer{};
        return Buffer(static_cast<df_cap_t>(cap), reinterpret_cast<void*>(va), bytes);
    }

    /// Maps this buffer's physical pages to any 1:1 DeviceId (e.g. devices::gpu0, devices::net0).
    Mapping map_to(DeviceId target, Access access = Access::ReadWrite) const {
        if (!valid_ || !target.valid()) return Mapping{};
        df_dma_mapping_info_t info{};
        df_ssize_t r = df_syscall6(
            DF_SYS_DMA_MAP,
            vmo_cap_,
            target.raw,
            static_cast<uint32_t>(access),
            reinterpret_cast<uint64_t>(&info),
            0, 0
        );
        if (r < 0) return Mapping{};
        return Mapping(info);
    }

    bool valid() const { return valid_; }
    void* data() const { return cpu_ptr_; }
    size_t size() const { return size_; }
    df_cap_t vmo_cap() const { return vmo_cap_; }
};

/// Loads a file by path directly into a target device's DMA memory (e.g. "/hello.txt" -> devices::gpu0).
inline bool load_file_to(const char* path, DeviceId target, df_dma_report_t* out_report) {
    if (!path || !out_report) return false;
    size_t len = 0;
    while (path[len]) ++len;
    return df_syscall6(
        DF_SYS_DMA_FILE_TO_GPU,
        reinterpret_cast<uint64_t>(path),
        len,
        reinterpret_cast<uint64_t>(out_report),
        target.raw,
        0, 0
    ) == 0;
}

} // namespace dinoforge::dma
