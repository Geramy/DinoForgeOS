#pragma once
/*
 * DinoForgeOS C11 / C++23 Kernel Syscall ABI Header.
 * Layout matches `runtime/abi/src/syscall.rs` (`#[repr(C)]`) byte-for-byte.
 */
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef DF_ABI_TYPES_DEFINED
#define DF_ABI_TYPES_DEFINED 1
typedef uint32_t df_cap_t;
typedef intptr_t df_ssize_t;
#endif

enum df_syscall_nr {
    DF_SYS_DEBUG_WRITE       = 0,
    DF_SYS_TASK_EXIT         = 1,
    DF_SYS_TASK_YIELD        = 2,
    DF_SYS_TASK_SPAWN        = 3,
    DF_SYS_CLOCK_NOW_NS      = 4,
    DF_SYS_SLEEP_NS          = 5,
    DF_SYS_CORE_LEASE_ACQ    = 6,
    DF_SYS_CORE_LEASE_REL    = 7,
    DF_SYS_DEBUG_READ        = 8,
    DF_SYS_PROC_GET_ARGS     = 9,
    DF_SYS_PROC_SET_TLS      = 10,
    DF_SYS_PROC_GET_TLS      = 11,
    DF_SYS_FUTEX_WAIT        = 12,
    DF_SYS_FUTEX_WAKE        = 13,
    DF_SYS_TASK_WAIT         = 14,
    DF_SYS_THREAD_CREATE     = 15,

    DF_SYS_VMO_CREATE        = 16,
    DF_SYS_VMO_MAP           = 17,
    DF_SYS_VMO_UNMAP         = 18,
    DF_SYS_VMO_PIN_DMA       = 19,
    DF_SYS_DMA_MAP           = 20,
    DF_SYS_DMA_REMAP         = 21,
    DF_SYS_DMA_UNMAP         = 22,
    DF_SYS_VMO_MAP_FILE      = 23,
    DF_SYS_DEV_LIST          = 24,
    DF_SYS_DEV_LOOKUP        = 25,
    DF_SYS_THREAD_JOIN       = 26,
    DF_SYS_TASK_SPAWN_EX     = 27,
    DF_SYS_FAULT_HANDLER_REG = 28,

    DF_SYS_CHANNEL_CREATE    = 32,
    DF_SYS_CHANNEL_SEND      = 33,
    DF_SYS_CHANNEL_RECV      = 34,
    DF_SYS_FENCE_CREATE      = 35,
    DF_SYS_FENCE_SIGNAL      = 36,
    DF_SYS_FENCE_WAIT        = 37,
    DF_SYS_PIPE_CREATE       = 38,

    DF_SYS_FS_OPEN           = 48,
    DF_SYS_FS_READ           = 49,
    DF_SYS_FS_WRITE          = 50,
    DF_SYS_FS_CLOSE          = 51,
    DF_SYS_FS_STAT           = 52,
    DF_SYS_FS_LIST           = 53,
    DF_SYS_FS_MKDIR          = 54,
    DF_SYS_FS_UNLINK         = 55,
    DF_SYS_FS_RENAME         = 56,
    DF_SYS_FS_CLONE          = 57,
    DF_SYS_FS_SNAPSHOT       = 58,
    DF_SYS_FS_SEEK           = 59,
    DF_SYS_FS_TRUNCATE       = 60,
    DF_SYS_FS_GETCWD         = 61,
    DF_SYS_FS_CHDIR          = 62,

    DF_SYS_ACCEL_QUERY       = 64,
    DF_SYS_ACCEL_CREATE_Q    = 65,
    DF_SYS_ACCEL_MAP_VMO     = 66,
    DF_SYS_ACCEL_SUBMIT      = 67,

    DF_SYS_GFX_BLIT_LAYER    = 76,

    DF_SYS_NET_INFO          = 80,
    DF_SYS_NET_DHCP          = 81,
    DF_SYS_NET_PING          = 82,
    DF_SYS_VPP_STATS         = 83,
    DF_SYS_DMA_FILE_TO_GPU   = 84,
    DF_SYS_NET_TCP_EXCHANGE  = 85,
    DF_SYS_NET_SOCKET        = 86,
    DF_SYS_NET_CONNECT       = 87,
    DF_SYS_NET_SEND          = 88,
    DF_SYS_NET_RECV          = 89,
    DF_SYS_NET_CLOSE         = 90,
    DF_SYS_NET_DNS_LOOKUP    = 91,

    DF_SYS_GFX_INFO          = 96,
    DF_SYS_GFX_SUBMIT        = 97,
    DF_SYS_GFX_DRAW_TEXT     = 98,
    DF_SYS_INPUT_POLL        = 99,

    DF_SYS_SEC_STATUS        = 100,
    DF_SYS_SEC_UNLOCK_USER   = 101,
    DF_SYS_SEC_LOCK_VAULT    = 102,
    DF_SYS_SEC_ATTEST        = 103,
    DF_SYS_PERM_REQUEST      = 104,
    DF_SYS_PERM_CHECK        = 105,
    DF_SYS_PERM_REVOKE_APP   = 106,
};

#ifndef DF_SYS_GFX_BLIT_LAYER
#define DF_SYS_GFX_BLIT_LAYER 76
#endif

enum df_perm_kind {
    DF_PERM_DEVICE = 1,
    DF_PERM_NET    = 2,
    DF_PERM_PATH   = 3,
};

enum df_open_flags {
    DF_O_READ   = 1u << 0,
    DF_O_WRITE  = 1u << 1,
    DF_O_CREATE = 1u << 2,
    DF_O_TRUNC  = 1u << 3,
};

enum df_seek_whence {
    DF_SEEK_SET = 0u,
    DF_SEEK_CUR = 1u,
    DF_SEEK_END = 2u,
};

enum df_prot_flags {
    DF_PROT_R = 1u << 0,
    DF_PROT_W = 1u << 1,
    DF_PROT_X = 1u << 2,
};

#ifndef DF_SPAWN_EX_DESC_DEFINED
#define DF_SPAWN_EX_DESC_DEFINED 1
typedef struct df_spawn_ex_desc {
    uint64_t path_ptr;
    uint64_t path_len;
    uint64_t argv_ptr;
    uint64_t argv_len;
    uint64_t envp_ptr;
    uint64_t envp_len;
    uint32_t stdin_h;
    uint32_t stdout_h;
    uint32_t stderr_h;
} df_spawn_ex_desc_t;
#endif

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(df_spawn_ex_desc_t) == 64, "df_spawn_ex_desc_t must match Rust SpawnExDesc");
#endif

typedef struct df_core_lease_req {
    uint32_t core_id;        /* UINT32_MAX = allocate by class */
    uint32_t core_class;     /* 0 = any, 1 = P-core, 2 = E-core */
    uint32_t exclusive_nohz; /* 1 = exclusive NOHZ_FULL pinning */
    uint32_t reserved;
} df_core_lease_req_t;

typedef struct df_file_stat {
    uint64_t size_bytes;
    uint32_t crc32c;
    uint32_t kind; /* 1 = file, 2 = dir */
} df_file_stat_t;

typedef struct df_accel_desc {
    uint32_t compute_units;
    uint16_t max_queues;
    uint8_t  unified_memory;
    uint8_t  rebar_supported;
    uint64_t vram_bytes;
    char     isa_name[32];
} df_accel_desc_t;

typedef struct df_device_record {
    uint32_t id;
    uint32_t dev_class;
    uint16_t pci_vendor;
    uint16_t pci_device;
    char     name[24];
    char     driver[24];
    char     mount_or_iface[32];
} df_device_record_t;

enum df_dma_access {
    DF_DMA_READ  = 1u << 0,
    DF_DMA_WRITE = 1u << 1,
    DF_DMA_RW    = (1u << 0) | (1u << 1),
};

typedef struct df_dma_mapping_info {
    uint32_t dma_cap;
    uint32_t device_id;
    uint32_t path_kind; /* 0 = ZeroCopyUnified, 1 = PciePeerToPeer, 2 = StagedVmoDma */
    uint32_t access;
    uint64_t dev_iova;
    uint64_t size_bytes;
} df_dma_mapping_info_t;

typedef struct df_dma_report {
    uint64_t gpu_iova;
    uint64_t bytes;
    uint32_t path_kind;
    uint32_t crc32c;
} df_dma_report_t;

/* Native OS Window Handle & Zero-Copy Dirty-Rect Layer Blit ABI */
typedef struct df_gfx_surface_blit {
    uint32_t layer_id;
    uint32_t src_stride;
    uint32_t dst_x;
    uint32_t dst_y;
    uint32_t width;
    uint32_t height;
    uint32_t is_bgr;
    uint32_t flags;
    uint64_t src_pixels_va;
} df_gfx_surface_blit_t;

#ifndef DF_WIN_FLAG_BGR8
#define DF_WIN_FLAG_BGR8          (1u)
#endif
#ifndef DF_WIN_FLAG_LOOM_GPU
#define DF_WIN_FLAG_LOOM_GPU      (2u)
#endif
#ifndef DF_WIN_FLAG_GLASS_CHROME
#define DF_WIN_FLAG_GLASS_CHROME  (4u)
#endif

#ifndef WIN_FLAG_BGR8
#define WIN_FLAG_BGR8             (1u)
#define WIN_FLAG_LOOM_GPU         (2u)
#define WIN_FLAG_GLASS_CHROME     (4u)
#endif

typedef struct df_window_handle {
    uint32_t window_id;
    uint32_t layer_id;
    df_cap_t surface_vmo;
    df_cap_t event_channel;
    df_cap_t present_channel;
    uint32_t gpu_device_id;
    uint32_t width;
    uint32_t height;
    uint32_t stride_pixels;
    uint32_t scale_milli;
    uint32_t flags;
    uint32_t form_factor; /* 0 = Desktop, 1 = Tablet, 2 = Phone */
} df_window_handle_t;

#ifndef DF_WIN_EV_NONE
#define DF_WIN_EV_NONE            (0u)
#define DF_WIN_EV_KEY_CHAR        (1u)
#define DF_WIN_EV_KEY_ENTER       (2u)
#define DF_WIN_EV_KEY_BACKSPACE   (3u)
#define DF_WIN_EV_MOUSE_MOVE      (4u)
#define DF_WIN_EV_MOUSE_BUTTON    (5u)
#define DF_WIN_EV_TOUCH_DOWN      (6u)
#define DF_WIN_EV_TOUCH_MOVE      (7u)
#define DF_WIN_EV_TOUCH_UP        (8u)
#define DF_WIN_EV_TOUCH_PINCH     (9u)
#define DF_WIN_EV_RESIZE          (10u)
#define DF_WIN_EV_FOCUS           (11u)
#define DF_WIN_EV_CLOSE           (12u)
#define DF_WIN_EV_OSK_HEIGHT      (13u)
#endif

#ifndef WIN_EV_NONE
#define WIN_EV_NONE               (0u)
#define WIN_EV_KEY_CHAR           (1u)
#define WIN_EV_KEY_ENTER          (2u)
#define WIN_EV_KEY_BACKSPACE      (3u)
#define WIN_EV_MOUSE_MOVE         (4u)
#define WIN_EV_MOUSE_BUTTON       (5u)
#define WIN_EV_TOUCH_DOWN         (6u)
#define WIN_EV_TOUCH_MOVE         (7u)
#define WIN_EV_TOUCH_UP           (8u)
#define WIN_EV_TOUCH_PINCH        (9u)
#define WIN_EV_RESIZE             (10u)
#define WIN_EV_FOCUS              (11u)
#define WIN_EV_CLOSE              (12u)
#define WIN_EV_OSK_HEIGHT         (13u)
#endif

typedef struct df_window_event {
    uint32_t kind;
    uint32_t window_id;
    uint32_t a;
    uint32_t b;
    uint32_t mods;
    uint32_t _pad;
    uint64_t timestamp_ns;
} df_window_event_t;

typedef struct df_window_present {
    uint32_t window_id;
    uint32_t layer_id;
    uint32_t dmg_x;
    uint32_t dmg_y;
    uint32_t dmg_w;
    uint32_t dmg_h;
    uint32_t loom_gpu_submitted;
    uint32_t frame_seq;
} df_window_present_t;

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(df_gfx_surface_blit_t) == 40, "df_gfx_surface_blit_t must match Rust GfxSurfaceBlitAbi");
_Static_assert(sizeof(df_window_handle_t) == 48, "df_window_handle_t must match Rust WindowHandleAbi");
_Static_assert(sizeof(df_window_event_t) == 32, "df_window_event_t must match Rust WindowEventMsg");
_Static_assert(sizeof(df_window_present_t) == 32, "df_window_present_t must match Rust WindowPresentMsg");
#endif

static inline df_ssize_t df_syscall6(
    uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
    uint64_t a3, uint64_t a4, uint64_t a5
) {
#if defined(__x86_64__)
    df_ssize_t ret;
    register uint64_t r10 __asm__("r10") = a3;
    register uint64_t r8  __asm__("r8")  = a4;
    register uint64_t r9  __asm__("r9")  = a5;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory"
    );
    return ret;
#elif defined(__aarch64__)
    register uint64_t x8 __asm__("x8") = nr;
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x2 __asm__("x2") = a2;
    register uint64_t x3 __asm__("x3") = a3;
    register uint64_t x4 __asm__("x4") = a4;
    register uint64_t x5 __asm__("x5") = a5;
    __asm__ volatile(
        "svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
        : "memory"
    );
    return (df_ssize_t)x0;
#elif defined(__riscv) && (__riscv_xlen == 64)
    register uint64_t a7_r __asm__("a7") = nr;
    register uint64_t a0_r __asm__("a0") = a0;
    register uint64_t a1_r __asm__("a1") = a1;
    register uint64_t a2_r __asm__("a2") = a2;
    register uint64_t a3_r __asm__("a3") = a3;
    register uint64_t a4_r __asm__("a4") = a4;
    register uint64_t a5_r __asm__("a5") = a5;
    __asm__ volatile(
        "ecall"
        : "+r"(a0_r)
        : "r"(a7_r), "r"(a1_r), "r"(a2_r), "r"(a3_r), "r"(a4_r), "r"(a5_r)
        : "memory"
    );
    return (df_ssize_t)a0_r;
#else
    (void)nr; (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    return -38;
#endif
}

#ifdef __cplusplus
}
#endif
