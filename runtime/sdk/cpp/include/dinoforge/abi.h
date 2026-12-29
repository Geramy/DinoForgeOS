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

    DF_SYS_GFX_CREATE_LAYER  = 74,
    DF_SYS_GFX_DESTROY_LAYER = 75,
    DF_SYS_GFX_BLIT_LAYER    = 76,
    DF_SYS_GFX_SET_LAYER_PROPS = 77,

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
    DF_SYS_PERM_POLL_PENDING = 107,
    DF_SYS_PERM_DECIDE       = 108,

    DF_SYS_VMO_PROTECT       = 109,
    DF_SYS_EPOLL_CREATE      = 110,
    DF_SYS_EPOLL_CTL         = 111,
    DF_SYS_EPOLL_WAIT        = 112,
    DF_SYS_EVENTFD           = 113,
    DF_SYS_SOCKETPAIR        = 114,
    DF_SYS_SOCKET_SENDMSG    = 115,
    DF_SYS_SOCKET_RECVMSG    = 116,
    DF_SYS_SOCKET_BIND       = 117,
    DF_SYS_SOCKET_LISTEN     = 118,
    DF_SYS_SOCKET_ACCEPT     = 119,
    DF_SYS_SOCKET_SETOPT     = 120,
    DF_SYS_GETRANDOM         = 121,
    DF_SYS_GETPID_TID        = 122,
    DF_SYS_KILL_SIGNAL       = 123,
    DF_SYS_SOCKET_GETNAME    = 124,
    DF_SYS_MMAP_ANON         = 125,
    DF_SYS_YIELD_SAFE_POINT  = 127,
};

#ifndef DF_SYS_GFX_BLIT_LAYER
#define DF_SYS_GFX_BLIT_LAYER 76
#endif

#ifndef DF_SYS_FUTEX_WAIT_TIMEOUT
#define DF_SYS_FUTEX_WAIT_TIMEOUT 46L
#endif

#ifndef DF_SYS_TASK_GET_STDIO
#define DF_SYS_TASK_GET_STDIO 47L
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
    DF_PROT_NONE = 0u,
    DF_PROT_R    = 1u << 0,
    DF_PROT_W    = 1u << 1,
    DF_PROT_X    = 1u << 2,
};

#ifndef DF_MAP_SHARED
#define DF_MAP_SHARED    0x01u
#define DF_MAP_PRIVATE   0x02u
#define DF_MAP_FIXED     0x10u
#define DF_MAP_ANONYMOUS 0x20u
#define DF_MAP_ANON      DF_MAP_ANONYMOUS
#endif

/* Epoll flags, control ops, and uniform 16-byte event layout (all architectures) */
#ifndef DF_EPOLLIN
#define DF_EPOLLIN        0x001u
#define DF_EPOLLOUT       0x004u
#define DF_EPOLLERR       0x008u
#define DF_EPOLLHUP       0x010u
#define DF_EPOLLET        0x80000000u
#define DF_EPOLL_CTL_ADD  1
#define DF_EPOLL_CTL_DEL  2
#define DF_EPOLL_CTL_MOD  3
#define DF_EPOLL_CLOEXEC  0x80000
#endif

#ifndef DF_EPOLLPRI
#define DF_EPOLLPRI       0x002u
#define DF_EPOLLRDHUP     0x2000u
#define DF_EPOLLONESHOT   0x40000000u
#endif

#ifndef DF_EPOLL_EVENT_ABI_DEFINED
#define DF_EPOLL_EVENT_ABI_DEFINED 1
typedef struct df_epoll_event_abi {
    uint32_t events;
    uint32_t _pad;
    uint64_t data;
} df_epoll_event_abi_t;
#endif

/* EventFd flags */
#ifndef DF_EFD_SEMAPHORE
#define DF_EFD_SEMAPHORE  0x00001
#define DF_EFD_NONBLOCK   0x00800
#define DF_EFD_CLOEXEC    0x80000
#endif

/* AF_UNIX / Socket / SCM_RIGHTS constants and message descriptor */
#ifndef DF_AF_UNIX
#define DF_AF_UNIX        1
#define DF_SOCK_STREAM    1
#define DF_SOCK_DGRAM     2
#define DF_SOCK_SEQPACKET 5
#define DF_SOCK_NONBLOCK  0x00800
#define DF_SOCK_CLOEXEC   0x80000
#endif

#ifndef DF_AF_INET
#define DF_AF_INET        2
#define DF_SOL_SOCKET     1
#define DF_SCM_RIGHTS     1
#define DF_MAX_SCM_RIGHTS 16u
#endif

#ifndef DF_SOCKET_MSG_DESC_DEFINED
#define DF_SOCKET_MSG_DESC_DEFINED 1
typedef struct df_socket_msg_desc {
    uint64_t iov_ptr;
    size_t   iov_count;
    uint64_t rights_caps_ptr;
    size_t   rights_count;
    uint32_t flags;
    uint32_t _pad;
} df_socket_msg_desc_t;
#endif

/* Frozen kernel errno values (Errno::Perm == -1) */
#ifndef DF_ABI_ERR_OK
#define DF_ABI_ERR_OK      (0)
#define DF_ABI_ERR_PERM    (-1)
#define DF_ABI_ERR_NOENT   (-2)
#define DF_ABI_ERR_BADCAP  (-9)
#define DF_ABI_ERR_AGAIN   (-11)
#define DF_ABI_ERR_NOMEM   (-12)
#define DF_ABI_ERR_FAULT   (-14)
#define DF_ABI_ERR_BUSY    (-16)
#define DF_ABI_ERR_INVAL   (-22)
#define DF_ABI_ERR_NOSYS   (-38)
#define DF_ABI_ERR_TIMEDOUT (-110)
#endif

#ifndef DF_ERR_TIMEDOUT
#define DF_ERR_TIMEDOUT (-110)
#endif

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

#ifndef DF_STDIO_CAP_CLOSED
#define DF_STDIO_CAP_CLOSED  0xFFFFFFFFu
#define DF_STDIO_KIND_CONSOLE 0u
#define DF_STDIO_KIND_FILE    1u
#define DF_STDIO_KIND_PIPE    4u
#define DF_STDIO_KIND_SOCKET  7u
#define DF_STDIO_KIND_DEVNULL 8u
#endif

#ifndef DF_STDIO_SLOT_DESC_DEFINED
#define DF_STDIO_SLOT_DESC_DEFINED 1
typedef struct df_stdio_slot_desc {
    uint32_t cap_id;
    uint32_t kind;
} df_stdio_slot_desc_t;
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
_Static_assert(sizeof(df_epoll_event_abi_t) == 16, "df_epoll_event_abi_t must match Rust EpollEvent");
_Static_assert(sizeof(df_socket_msg_desc_t) == (24 + 2 * sizeof(size_t)), "df_socket_msg_desc_t must match Rust SocketMsgDesc");
_Static_assert(sizeof(df_stdio_slot_desc_t) == 8, "df_stdio_slot_desc_t must match Rust StdioSlotDesc");
#endif

/* ============================================================================
 * Cooperative Preemption & `.dinoforge.sched` Scheduling ABI
 * Matches `dinoforge/runtime/abi/src/sched.rs` byte-for-byte.
 * ============================================================================ */

#if defined(__cplusplus)
#define DF_ABI_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#define DF_ABI_ALIGNAS(n) alignas(n)
#define DF_ABI_ALIGNOF(t) alignof(t)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define DF_ABI_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#define DF_ABI_ALIGNAS(n) _Alignas(n)
#define DF_ABI_ALIGNOF(t) _Alignof(t)
#else
#define DF_ABI_STATIC_ASSERT(cond, msg)
#define DF_ABI_ALIGNAS(n) __attribute__((aligned(n)))
#define DF_ABI_ALIGNOF(t) __alignof__(t)
#endif

#ifndef DF_SCHED_SECTION_NAME
#define DF_SCHED_SECTION_NAME         ".dinoforge.sched"
#define DF_SCHED_MAGIC                0x43534644u /* "DFSC" little-endian */
#define DF_SCHED_VERSION              1u
#define DF_SCHED_HEADER_SIZE          64u
#define DF_SCHED_CRITICAL_RANGE_SIZE  24u
#define DF_SCHED_SAFE_POINT_SIZE      16u
#endif

/* SchedSectionHeader::flags */
#ifndef DF_SCHED_FLAG_COOP_YIELD
#define DF_SCHED_FLAG_COOP_YIELD        (1u << 0)
#define DF_SCHED_FLAG_CRITICAL_SECTIONS (1u << 1)
#define DF_SCHED_FLAG_PIE_RELATIVE      (1u << 2)
#define DF_SCHED_FLAG_HAS_SAFE_POINTS   (1u << 3)
#define DF_SCHED_FLAG_NO_PREEMPT_DEFER  (1u << 4)
#define DF_SCHED_FLAGS_VALID_MASK       0x1Fu
#endif

/* SchedCriticalRange::flags */
#ifndef DF_SCHED_CRIT_SPINLOCK
#define DF_SCHED_CRIT_SPINLOCK          (1u << 0)
#define DF_SCHED_CRIT_ALLOCATOR         (1u << 1)
#define DF_SCHED_CRIT_LOCKFREE          (1u << 2)
#define DF_SCHED_CRIT_ATOMIC_SEQ        (1u << 3)
#define DF_SCHED_CRIT_FLAGS_VALID_MASK  0x0Fu
#endif

/* SchedSafePoint::flags */
#ifndef DF_SCHED_SP_LOOP_BACKEDGE
#define DF_SCHED_SP_LOOP_BACKEDGE       (1u << 0)
#define DF_SCHED_SP_CALL_RETURN         (1u << 1)
#define DF_SCHED_SP_EPOCH_BOUNDARY      (1u << 2)
#define DF_SCHED_SP_FLAGS_VALID_MASK    0x07u
#endif

/* Flags for DF_SYS_YIELD_SAFE_POINT (a0) */
#ifndef DF_YIELD_SAFE_POINT_COOPERATIVE
#define DF_YIELD_SAFE_POINT_COOPERATIVE   0u
#define DF_YIELD_SAFE_POINT_EXIT_CRITICAL (1u << 0)
#define DF_YIELD_SAFE_POINT_ACK_PREEMPT   (1u << 1)
#define DF_YIELD_SAFE_POINT_VALID_FLAGS   0x03u
#endif

enum df_sched_workload_class {
    DF_WORKLOAD_UNSPECIFIED        = 0,
    DF_WORKLOAD_INTERACTIVE        = 1,
    DF_WORKLOAD_LATENCY_CRITICAL   = 2,
    DF_WORKLOAD_THROUGHPUT_COMPUTE = 3,
    DF_WORKLOAD_IO_BOUND           = 4,
    DF_WORKLOAD_IDLE_BACKGROUND    = 5,
};

typedef struct df_sched_section_header {
    uint32_t magic;
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint32_t workload_class;
    uint32_t crit_range_offset;
    uint32_t crit_range_count;
    uint32_t safe_point_offset;
    uint32_t safe_point_count;
    uint32_t section_size;
    uint32_t checksum;
    uint64_t base_vaddr;
    uint32_t grace_hint_ns;
    uint32_t _reserved0;
    uint64_t _reserved1;
} df_sched_section_header_t;

typedef struct df_sched_critical_range {
    uint64_t start_pc;
    uint64_t end_pc;
    uint32_t flags;
    uint32_t max_cycles_hint;
} df_sched_critical_range_t;

typedef struct df_sched_safe_point {
    uint64_t pc;
    uint32_t cost_hint;
    uint32_t flags;
} df_sched_safe_point_t;

#ifndef DF_PREEMPT_CONTROL_VERSION
#define DF_PREEMPT_CONTROL_VERSION     1u
#define DF_PREEMPT_CONTROL_PAGE_SIZE   128u

/* Kernel-authoritative preempt_requested bits */
#define DF_PREEMPT_REQ_NONE              0u
#define DF_PREEMPT_REQ_YIELD             (1u << 0)
#define DF_PREEMPT_REQ_TIMESLICE_EXPIRED (1u << 1)
#define DF_PREEMPT_REQ_HIGHER_PRIO       (1u << 2)
#define DF_PREEMPT_REQ_AFFINITY_MIGRATE  (1u << 3)
#define DF_PREEMPT_REQ_GRACE_EXPIRED     (1u << 4)

/* Kernel-authoritative control flags */
#define DF_PREEMPT_CTL_ENABLED           (1u << 0)
#define DF_PREEMPT_CTL_HAS_SCHED_SECTION (1u << 1)
#define DF_PREEMPT_CTL_THROTTLED         (1u << 2)
#define DF_PREEMPT_CTL_PINNED_LEASE      (1u << 3)

/* Userspace hint flags */
#define DF_PREEMPT_USER_COOP_RUNTIME     (1u << 0)
#define DF_PREEMPT_USER_URGENT_LOCK      (1u << 1)
#endif

/*
 * Kernel-mapped shared per-thread PreemptControlPage (128 bytes, 64-byte aligned).
 * - Cache Line 0 (bytes 0..64): KERNEL-AUTHORITATIVE fields written solely by the kernel.
 *   `preempt_requested` sits at offset 0 so userspace checks it with 1 single L1 load.
 * - Cache Line 1 (bytes 64..128): USERSPACE HINT fields written by the owning thread.
 *   The kernel treats Cache Line 1 strictly as untrusted hints verified against `.dinoforge.sched`.
 */
typedef struct df_preempt_control_page {
    /* Cache Line 0 (0..64): Kernel-authoritative */
    DF_ABI_ALIGNAS(64) uint32_t preempt_requested;
    uint32_t cpu_id;
    uint64_t preempt_seq;
    uint64_t grace_deadline_ns;
    uint32_t abuse_strikes;
    uint32_t flags;
    uint32_t version;
    uint32_t struct_size;
    uint64_t _k_reserved[3];

    /* Cache Line 1 (64..128): Userspace hints */
    uint32_t in_critical_section;
    uint32_t user_flags;
    uint64_t crit_pc_hint;
    uint64_t yield_seq_hint;
    uint64_t _u_reserved[5];
} df_preempt_control_page_t;

DF_ABI_STATIC_ASSERT(sizeof(df_sched_section_header_t) == 64, "df_sched_section_header_t must be 64 bytes");
DF_ABI_STATIC_ASSERT(DF_ABI_ALIGNOF(df_sched_section_header_t) == 8, "df_sched_section_header_t align must be 8");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, magic) == 0, "magic offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, version) == 4, "version offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, header_size) == 6, "header_size offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, flags) == 8, "flags offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, workload_class) == 12, "workload_class offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, crit_range_offset) == 16, "crit_range_offset offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, crit_range_count) == 20, "crit_range_count offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, safe_point_offset) == 24, "safe_point_offset offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, safe_point_count) == 28, "safe_point_count offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, section_size) == 32, "section_size offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, checksum) == 36, "checksum offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, base_vaddr) == 40, "base_vaddr offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, grace_hint_ns) == 48, "grace_hint_ns offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, _reserved0) == 52, "_reserved0 offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_section_header_t, _reserved1) == 56, "_reserved1 offset");

DF_ABI_STATIC_ASSERT(sizeof(df_sched_critical_range_t) == 24, "df_sched_critical_range_t must be 24 bytes");
DF_ABI_STATIC_ASSERT(DF_ABI_ALIGNOF(df_sched_critical_range_t) == 8, "df_sched_critical_range_t align must be 8");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_critical_range_t, start_pc) == 0, "start_pc offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_critical_range_t, end_pc) == 8, "end_pc offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_critical_range_t, flags) == 16, "flags offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_critical_range_t, max_cycles_hint) == 20, "max_cycles_hint offset");

DF_ABI_STATIC_ASSERT(sizeof(df_sched_safe_point_t) == 16, "df_sched_safe_point_t must be 16 bytes");
DF_ABI_STATIC_ASSERT(DF_ABI_ALIGNOF(df_sched_safe_point_t) == 8, "df_sched_safe_point_t align must be 8");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_safe_point_t, pc) == 0, "pc offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_safe_point_t, cost_hint) == 8, "cost_hint offset");
DF_ABI_STATIC_ASSERT(offsetof(df_sched_safe_point_t, flags) == 12, "flags offset");

DF_ABI_STATIC_ASSERT(sizeof(df_preempt_control_page_t) == 128, "df_preempt_control_page_t must be 128 bytes");
DF_ABI_STATIC_ASSERT(DF_ABI_ALIGNOF(df_preempt_control_page_t) == 64, "df_preempt_control_page_t align must be 64");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, preempt_requested) == 0, "preempt_requested offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, cpu_id) == 4, "cpu_id offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, preempt_seq) == 8, "preempt_seq offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, grace_deadline_ns) == 16, "grace_deadline_ns offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, abuse_strikes) == 24, "abuse_strikes offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, flags) == 28, "flags offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, version) == 32, "version offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, struct_size) == 36, "struct_size offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, _k_reserved) == 40, "_k_reserved offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, in_critical_section) == 64, "in_critical_section offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, user_flags) == 68, "user_flags offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, crit_pc_hint) == 72, "crit_pc_hint offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, yield_seq_hint) == 80, "yield_seq_hint offset");
DF_ABI_STATIC_ASSERT(offsetof(df_preempt_control_page_t, _u_reserved) == 88, "_u_reserved offset");

/* Fast-path 1-load check for userspace cooperative safe points. */
static inline uint32_t df_preempt_load_requested(const df_preempt_control_page_t* page) {
#if defined(__clang__) || defined(__GNUC__)
    return __atomic_load_n(&page->preempt_requested, __ATOMIC_ACQUIRE);
#else
    return *(const volatile uint32_t*)&page->preempt_requested;
#endif
}

static inline void df_preempt_set_in_critical(df_preempt_control_page_t* page, uint32_t depth) {
#if defined(__clang__) || defined(__GNUC__)
    __atomic_store_n(&page->in_critical_section, depth, __ATOMIC_RELEASE);
#else
    *(volatile uint32_t*)&page->in_critical_section = depth;
#endif
}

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
