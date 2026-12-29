//! Process, thread, VMO/mmap, core lease, IPC channel, and timeline fence wrappers.

pub mod process;
pub mod sync_ipc;
pub mod vmo_lease;

pub use process::{
    GET_PID, GET_TID, MAP_ANON, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, PROT_NONE,
    PROT_R, PROT_W, PROT_X, SpawnExDesc, clock_now_ns, exit, futex, get_args, get_pid_tid,
    get_tls, getpid, gettid, kill_signal, map_file_vmo, mmap_anon, pipe_create,
    register_fault_handler, set_tls, spawn, spawn_ex, task, thread_create, thread_join,
    vmo_protect_cap, vmo_protect_va, wait,
};
pub use sync_ipc::channel::Channel;
pub use sync_ipc::fence::Fence;
pub use sync_ipc::{channel, fence};
pub use vmo_lease::{CoreLease, Vmo};
