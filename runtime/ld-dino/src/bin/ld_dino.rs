#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod entry_impl {
    use core::arch::global_asm;
    use core::panic::PanicInfo;

    use ld_dino::elf64::Elf64Machine;
    use ld_dino::runtime::{
        DlInfoC, DlIteratePhdrCallback, TlsIndex, cabi_dl_iterate_phdr, cabi_dladdr, cabi_dlclose,
        cabi_dlerror, cabi_dlopen, cabi_dlsym, cabi_run_main_inits, cabi_tls_get_addr,
        ld_dino_bootstrap_entry,
    };
    #[cfg(target_arch = "aarch64")]
    use ld_dino::runtime::{
        __LD_DINO_TLSDESC_CACHE, cabi_tlsdesc_dynamic_resolve, register_tlsdesc_trampolines,
    };
    use runtime_syslib::{VmoAllocator, debug_write, exit};

    #[global_allocator]
    static ALLOCATOR: VmoAllocator = VmoAllocator::new();

    #[cfg(target_arch = "aarch64")]
    global_asm!(
        r#"
.global _start
.type _start, @function
_start:
    // Save original 16-byte-aligned SysV SP (`[argc, argv..., 0, envp..., 0, auxv...]`)
    mov x19, sp
    mov x0, sp
    bl ld_dino_rust_entry
    // x0 = AT_ENTRY; restore original SP, clear LR (x30 = 0), and jump to AT_ENTRY
    mov x16, x0
    mov sp, x19
    mov x30, #0
    mov x0, #0
    br x16
.size _start, . - _start

.hidden __ld_dino_tlsdesc_static
.global __ld_dino_tlsdesc_static
.type __ld_dino_tlsdesc_static, @function
__ld_dino_tlsdesc_static:
    ldr x0, [x0, #8]
    ret
.size __ld_dino_tlsdesc_static, . - __ld_dino_tlsdesc_static

.hidden __ld_dino_tlsdesc_dynamic
.global __ld_dino_tlsdesc_dynamic
.type __ld_dino_tlsdesc_dynamic, @function
__ld_dino_tlsdesc_dynamic:
    // Lock-free, zero-syscall, 80-byte-stack fast path probing `__LD_DINO_TLSDESC_CACHE`.
    sub sp, sp, #80
    stp x1, x2, [sp, #0]
    stp x3, x4, [sp, #16]
    stp x5, x6, [sp, #32]
    stp x7, x8, [sp, #48]
    mrs x1, nzcv
    stp x0, x1, [sp, #64]

    mrs x1, tpidr_el0
    cbz x1, .Ltlsdesc_slow_pop
    ldr x2, [x0, #8]
    cbz x2, .Ltlsdesc_slow_pop
    ldp x2, x3, [x2]

    lsr x4, x1, #4
    movz x5, #0x7C15
    movk x5, #0x7F4A, lsl #16
    movk x5, #0x79B9, lsl #32
    movk x5, #0x9E37, lsl #48
    mul x4, x4, x5
    eor x4, x4, x2
    and x4, x4, #2047

    adrp x5, __LD_DINO_TLSDESC_CACHE
    add x5, x5, :lo12:__LD_DINO_TLSDESC_CACHE
    mov w8, #8
.Ltlsdesc_probe:
    add x6, x5, x4, lsl #5
    ldar x7, [x6]
    cbz x7, .Ltlsdesc_slow_pop
    ldp x7, x0, [x6, #8]
    cmp x7, x1
    ccmp x0, x2, #0, eq
    b.eq .Ltlsdesc_hit
    add x4, x4, #1
    and x4, x4, #2047
    subs w8, w8, #1
    b.ne .Ltlsdesc_probe

.Ltlsdesc_slow_pop:
    ldr x1, [sp, #72]
    msr nzcv, x1
    ldr x0, [sp, #64]
    ldp x1, x2, [sp, #0]
    ldp x3, x4, [sp, #16]
    ldp x5, x6, [sp, #32]
    ldp x7, x8, [sp, #48]
    add sp, sp, #80

.Ltlsdesc_slow:
    sub sp, sp, #768
    stp x1,  x2,  [sp, #0]
    stp x3,  x4,  [sp, #16]
    stp x5,  x6,  [sp, #32]
    stp x7,  x8,  [sp, #48]
    stp x9,  x10, [sp, #64]
    stp x11, x12, [sp, #80]
    stp x13, x14, [sp, #96]
    stp x15, x16, [sp, #112]
    stp x17, x18, [sp, #128]
    stp x19, x20, [sp, #144]
    stp x21, x22, [sp, #160]
    stp x23, x24, [sp, #176]
    stp x25, x26, [sp, #192]
    stp x27, x28, [sp, #208]
    stp x29, x30, [sp, #224]
    mrs x1, nzcv
    str x1, [sp, #240]
    stp q0,  q1,  [sp, #256]
    stp q2,  q3,  [sp, #288]
    stp q4,  q5,  [sp, #320]
    stp q6,  q7,  [sp, #352]
    stp q8,  q9,  [sp, #384]
    stp q10, q11, [sp, #416]
    stp q12, q13, [sp, #448]
    stp q14, q15, [sp, #480]
    stp q16, q17, [sp, #512]
    stp q18, q19, [sp, #544]
    stp q20, q21, [sp, #576]
    stp q22, q23, [sp, #608]
    stp q24, q25, [sp, #640]
    stp q26, q27, [sp, #672]
    stp q28, q29, [sp, #704]
    stp q30, q31, [sp, #736]

    ldr x0, [x0, #8]
    bl cabi_tlsdesc_dynamic_resolve

    ldp q0,  q1,  [sp, #256]
    ldp q2,  q3,  [sp, #288]
    ldp q4,  q5,  [sp, #320]
    ldp q6,  q7,  [sp, #352]
    ldp q8,  q9,  [sp, #384]
    ldp q10, q11, [sp, #416]
    ldp q12, q13, [sp, #448]
    ldp q14, q15, [sp, #480]
    ldp q16, q17, [sp, #512]
    ldp q18, q19, [sp, #544]
    ldp q20, q21, [sp, #576]
    ldp q22, q23, [sp, #608]
    ldp q24, q25, [sp, #640]
    ldp q26, q27, [sp, #672]
    ldp q28, q29, [sp, #704]
    ldp q30, q31, [sp, #736]
    ldr x1, [sp, #240]
    msr nzcv, x1
    ldp x1,  x2,  [sp, #0]
    ldp x3,  x4,  [sp, #16]
    ldp x5,  x6,  [sp, #32]
    ldp x7,  x8,  [sp, #48]
    ldp x9,  x10, [sp, #64]
    ldp x11, x12, [sp, #80]
    ldp x13, x14, [sp, #96]
    ldp x15, x16, [sp, #112]
    ldp x17, x18, [sp, #128]
    ldp x19, x20, [sp, #144]
    ldp x21, x22, [sp, #160]
    ldp x23, x24, [sp, #176]
    ldp x25, x26, [sp, #192]
    ldp x27, x28, [sp, #208]
    ldp x29, x30, [sp, #224]
    add sp, sp, #768
    ret

.Ltlsdesc_hit:
    ldr x0, [x6, #24]
    sub x0, x0, x1
    add x0, x0, x3
    ldr x1, [sp, #72]
    msr nzcv, x1
    ldp x1, x2, [sp, #0]
    ldp x3, x4, [sp, #16]
    ldp x5, x6, [sp, #32]
    ldp x7, x8, [sp, #48]
    add sp, sp, #80
    ret
.size __ld_dino_tlsdesc_dynamic, . - __ld_dino_tlsdesc_dynamic
"#
    );

    #[cfg(target_arch = "x86_64")]
    global_asm!(
        r#"
.global _start
.type _start, @function
_start:
    // Save original 16-byte-aligned SysV RSP (`[argc, argv..., 0, envp..., 0, auxv...]`)
    mov r12, rsp
    mov rdi, rsp
    and rsp, -16
    call ld_dino_rust_entry
    // rax = AT_ENTRY; restore original RSP, clear rdx (rtld_fini = 0), and jump to AT_ENTRY
    mov rsp, r12
    xor edx, edx
    jmp rax
.size _start, . - _start
"#
    );

    #[unsafe(no_mangle)]
    pub extern "C" fn ld_dino_rust_entry(sp: *const u64) -> u64 {
        #[cfg(target_arch = "aarch64")]
        let machine = {
            let static_fn: u64;
            let dynamic_fn: u64;
            unsafe {
                core::arch::asm!(
                    "adrp {s}, __ld_dino_tlsdesc_static",
                    "add {s}, {s}, :lo12:__ld_dino_tlsdesc_static",
                    "adrp {d}, __ld_dino_tlsdesc_dynamic",
                    "add {d}, {d}, :lo12:__ld_dino_tlsdesc_dynamic",
                    s = out(reg) static_fn,
                    d = out(reg) dynamic_fn,
                    options(nomem, nostack, preserves_flags),
                );
            }
            let _keep_resolver = cabi_tlsdesc_dynamic_resolve as *const ();
            let _keep_cache = &__LD_DINO_TLSDESC_CACHE as *const _;
            let _ = (_keep_resolver, _keep_cache);
            register_tlsdesc_trampolines(static_fn, dynamic_fn);
            Elf64Machine::AArch64
        };
        #[cfg(target_arch = "x86_64")]
        let machine = Elf64Machine::X86_64;

        let entry = unsafe { ld_dino_bootstrap_entry(sp, machine) };
        if entry == 0 {
            let _ = debug_write("[ld-dino] bootstrap failed; aborting\n");
            exit(127);
        }
        entry
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn dlopen(filename: *const u8, flags: i32) -> *mut u8 {
        unsafe { cabi_dlopen(filename, flags) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn dlsym(handle: *mut u8, symbol: *const u8) -> *mut u8 {
        unsafe { cabi_dlsym(handle, symbol) }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn dlclose(handle: *mut u8) -> i32 {
        cabi_dlclose(handle)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn dlerror() -> *const u8 {
        cabi_dlerror()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn dladdr(addr: *const u8, info: *mut DlInfoC) -> i32 {
        unsafe { cabi_dladdr(addr, info) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn __tls_get_addr(ti: *const TlsIndex) -> *mut u8 {
        unsafe { cabi_tls_get_addr(ti) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn dl_iterate_phdr(
        cb: Option<DlIteratePhdrCallback>,
        data: *mut u8,
    ) -> i32 {
        unsafe { cabi_dl_iterate_phdr(cb, data) }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn __ld_dino_run_main_inits() {
        cabi_run_main_inits();
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        let _ = debug_write("[ld-dino] PANIC!\n");
        exit(127)
    }
}

#[cfg(not(target_os = "none"))]
fn main() {}
