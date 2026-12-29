//! ISA-agnostic ELF bytecode syscall auditor (`x86_64`, `aarch64`, `riscv64`) and string hint scanner.

use crate::spec::{
    CAP_CAMERA, CAP_DISPLAY, CAP_DMA, CAP_FS, CAP_GPU, CAP_INPUT, CAP_IPC, CAP_MIC, CAP_NET,
    CAP_NFC, CAP_PROC, CAP_SECURITY,
};

const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;

/// Maps a DinoForgeOS `SyscallNr` number to the corresponding static capability bit.
const fn syscall_nr_to_cap(nr: u32) -> u64 {
    match nr {
        3 | 15 | 27 => CAP_PROC,
        19..=22 | 84 => CAP_DMA,
        32..=38 => CAP_IPC,
        48..=62 => CAP_FS,
        64..=67 => CAP_GPU,
        80..=83 | 85..=91 => CAP_NET,
        96..=98 => CAP_DISPLAY,
        99 => CAP_INPUT,
        100..=106 => CAP_SECURITY,
        _ => 0,
    }
}

/// ISA-agnostic bytecode scanner for DinoForgeOS syscall instruction sequences
/// (`x86_64`, `aarch64`, and `riscv64`) with zero `#[cfg(target_arch)]`.
pub(super) fn scan_syscalls_for_machine(e_machine: u16, code: &[u8]) -> u64 {
    match e_machine {
        EM_X86_64 => scan_x86_64_syscalls(code),
        EM_AARCH64 => scan_aarch64_syscalls(code),
        EM_RISCV => scan_riscv_syscalls(code),
        _ => 0,
    }
}

fn scan_x86_64_syscalls(code: &[u8]) -> u64 {
    let mut caps = 0u64;
    let mut i = 0usize;
    while i + 2 <= code.len() {
        // `mov eax, imm32` (0xB8 imm32) followed within 24 bytes by `syscall` (0x0F 0x05)
        if code[i] == 0xB8 && i + 5 <= code.len() {
            let nr = u32::from_le_bytes([code[i + 1], code[i + 2], code[i + 3], code[i + 4]]);
            if nr <= 128 && has_x86_syscall_within(code, i + 5, 24) {
                caps |= syscall_nr_to_cap(nr);
            }
        }
        // `mov rax, imm32` (0x48 0xC7 0xC0 imm32) followed within 24 bytes by `syscall`
        if i + 7 <= code.len() && code[i] == 0x48 && code[i + 1] == 0xC7 && code[i + 2] == 0xC0 {
            let nr = u32::from_le_bytes([code[i + 3], code[i + 4], code[i + 5], code[i + 6]]);
            if nr <= 128 && has_x86_syscall_within(code, i + 7, 24) {
                caps |= syscall_nr_to_cap(nr);
            }
        }
        i += 1;
    }
    caps
}

fn has_x86_syscall_within(code: &[u8], start: usize, window: usize) -> bool {
    let end = start.saturating_add(window).min(code.len());
    let mut j = start;
    while j + 1 < end {
        if code[j] == 0x0F && code[j + 1] == 0x05 {
            return true;
        }
        j += 1;
    }
    false
}

fn scan_aarch64_syscalls(code: &[u8]) -> u64 {
    let mut caps = 0u64;
    let mut i = 0usize;
    while i + 4 <= code.len() {
        let insn = u32::from_le_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]]);
        // `movz x8, #imm16` (0xD280_0008 | (imm16 << 5)) or `movz w8, #imm16` (0x5280_0008 | (imm16 << 5))
        if (insn & 0x7FE0_001F) == 0x5280_0008 {
            let nr = (insn >> 5) & 0xFFFF;
            if nr <= 128 && has_aarch64_svc_within(code, i + 4, 8) {
                caps |= syscall_nr_to_cap(nr);
            }
        }
        i += 4;
    }
    caps
}

fn has_aarch64_svc_within(code: &[u8], start: usize, insns: usize) -> bool {
    let end = start.saturating_add(insns * 4).min(code.len());
    let mut j = start;
    while j + 4 <= end {
        let insn = u32::from_le_bytes([code[j], code[j + 1], code[j + 2], code[j + 3]]);
        if insn == 0xD400_0001 {
            return true;
        }
        j += 4;
    }
    false
}

fn scan_riscv_syscalls(code: &[u8]) -> u64 {
    let mut caps = 0u64;
    let mut i = 0usize;
    while i + 4 <= code.len() {
        let insn = u32::from_le_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]]);
        // `addi a7 (x17), x0, imm12`: opcode=0x13, rd=17, funct3=0, rs1=0 => mask 0x000F_FFFF == 0x0000_0893
        if (insn & 0x000F_FFFF) == 0x0000_0893 {
            let nr = (insn >> 20) & 0xFFF;
            if nr <= 128 && has_riscv_ecall_within(code, i + 4, 8) {
                caps |= syscall_nr_to_cap(nr);
            }
        }
        i += 4;
    }
    caps
}

fn has_riscv_ecall_within(code: &[u8], start: usize, insns: usize) -> bool {
    let end = start.saturating_add(insns * 4).min(code.len());
    let mut j = start;
    while j + 4 <= end {
        let insn = u32::from_le_bytes([code[j], code[j + 1], code[j + 2], code[j + 3]]);
        if insn == 0x0000_0073 {
            return true;
        }
        j += 4;
    }
    false
}

/// Scans section bytes for explicit capability markers and device/service strings.
pub(super) fn scan_string_hints(data: &[u8]) -> u64 {
    const HINTS: [(&[u8], u64); 19] = [
        (b"CAP_FS", CAP_FS),
        (b"CAP_NET", CAP_NET),
        (b"CAP_GPU", CAP_GPU),
        (b"CAP_IPC", CAP_IPC),
        (b"CAP_CAMERA", CAP_CAMERA),
        (b"CAP_MIC", CAP_MIC),
        (b"CAP_NFC", CAP_NFC),
        (b"/dev/camera", CAP_CAMERA),
        (b"/dev/cam", CAP_CAMERA),
        (b"/dev/mic", CAP_MIC),
        (b"/dev/audio", CAP_MIC),
        (b"/dev/nfc", CAP_NFC),
        (b"/dev/gpu", CAP_GPU),
        (b"/sys/loom", CAP_GPU),
        (b"tcp://", CAP_NET),
        (b"https://", CAP_NET),
        (b"http://", CAP_NET),
        (b"/services/ipc", CAP_IPC),
        (b"config/", CAP_FS),
    ];
    let mut caps = 0u64;
    for &(needle, bit) in &HINTS {
        if (caps & bit) == 0 && contains_subslice(data, needle) {
            caps |= bit;
        }
    }
    caps
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut i = 0;
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}
