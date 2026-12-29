//! Platform-independent ELF64 section-header inspector & static capability auditor.
//!
//! Safely parses ELF64 headers (`e_shoff`/`e_shentsize`/`e_shnum`/`e_shstrndx`), extracts
//! `.dinoforge.app` (`DinoAppMetaV1`) and `.dinoforge.icon` (`DinoIconHeaderV1`), and
//! statically scans executable & read-only sections for capability hints and DinoForgeOS
//! syscall patterns (`x86_64`, `aarch64`, and `riscv64`) without executing the binary.

pub mod audit;
pub mod elf64;
pub mod model;

pub use elf64::{inspect_elf_app, parse_elf_icon_header, parse_elf_meta};
pub use model::DiscoveredApp;
