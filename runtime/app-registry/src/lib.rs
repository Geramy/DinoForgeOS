#![no_std]

//! `runtime-app-registry` — Platform-independent App Discovery, ELF64 Metadata Inspection,
//! Publisher Identity Verification & Static Capability Auditing (`#![no_std]`, zero `alloc`).

pub mod elf_inspect;
pub mod manifest_parse;
pub mod registry;
pub mod spec;

pub use elf_inspect::{DiscoveredApp, inspect_elf_app, parse_elf_icon_header, parse_elf_meta};
pub use manifest_parse::{ParsedManifest, SandboxRules, parse_manifest_toml, resolve_icon_name};
pub use registry::{AppRegistry, MAX_REGISTERED_APPS};
pub use spec::{
    APP_FLAG_HEADLESS_SERVICE, APP_FLAG_HIDE_LAUNCHER, APP_FLAG_PIN_DOCK, APP_FLAG_SYSTEM_APP,
    CAP_CAMERA, CAP_DISPLAY, CAP_DMA, CAP_FS, CAP_GPU, CAP_INPUT, CAP_IPC, CAP_MIC, CAP_NET,
    CAP_NFC, CAP_PROC, CAP_SECURITY, DINO_APP_MAGIC, DINO_APP_VERSION, DINO_ICON_FMT_RGBA8888,
    DINO_ICON_MAGIC, DinoAppMetaV1, DinoIconHeaderV1, SECTION_APP_ICON, SECTION_APP_META,
    constant_time_eq_32, copy_str_buf, fixed_str, format_caps_summary, hex_decode_32,
    is_nonzero_key, parse_cstr_field,
};
