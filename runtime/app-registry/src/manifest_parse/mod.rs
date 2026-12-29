//! Pure `#![no_std]` zero-alloc `/apps/<id>/manifest.toml` parser extracting
//! both launcher metadata and sandbox capability rules.

pub mod parse;
pub mod types;

pub use parse::{parse_manifest_toml, resolve_icon_name};
pub use types::{MAX_SANDBOX_ITEMS, ParsedManifest, SandboxRules};
