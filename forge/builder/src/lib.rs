//! Target-specialized DinoForgeOS build pipeline orchestrator.

pub mod android_bootimg;
pub mod boot_images;
pub mod dinofs_pack;
pub mod esp_stage;
pub mod kernel_build;
pub mod loom_pipeline;
pub mod pipeline;
pub mod switch1_payload;
pub mod userspace_build;

pub use boot_images::{pack_arm64_linux_image, should_pack_android_boot_img, should_pack_hekate_arm64_image};
pub use dinofs_pack::{
    DinoFsImageConfig, PackedImageSummary, format_and_pack_dinofs_image, pack_entries_to_dinofs_image,
    parse_dinofs_superblock, stage_entries_to_dir, unpack_binfs_entries,
};
pub use kernel_build::kernel_safe_target_features;
pub use pipeline::{BuildArtifacts, build_profile, resolve_kernel_root};
pub use runtime_loom_compiler::maxwell_sm53;
pub use switch1_payload::{pack_switch1_payload_if_needed, should_pack_switch1_payload};
