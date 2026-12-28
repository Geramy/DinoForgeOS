//! Verifies that all 5 Firefox WebRender `.loom` shaders in `ports/firefox/webrender-loom/shaders/`
//! compile cleanly through DinoForgeOS's native `runtime-loom-compiler` (`loomc`) across every
//! supported GPU architecture family (AMD RDNA 3.5, Apple M5 AGX, Qualcomm Adreno 810/830,
//! and NVIDIA Tegra X1 Maxwell GM20B).

use runtime_loom_compiler::{LOOM_MAGIC, LoomCodeObjectHeader, compile_loom_source};
use std::path::PathBuf;

const SHADERS: &[&str] = &[
    "brush_solid.loom",
    "brush_image.loom",
    "brush_linear_gradient.loom",
    "cs_blur.loom",
    "composite_tile.loom",
];

const GPU_TARGETS: &[&str] = &[
    "gfx1151",
    "apple-m5-max-gpu",
    "adreno_810",
    "adreno_830",
    "gm20b",
];

#[test]
fn firefox_webrender_loom_shaders_compile_for_all_gpu_targets() {
    let shader_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../ports/firefox/webrender-loom/shaders");
    assert!(
        shader_dir.is_dir(),
        "expected Firefox WebRender shader dir at {}",
        shader_dir.display()
    );

    for shader_file in SHADERS {
        let src = std::fs::read_to_string(shader_dir.join(shader_file))
            .unwrap_or_else(|e| panic!("failed to read {shader_file}: {e}"));
        for target in GPU_TARGETS {
            let compiled = compile_loom_source(&src, target)
                .unwrap_or_else(|e| panic!("loomc failed for {shader_file} on {target}: {e}"));
            assert!(
                !compiled.is_empty(),
                "expected at least one compiled kernel for {shader_file} on {target}"
            );
            let hdr = LoomCodeObjectHeader::parse(&compiled[0].code_object).unwrap_or_else(|e| {
                panic!("invalid LOOM v1 code object for {shader_file} on {target}: {e}")
            });
            assert_eq!(hdr.magic, LOOM_MAGIC);
        }
    }
}
