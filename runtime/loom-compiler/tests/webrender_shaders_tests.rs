//! Verifies that ALL 14 Firefox WebRender `.loom` shaders in `ports/firefox/webrender-loom/shaders/`
//! compile cleanly through DinoForgeOS's native `runtime-loom-compiler` (`loomc`) across every
//! supported GPU architecture family (AMD RDNA 3.5/4, Apple M5 AGX, Qualcomm Adreno 810/830,
//! and NVIDIA Tegra X1 Maxwell GM20B).

use runtime_loom_compiler::maxwell_sm53::{GM20_MAGIC, Gm20bCodeObject};
use runtime_loom_compiler::{
    ADRENO_A810_MAGIC, ADRENO_A830_MAGIC, LOOM_FLAG_PAYLOAD_ADRENO_A8XX,
    LOOM_FLAG_PAYLOAD_AGX_CDM, LOOM_FLAG_PAYLOAD_ISA, LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL,
    LOOM_MAGIC, LoomCodeObjectHeader, M5_SHADER_MAGIC, compile_loom_source,
};
use std::path::PathBuf;

const SHADERS: &[&str] = &[
    "brush_solid.loom",
    "brush_image.loom",
    "brush_linear_gradient.loom",
    "brush_blend.loom",
    "brush_mix_blend.loom",
    "brush_opacity.loom",
    "cs_blur.loom",
    "cs_clip_rectangle.loom",
    "cs_clip_box_shadow.loom",
    "cs_scale.loom",
    "ps_text_run.loom",
    "ps_quad.loom",
    "composite.loom",
    "composite_tile.loom",
];

const GPU_TARGETS: &[&str] = &[
    "gfx1151",
    "gfx1201",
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
            assert_eq!(
                compiled.len(),
                1,
                "expected 1 compiled kernel for {shader_file} on {target}"
            );
            let k = &compiled[0];
            let hdr = LoomCodeObjectHeader::parse(&k.code_object).unwrap_or_else(|e| {
                panic!("invalid LOOM v1 code object for {shader_file} on {target}: {e}")
            });
            assert_eq!(hdr.magic, LOOM_MAGIC);
            assert_eq!(k.target_isa, *target);
            assert!(target.starts_with(hdr.target_isa_str()));
            assert!(k.op_id >= 0x0100, "expected canonical WR op_id for {shader_file}");
            assert!(!k.opencl_source.is_empty());

            let payload = &k.code_object[64..64 + hdr.code_size as usize];
            match *target {
                "gfx1151" | "gfx1201" => {
                    assert_eq!(hdr.flags & LOOM_FLAG_PAYLOAD_ISA, LOOM_FLAG_PAYLOAD_ISA);
                    assert!(payload.windows(4).any(|w| w == 0xBFB0_0000u32.to_le_bytes()));
                }
                "apple-m5-max-gpu" => {
                    assert_eq!(
                        hdr.flags & LOOM_FLAG_PAYLOAD_AGX_CDM,
                        LOOM_FLAG_PAYLOAD_AGX_CDM
                    );
                    assert_eq!(&payload[0..4], &M5_SHADER_MAGIC);
                    assert!(payload.windows(4).any(|w| w == 0x0000_0088u32.to_le_bytes()));
                }
                "adreno_810" => {
                    assert_eq!(
                        hdr.flags & LOOM_FLAG_PAYLOAD_ADRENO_A8XX,
                        LOOM_FLAG_PAYLOAD_ADRENO_A8XX
                    );
                    assert_eq!(&payload[0..4], &ADRENO_A810_MAGIC);
                }
                "adreno_830" => {
                    assert_eq!(
                        hdr.flags & LOOM_FLAG_PAYLOAD_ADRENO_A8XX,
                        LOOM_FLAG_PAYLOAD_ADRENO_A8XX
                    );
                    assert_eq!(&payload[0..4], &ADRENO_A830_MAGIC);
                }
                "gm20b" => {
                    assert_eq!(
                        hdr.flags & LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL,
                        LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL
                    );
                    assert_eq!(&payload[0..4], &GM20_MAGIC);
                    Gm20bCodeObject::parse_and_verify(payload).unwrap_or_else(|e| {
                        panic!("invalid GM20 code object for {shader_file}: {e}")
                    });
                }
                _ => unreachable!(),
            }
        }
    }
}
