use forge_builder::{
    kernel_safe_target_features, pack_arm64_linux_image, resolve_kernel_root,
    should_pack_android_boot_img, should_pack_hekate_arm64_image,
};
use forge_manifest::{ArchKind, MachineManifest};
use std::fs;
use std::path::Path;

#[test]
fn android_boot_img_v4_selected_for_s25_ultra_moto_edge70_and_qemu_aarch64() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let profiles = resolve_kernel_root(&repo_root).join("forge/profiles");
    for p in [
        "samsung-s25-ultra-sm-s938w.toml",
        "moto-edge70-fusion.toml",
        "qemu-aarch64.toml",
    ] {
        let m = MachineManifest::load(&profiles.join(p)).unwrap();
        assert!(
            should_pack_android_boot_img(&m),
            "{p} must pack Android boot.img v4"
        );
    }
    for p in [
        "qemu-x86_64.toml",
        "amd-strix-halo-395.toml",
        "apple-m5-max.toml",
        "nintendo-switch-1.toml",
    ] {
        let m = MachineManifest::load(&profiles.join(p)).unwrap();
        assert!(
            !should_pack_android_boot_img(&m),
            "{p} should not pack Android boot.img v4"
        );
    }

    let sw1 = MachineManifest::load(&profiles.join("nintendo-switch-1.toml")).unwrap();
    assert!(
        !should_pack_hekate_arm64_image(&sw1),
        "UEFI Switch 1 profile cannot claim a native Hekate image"
    );
    let s25 = MachineManifest::load(&profiles.join("samsung-s25-ultra-sm-s938w.toml")).unwrap();
    assert!(!should_pack_hekate_arm64_image(&s25));
}

#[test]
fn packs_hekate_l4t_arm64_linux_image_with_valid_arm64_header() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let out_path = std::env::temp_dir().join(format!("dinoforge_switch1_image_{nanos}.img"));

    let native_entry = [0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6];
    let written_len = pack_arm64_linux_image(&native_entry, &out_path).unwrap();
    assert_eq!(written_len, 64 + native_entry.len());

    let bytes = fs::read(&out_path).unwrap();
    let _ = fs::remove_file(&out_path);
    assert_eq!(bytes.len(), 64 + native_entry.len());

    let code0 = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let code1 = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let text_offset = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let image_size = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let flags = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let magic = u32::from_le_bytes(bytes[0x38..0x3C].try_into().unwrap());
    let res5 = u32::from_le_bytes(bytes[0x3C..0x40].try_into().unwrap());

    assert_eq!(code0, 0x1400_0010, "code0 must branch over 64-byte header");
    assert_eq!(code1, 0);
    assert_eq!(text_offset, 0x0008_0000);
    assert_eq!(image_size, 4096, "image_size must be 4 KiB page-aligned");
    assert_eq!(flags, 0x0A, "flags must encode LE + 4K pages + anywhere");
    assert_eq!(magic, 0x644D_5241, "magic at 0x38 must be ARM\\x64");
    assert_eq!(res5, 0);
    assert_eq!(&bytes[64..], native_entry);
}

#[test]
fn rejects_elf_as_arm64_image_entry_without_writing_an_artifact() {
    let out_path = std::env::temp_dir().join(format!(
        "dinoforge_switch1_reject_elf_{}.img",
        std::process::id()
    ));
    let _ = fs::remove_file(&out_path);
    let result = pack_arm64_linux_image(b"\x7fELF\x02\x01\x01\x00", &out_path);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("ELF header"));
    assert!(!out_path.exists());
}

#[test]
fn rejects_prewrapped_arm64_image_with_elf_at_entry() {
    let out_path = std::env::temp_dir().join(format!(
        "dinoforge_switch1_reject_wrapped_elf_{}.img",
        std::process::id()
    ));
    let _ = fs::remove_file(&out_path);
    let mut image =
        forge_builder::android_bootimg::build_arm64_linux_image_header(0x80000, 4096, 0x0A)
            .to_vec();
    image.extend_from_slice(b"\x7fELF\x02\x01\x01\x00");
    let result = pack_arm64_linux_image(&image, &out_path);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("ELF header"));
    assert!(!out_path.exists());
}

#[test]
fn filters_x86_64_simd_features_for_ring0_soft_float_kernel() {
    assert_eq!(
        kernel_safe_target_features(
            ArchKind::X86_64,
            "+avx512f,+avx512vl,+avx512bw,+avx512dq,+vaes,+vpclmulqdq,+bmi2"
        ),
        "+bmi2"
    );
    assert_eq!(
        kernel_safe_target_features(ArchKind::Aarch64, "-sve,-sve2"),
        "-sve,-sve2"
    );
}
