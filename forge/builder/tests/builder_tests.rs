use forge_builder::{
    DinoFsImageConfig, esp_stage, format_and_pack_dinofs_image, kernel_safe_target_features,
    pack_arm64_linux_image, pack_entries_to_dinofs_image, parse_dinofs_superblock,
    resolve_kernel_root, should_pack_android_boot_img, should_pack_hekate_arm64_image,
    stage_entries_to_dir, unpack_binfs_entries,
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
        "UEFI nintendo-switch-1 profile must not pack Hekate ARM64 Image"
    );

    let mut sw1_hekate = sw1.clone();
    sw1_hekate.boot.protocol = "hekate-l4t".to_string();
    assert!(
        should_pack_hekate_arm64_image(&sw1_hekate),
        "nintendo-switch-1 with boot.protocol = hekate-l4t on AArch64 must pack Hekate ARM64 Image"
    );

    let mut sw1_wrong_arch = sw1_hekate;
    sw1_wrong_arch.machine.arch = ArchKind::X86_64;
    assert!(
        !should_pack_hekate_arm64_image(&sw1_wrong_arch),
        "non-AArch64 profile must never pack Hekate ARM64 Image"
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

    // Valid AArch64 `NOP; RET` flat binary prologue.
    let flat_arm64_kernel: [u8; 8] = [0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6];
    let written_len = pack_arm64_linux_image(&flat_arm64_kernel, &out_path).unwrap();
    assert_eq!(written_len, 64 + flat_arm64_kernel.len());

    let bytes = fs::read(&out_path).unwrap();
    let _ = fs::remove_file(&out_path);
    assert_eq!(bytes.len(), 64 + flat_arm64_kernel.len());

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
    assert_eq!(&bytes[64..], &flat_arm64_kernel);
}

#[test]
fn rejects_invalid_and_elf_payloads_for_arm64_linux_image() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    let mut prewrapped_short = vec![0u8; 64];
    prewrapped_short[0..4].copy_from_slice(&0x1400_0010u32.to_le_bytes());
    prewrapped_short[56..60].copy_from_slice(b"ARMd");

    let mut prewrapped_zero_code0 = vec![0u8; 72];
    prewrapped_zero_code0[56..60].copy_from_slice(b"ARMd");
    prewrapped_zero_code0[64..68].copy_from_slice(&[0x1f, 0x20, 0x03, 0xd5]);

    let mut prewrapped_elf = vec![0u8; 72];
    prewrapped_elf[0..4].copy_from_slice(&0x1400_0010u32.to_le_bytes());
    prewrapped_elf[56..60].copy_from_slice(b"ARMd");
    prewrapped_elf[64..68].copy_from_slice(b"\x7fELF");

    let mut prewrapped_mz = vec![0u8; 72];
    prewrapped_mz[0..4].copy_from_slice(&0x1400_0010u32.to_le_bytes());
    prewrapped_mz[56..60].copy_from_slice(b"ARMd");
    prewrapped_mz[64..68].copy_from_slice(b"MZ\x90\x00");

    let mut prewrapped_zero_entry = vec![0u8; 72];
    prewrapped_zero_entry[0..4].copy_from_slice(&0x1400_0010u32.to_le_bytes());
    prewrapped_zero_entry[56..60].copy_from_slice(b"ARMd");

    let cases: [(&str, &[u8]); 9] = [
        ("empty", &[]),
        ("too_short", &[0x1f, 0x20, 0x03]),
        ("raw_elf", b"\x7fELF\x02\x01\x01\x00"),
        ("raw_mz", b"MZ\x90\x00\x03\x00\x00\x00"),
        ("raw_zero_entry", &[0u8; 16]),
        ("prewrapped_short", &prewrapped_short),
        ("prewrapped_zero_code0", &prewrapped_zero_code0),
        ("prewrapped_elf", &prewrapped_elf),
        ("prewrapped_mz", &prewrapped_mz),
    ];

    for (idx, (label, payload)) in cases.iter().enumerate() {
        let out_path =
            std::env::temp_dir().join(format!("dinoforge_arm64_reject_{label}_{nanos}_{idx}.img"));
        let _ = fs::remove_file(&out_path);
        assert!(
            pack_arm64_linux_image(payload, &out_path).is_err(),
            "case '{label}' must fail validation"
        );
        assert!(
            !out_path.exists(),
            "case '{label}' must not create output file {}",
            out_path.display()
        );
    }

    let out_zero =
        std::env::temp_dir().join(format!("dinoforge_arm64_reject_prewrapped_zero_entry_{nanos}.img"));
    let _ = fs::remove_file(&out_zero);
    assert!(pack_arm64_linux_image(&prewrapped_zero_entry, &out_zero).is_err());
    assert!(!out_zero.exists());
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

#[test]
fn offline_mkfs_dinofs_packs_sparse_512mb_and_2048mb_trees_and_verifies_superblock() {
    use forge_builder::dinofs_pack::{
        BLOCK_SIZE, DINOFS_MAGIC, DINOFS_VERSION, FIRST_DATA_BLOCK, META_SLOT_A_BLOCK,
    };
    use std::io::{Read, Seek, SeekFrom};

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let work_dir = std::env::temp_dir().join(format!("dinofs_pack_test_{nanos}"));
    let rootfs = work_dir.join("rootfs");
    fs::create_dir_all(rootfs.join("bin")).unwrap();
    fs::create_dir_all(rootfs.join("config")).unwrap();

    let hello_payload = b"\x7fELF_FAKE_HELLO_BINARY_PAYLOAD_0123456789";
    let cfg_payload = b"form_factor = \"desktop\"\n";
    fs::write(rootfs.join("bin/hello"), hello_payload).unwrap();
    fs::write(rootfs.join("config/devices.toml"), cfg_payload).unwrap();

    let img_512 = work_dir.join("disk-512.img");
    let sum_512 = format_and_pack_dinofs_image(
        &img_512,
        Some(&rootfs),
        DinoFsImageConfig {
            disk_mb: 512,
            alloc_groups: 4,
        },
    )
    .unwrap();
    assert_eq!(sum_512.disk_bytes, 512 * 1024 * 1024);
    assert_eq!(sum_512.dirs_written, 2);
    assert_eq!(sum_512.files_written, 2);
    assert_eq!(
        sum_512.bytes_written,
        (hello_payload.len() + cfg_payload.len()) as u64
    );
    assert_eq!(fs::metadata(&img_512).unwrap().len(), 512 * 1024 * 1024);

    let sb = parse_dinofs_superblock(&img_512).unwrap();
    assert_eq!(sb.magic, DINOFS_MAGIC);
    assert_eq!(sb.version, DINOFS_VERSION);
    assert_eq!(sb.block_size, BLOCK_SIZE as u32);
    assert_eq!(sb.total_blocks, (512 * 1024 * 1024) / (BLOCK_SIZE as u64));
    assert_eq!(sb.active_meta_block, META_SLOT_A_BLOCK);
    assert_eq!(sb.generation, 1);
    assert_eq!(sb.write_epoch, 2);
    assert_eq!(sb.next_free_block, FIRST_DATA_BLOCK + 2);

    // Verify first packed file data block at FIRST_DATA_BLOCK contains exact payload
    let mut f = fs::File::open(&img_512).unwrap();
    let mut blk = vec![0u8; BLOCK_SIZE];
    f.seek(SeekFrom::Start(FIRST_DATA_BLOCK * (BLOCK_SIZE as u64)))
        .unwrap();
    f.read_exact(&mut blk).unwrap();
    assert_eq!(&blk[..hello_payload.len()], hello_payload);

    // Also verify 2048 MiB sparse formatting
    let img_2048 = work_dir.join("disk-2048.img");
    let sum_2048 = format_and_pack_dinofs_image(
        &img_2048,
        Some(&rootfs),
        DinoFsImageConfig {
            disk_mb: 2048,
            alloc_groups: 4,
        },
    )
    .unwrap();
    assert_eq!(sum_2048.disk_bytes, 2048 * 1024 * 1024);
    let sb2 = parse_dinofs_superblock(&img_2048).unwrap();
    assert_eq!(sb2.total_blocks, (2048 * 1024 * 1024) / (BLOCK_SIZE as u64));

    let _ = fs::remove_dir_all(&work_dir);
}

#[test]
fn stage_esp_decouples_empty_binfs_and_unpacks_entries_to_rootfs() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let work_dir = std::env::temp_dir().join(format!("esp_stage_test_{nanos}"));
    fs::create_dir_all(&work_dir).unwrap();

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let profile_path = resolve_kernel_root(&repo_root).join("forge/profiles/qemu-aarch64.toml");
    let manifest = MachineManifest::load(&profile_path).unwrap();
    let fake_kernel = work_dir.join("KERNEL.ELF");
    fs::write(&fake_kernel, b"\x7fELF_TEST").unwrap();

    // Non-empty BINFS.PACK is staged; empty BINFS.PACK removes/skips it cleanly.
    let mut pack = Vec::new();
    pack.extend_from_slice(&1u32.to_le_bytes());
    let name = b"bin/test";
    pack.push(name.len() as u8);
    pack.extend_from_slice(name);
    let payload = b"HELLO_BIN";
    pack.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    pack.extend_from_slice(payload);

    let entries = unpack_binfs_entries(&pack).unwrap();
    assert_eq!(entries.len(), 1);
    let rootfs = work_dir.join("rootfs");
    assert_eq!(stage_entries_to_dir(&rootfs, &entries).unwrap(), 1);
    assert_eq!(fs::read(rootfs.join("bin/test")).unwrap(), payload);

    let staged1 = esp_stage::stage_esp(
        &manifest,
        &profile_path,
        &work_dir,
        None,
        &fake_kernel,
        None,
        &pack,
    )
    .unwrap();
    assert!(staged1.esp_dir.join("EFI/DINOFORGE/BINFS.PACK").exists());

    let staged2 = esp_stage::stage_esp(
        &manifest,
        &profile_path,
        &work_dir,
        None,
        &fake_kernel,
        None,
        &[],
    )
    .unwrap();
    assert!(!staged2.esp_dir.join("EFI/DINOFORGE/BINFS.PACK").exists());

    let _ = fs::remove_dir_all(&work_dir);
}

#[test]
fn offline_mkfs_dinofs_v4_packs_over_1000_files_and_200_plus_byte_paths() {
    use forge_builder::dinofs_pack::{
        BLOCK_SIZE, DINOFS_VERSION, FIRST_DATA_BLOCK, INODES_PER_BLOCK, INLINE_INODES, MAX_INODES,
        MAX_NAME_LEN,
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let work_dir = std::env::temp_dir().join(format!("dinofs_v4_large_pack_{nanos}"));
    fs::create_dir_all(&work_dir).unwrap();

    let mut entries = Vec::with_capacity(1102);
    for i in 0..1100usize {
        entries.push((
            format!("sysroot/lib/group_{:02}/obj_{:04}.o", i / 100, i),
            format!("DINO_OBJ_{i:04}").into_bytes(),
        ));
    }
    let long_230 = format!(
        "apps/firefox/omni/chrome/toolkit/content/global/elements/custom/{}/{}",
        "nested_component_dir_0123456789_0123456789_0123456789_extra",
        "another_nested_segment_0123456789_0123456789_0123456789_more/module_entry_point.js"
    );
    assert!(long_230.len() >= 200 && long_230.len() < MAX_NAME_LEN);
    entries.push((long_230, b"console.log('firefox-v4');".to_vec()));

    let prefix_256 = "apps/vscode/extensions/dinoforge-dev/node_modules/clangd-bridge/dist/aarch64-unknown-dinoforge/";
    let exact_256 = format!("{prefix_256}{}", "p".repeat(MAX_NAME_LEN - prefix_256.len()));
    assert_eq!(exact_256.len(), MAX_NAME_LEN);
    entries.push((exact_256, b"vscode-256-byte-path".to_vec()));

    let img_path = work_dir.join("disk-v4-512.img");
    let summary = pack_entries_to_dinofs_image(
        &img_path,
        &entries,
        DinoFsImageConfig {
            disk_mb: 512,
            alloc_groups: 4,
        },
    )
    .unwrap();

    assert_eq!(summary.files_written, 1102);
    let sb = parse_dinofs_superblock(&img_path).unwrap();
    assert_eq!(sb.version, DINOFS_VERSION);
    assert_eq!(DINOFS_VERSION, 4);
    assert_eq!(sb.max_inodes, MAX_INODES as u32);
    assert_eq!(sb.block_size, BLOCK_SIZE as u32);
    let expected_ext_blocks = (1102 - INLINE_INODES).div_ceil(INODES_PER_BLOCK) as u32;
    assert_eq!(sb.ext_meta_blocks, expected_ext_blocks);
    assert_eq!(sb.ext_meta_block, FIRST_DATA_BLOCK + 1102);
    assert_eq!(
        sb.next_free_block,
        FIRST_DATA_BLOCK + 1102 + (expected_ext_blocks as u64)
    );

    let _ = fs::remove_dir_all(&work_dir);
}
