//! Integration tests for Android Boot Image v4 (`ANDROID!`) packing and parsing.

use forge_builder::android_bootimg::{
    ARM64_IMAGE_HEADER_SIZE, BOOT_IMAGE_PAGE_SIZE, BOOT_MAGIC, DEFAULT_OS_VERSION,
    pack_boot_img_v4, parse_boot_img_v4, prepend_arm64_image_header,
};

#[test]
fn packs_and_parses_android_bootimg_v4_with_arm64_header_and_ramdisk() {
    let fake_kernel = vec![0xD5u8; 5123];
    let fake_binfs_pack = b"BINFS_PACK_TEST_PAYLOAD_0123456789".to_vec();
    let cmdline = "console=tty0 earlycon dinoforge.profile=moto-edge70-fusion";

    let img = pack_boot_img_v4(&fake_kernel, &fake_binfs_pack, cmdline, DEFAULT_OS_VERSION)
        .expect("pack_boot_img_v4 must succeed");

    assert_eq!(img.len() % BOOT_IMAGE_PAGE_SIZE, 0);
    assert_eq!(img.len(), 4096 + 8192 + 4096);
    assert_eq!(&img[0..8], b"ANDROID!");

    let parsed = parse_boot_img_v4(&img).expect("parse_boot_img_v4 must succeed");
    assert_eq!(parsed.header.magic, BOOT_MAGIC);
    assert_eq!(parsed.header.header_size, 1584);
    assert_eq!(parsed.header.header_version, 4);
    assert_eq!(parsed.header.os_version, DEFAULT_OS_VERSION);
    assert_eq!(parsed.header.signature_size, 0);
    assert_eq!(parsed.header.cmdline_str(), cmdline);

    assert!(parsed.has_valid_arm64_header());
    assert_eq!(parsed.arm64_magic(), Some(0x644D_5241));
    assert_eq!(parsed.arm64_flags(), Some(0x0A));
    assert_eq!(parsed.arm64_text_offset(), Some(0x0008_0000));
    assert_eq!(parsed.arm64_image_size(), Some(8192));
    assert_eq!(
        parsed.kernel.len(),
        ARM64_IMAGE_HEADER_SIZE + fake_kernel.len()
    );
    assert_eq!(parsed.kernel_payload(), fake_kernel.as_slice());
    assert_eq!(parsed.ramdisk, fake_binfs_pack.as_slice());
}

#[test]
fn does_not_double_prepend_existing_arm64_header() {
    let raw_payload = vec![0xAAu8; 256];
    let once = prepend_arm64_image_header(&raw_payload);
    let twice = prepend_arm64_image_header(&once);
    assert_eq!(once, twice);
    assert_eq!(once.len(), 64 + 256);
}

#[test]
fn rejects_corrupt_magic_and_unaligned_images() {
    let fake_kernel = vec![0x1Fu8; 128];
    let mut img =
        pack_boot_img_v4(&fake_kernel, b"ramdisk", "console=tty0", DEFAULT_OS_VERSION).unwrap();
    img[0] = b'X';
    assert!(parse_boot_img_v4(&img).is_err());

    let unaligned = vec![0u8; 5000];
    assert!(parse_boot_img_v4(&unaligned).is_err());
}
