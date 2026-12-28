//! Integration tests for `runtime-app-registry`:
//! - Synthetic ELF64 with real `.dinoforge.app` + `.dinoforge.icon` sections
//! - Static ISA-agnostic syscall & hint auditing (`x86_64`, `aarch64`, zero-manifest binaries)
//! - `#![no_std]` `manifest.toml` launcher + sandbox parser
//! - Constant-time same-publisher vs cross-publisher & unsigned identity verification
//! - `declare_dinoforge_app!` macro verification

use runtime_app_registry::{
    APP_FLAG_HEADLESS_SERVICE, APP_FLAG_PIN_DOCK, AppRegistry, CAP_CAMERA, CAP_FS, CAP_GPU,
    CAP_IPC, CAP_MIC, CAP_NET, CAP_NFC, CAP_SECURITY, DinoAppMetaV1, DinoIconHeaderV1,
    SECTION_APP_ICON, SECTION_APP_META, declare_dinoforge_app, fixed_str, format_caps_summary,
    inspect_elf_app, parse_elf_icon_header, parse_elf_meta, parse_manifest_toml,
};

declare_dinoforge_app! {
    id: "org.dinoforge.macrotest",
    name: "Macro Test",
    publisher: "org.dinoforge",
    category: "dev",
    publisher_pubkey_sha256: [0xAB; 32],
    icon_builtin_id: 8,
    accent_rgba: 0x34D399FF,
    flags: APP_FLAG_PIN_DOCK,
    services: "fs,gpu",
    caps: CAP_FS | CAP_GPU,
}

/// Builds a valid, spec-compliant little-endian ELF64 image with arbitrary named sections.
fn build_synthetic_elf64(
    e_machine: u16,
    sections: &[(&str, u32, u64, &[u8])],
) -> Vec<u8> {
    let mut shstrtab = Vec::new();
    shstrtab.push(0u8); // index 0 = empty string
    let mut name_offsets = Vec::with_capacity(sections.len() + 1);
    for (name, _, _, _) in sections {
        name_offsets.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(name.as_bytes());
        shstrtab.push(0);
    }
    let shstrtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    // Layout: [64-byte ELF64 header] [section payloads...] [.shstrtab] [section header table]
    let mut buf = vec![0u8; 64];
    let mut sec_offsets = Vec::with_capacity(sections.len());
    for (_, _, _, data) in sections {
        while buf.len() % 8 != 0 {
            buf.push(0);
        }
        sec_offsets.push(buf.len() as u64);
        buf.extend_from_slice(data);
    }
    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let shstrtab_off = buf.len() as u64;
    buf.extend_from_slice(&shstrtab);

    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let e_shoff = buf.len() as u64;
    let e_shnum = (1 + sections.len() + 1) as u16; // NULL + sections + .shstrtab
    let e_shstrndx = (1 + sections.len()) as u16;

    // 0. SHT_NULL section header
    buf.extend_from_slice(&[0u8; 64]);

    // 1..=N user sections
    for (i, (_, sh_type, sh_flags, data)) in sections.iter().enumerate() {
        let mut sh = [0u8; 64];
        sh[0..4].copy_from_slice(&name_offsets[i].to_le_bytes());
        sh[4..8].copy_from_slice(&sh_type.to_le_bytes());
        sh[8..16].copy_from_slice(&sh_flags.to_le_bytes());
        sh[24..32].copy_from_slice(&sec_offsets[i].to_le_bytes());
        sh[32..40].copy_from_slice(&(data.len() as u64).to_le_bytes());
        buf.extend_from_slice(&sh);
    }

    // Last section: .shstrtab (SHT_STRTAB = 3)
    let mut sh = [0u8; 64];
    sh[0..4].copy_from_slice(&shstrtab_name_off.to_le_bytes());
    sh[4..8].copy_from_slice(&3u32.to_le_bytes());
    sh[24..32].copy_from_slice(&shstrtab_off.to_le_bytes());
    sh[32..40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
    buf.extend_from_slice(&sh);

    // Patch ELF64 header
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[40..48].copy_from_slice(&e_shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&e_shnum.to_le_bytes());
    buf[62..64].copy_from_slice(&e_shstrndx.to_le_bytes());
    buf
}

#[test]
fn macro_and_struct_roundtrip() {
    assert_eq!(DINOFORGE_APP_META.magic, *b"DFAP");
    assert_eq!(DINOFORGE_APP_META.version, 1);
    assert_eq!(DINOFORGE_APP_META.icon_builtin_id, 8);
    assert_eq!(DINOFORGE_APP_META.accent_rgba, 0x34D399FF);
    assert_eq!(DINOFORGE_APP_META.declared_caps, CAP_FS | CAP_GPU);

    let encoded = DINOFORGE_APP_META.to_le_bytes();
    let decoded = DinoAppMetaV1::from_le_bytes(&encoded).expect("roundtrip");
    assert_eq!(decoded, DINOFORGE_APP_META);
}

#[test]
fn synthetic_elf64_with_dinoforge_app_and_icon_sections() {
    let mut meta = DinoAppMetaV1::empty();
    meta.flags = APP_FLAG_PIN_DOCK;
    meta.id = fixed_str("org.dinoforge.studio");
    meta.display_name = fixed_str("Loom Studio");
    meta.category = fixed_str("graphics");
    meta.publisher_id = fixed_str("org.dinoforge");
    meta.publisher_pubkey_sha256 = [0x42; 32];
    meta.icon_builtin_id = 8;
    meta.accent_rgba = 0xF59E0BFF;
    meta.requested_services = fixed_str("fs,gpu,ipc");
    meta.declared_caps = CAP_GPU | CAP_IPC;

    let icon_hdr = DinoIconHeaderV1::new_rgba8888(4, 4);
    let mut icon_sec = Vec::from(icon_hdr.to_le_bytes());
    icon_sec.extend_from_slice(&[0xFF; 4 * 4 * 4]);

    // x86_64 `.text` containing `mov eax, 48 (FsOpen); syscall` and `mov eax, 86 (NetSocket); syscall`
    let mut text = Vec::new();
    text.push(0xB8);
    text.extend_from_slice(&48u32.to_le_bytes());
    text.extend_from_slice(&[0x0F, 0x05]);
    text.push(0xB8);
    text.extend_from_slice(&86u32.to_le_bytes());
    text.extend_from_slice(&[0x0F, 0x05]);

    let elf = build_synthetic_elf64(
        62, // EM_X86_64
        &[
            (".text", 1, 0x6, &text),
            (SECTION_APP_META, 1, 0x2, &meta.to_le_bytes()),
            (SECTION_APP_ICON, 1, 0x2, &icon_sec),
        ],
    );

    let parsed_meta = parse_elf_meta(&elf).expect("must find .dinoforge.app");
    assert_eq!(parsed_meta, meta);
    let (parsed_icon, pixels) = parse_elf_icon_header(&elf).expect("must find .dinoforge.icon");
    assert_eq!(parsed_icon.width, 4);
    assert_eq!(parsed_icon.height, 4);
    assert_eq!(pixels.len(), 64);

    let discovered = inspect_elf_app(&elf, "/apps/studio/app");
    assert!(discovered.has_elf_meta);
    assert!(discovered.has_embedded_icon);
    assert_eq!(discovered.icon_width, 4);
    assert_eq!(discovered.icon_height, 4);
    assert_eq!(discovered.id_str(), "org.dinoforge.studio");
    assert_eq!(discovered.display_name_str(), "Loom Studio");
    assert_eq!(discovered.publisher_str(), "org.dinoforge");
    assert_eq!(discovered.services_str(), "fs,gpu,ipc");
    assert!(discovered.is_pinned_dock());
    assert_eq!(discovered.declared_caps, CAP_GPU | CAP_IPC);
    assert_eq!(discovered.audited_caps, CAP_FS | CAP_NET);
    assert_eq!(discovered.effective_caps, CAP_FS | CAP_NET | CAP_GPU | CAP_IPC);
}

#[test]
fn zero_manifest_aarch64_static_audit_and_fallback() {
    // aarch64 `.text`:
    //   movz x8, #64 (AccelQuery -> CAP_GPU)  = 0xD280_0008 | (64 << 5)
    //   svc #0                                = 0xD400_0001
    //   movz x8, #100 (SecStatus -> CAP_SEC)  = 0xD280_0008 | (100 << 5)
    //   svc #0                                = 0xD400_0001
    let insns: [u32; 4] = [
        0xD280_0008 | (64 << 5),
        0xD400_0001,
        0xD280_0008 | (100 << 5),
        0xD400_0001,
    ];
    let mut text = Vec::new();
    for i in insns {
        text.extend_from_slice(&i.to_le_bytes());
    }
    let rodata = b"opening /dev/camera and CAP_NFC and /dev/mic\0";

    let elf = build_synthetic_elf64(
        183, // EM_AARCH64
        &[(".text", 1, 0x6, &text), (".rodata", 1, 0x2, rodata)],
    );

    let app = inspect_elf_app(&elf, "/apps/raw-cam/app");
    assert!(!app.has_elf_meta);
    assert!(!app.has_embedded_icon);
    assert_eq!(app.id_str(), "raw-cam");
    assert_eq!(app.display_name_str(), "Raw Cam");
    assert_eq!(app.publisher_str(), "unverified");
    assert_eq!(
        app.audited_caps,
        CAP_GPU | CAP_SECURITY | CAP_CAMERA | CAP_NFC | CAP_MIC
    );
    assert_eq!(app.effective_caps, app.audited_caps);

    let mut badge = [0u8; 48];
    let n = format_caps_summary(app.effective_caps, &mut badge);
    let summary = core::str::from_utf8(&badge[..n]).unwrap();
    assert!(summary.contains("GPU"));
    assert!(summary.contains("CAM"));
    assert!(summary.contains("NFC"));
    assert!(summary.contains("SEC"));
}

#[test]
fn manifest_toml_parser_extracts_launcher_and_sandbox_rules() {
    let toml = r##"
# DinoForgeOS App Manifest
[app]
id = "org.dinoforge.demo"
name = "Demo Sandbox"
exec = "/apps/demo/app"
category = "utilities"
icon = "bolt"
accent = "#34D399"
pin_dock = true
publisher = "org.dinoforge"
publisher_key_hex = "1111111111111111111111111111111111111111111111111111111111111111"
services = ["fs", "net"]

[sandbox]
allow_paths = ["/apps/demo", "/tmp"]
allow_net = true
allow_devices = ["gpu0", "nfc0"]
max_vmo_mib = 128
"##;

    let m = parse_manifest_toml(toml);
    assert_eq!(m.id_str(), "org.dinoforge.demo");
    assert_eq!(m.name_str(), "Demo Sandbox");
    assert_eq!(m.exec_str(), "/apps/demo/app");
    assert_eq!(m.category_str(), "utilities");
    assert_eq!(m.icon_id, 16); // ICON_BOLT
    assert_eq!(m.accent_rgba, 0x34D399FF);
    assert!(m.pin_dock);
    assert_eq!(m.publisher_str(), "org.dinoforge");
    assert!(m.has_publisher_key);
    assert_eq!(m.publisher_pubkey_sha256, [0x11; 32]);
    assert_eq!(m.services_str(), "fs,net");
    assert_eq!(m.sandbox.allow_path_count, 2);
    assert_eq!(m.sandbox.allow_path(0), Some("/apps/demo"));
    assert_eq!(m.sandbox.allow_path(1), Some("/tmp"));
    assert!(m.sandbox.allow_net);
    assert_eq!(m.sandbox.allow_device_count, 2);
    assert_eq!(m.sandbox.allow_device(0), Some("gpu0"));
    assert_eq!(m.sandbox.allow_device(1), Some("nfc0"));
    assert_eq!(m.sandbox.max_vmo_mib, 128);
    assert_eq!(
        m.implied_caps(),
        CAP_FS | CAP_NET | CAP_GPU | CAP_NFC | CAP_IPC
    );
}

#[test]
fn registry_merge_dock_filtering_and_publisher_identity_checks() {
    let mut reg = AppRegistry::new();

    // App A: Signed by Publisher 1 (0xAA..AA), pinned to dock
    let mut meta_a = DinoAppMetaV1::empty();
    meta_a.flags = APP_FLAG_PIN_DOCK;
    meta_a.id = fixed_str("app.a");
    meta_a.display_name = fixed_str("Alpha");
    meta_a.publisher_id = fixed_str("org.acme");
    meta_a.publisher_pubkey_sha256 = [0xAA; 32];
    let elf_a = build_synthetic_elf64(62, &[(SECTION_APP_META, 1, 0x2, &meta_a.to_le_bytes())]);

    // App B: Same publisher (0xAA..AA) via manifest, not pinned to dock
    let man_b = r#"
id = "app.b"
name = "Beta"
exec = "/apps/beta/app"
pin_dock = false
publisher = "org.acme"
publisher_key_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#;

    // App C: Different publisher (0xBB..BB), pinned to dock
    let man_c = r#"
id = "app.c"
name = "Gamma"
exec = "/apps/gamma/app"
pin_dock = true
publisher = "org.other"
publisher_key_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
"#;

    // App D & E: Unsigned zero-manifest binaries (must NEVER match same_publisher!)
    let elf_d = build_synthetic_elf64(62, &[(".rodata", 1, 0x2, b"CAP_FS\0")]);
    let elf_e = build_synthetic_elf64(62, &[(".rodata", 1, 0x2, b"CAP_NET\0")]);

    // App F: Headless background service (excluded from dock and launcher)
    let mut meta_f = DinoAppMetaV1::empty();
    meta_f.flags = APP_FLAG_PIN_DOCK | APP_FLAG_HEADLESS_SERVICE;
    meta_f.id = fixed_str("svc.bg");
    meta_f.display_name = fixed_str("Background Daemon");
    let elf_f = build_synthetic_elf64(62, &[(SECTION_APP_META, 1, 0x2, &meta_f.to_le_bytes())]);

    assert!(reg.register_from_elf_and_manifest("/apps/alpha/app", Some(&elf_a), None).is_some());
    assert!(reg.register_from_elf_and_manifest("/apps/beta/app", None, Some(man_b)).is_some());
    assert!(reg.register_from_elf_and_manifest("/apps/gamma/app", None, Some(man_c)).is_some());
    assert!(reg.register_from_elf_and_manifest("/apps/delta/app", Some(&elf_d), None).is_some());
    assert!(reg.register_from_elf_and_manifest("/apps/eps/app", Some(&elf_e), None).is_some());
    assert!(reg.register_from_elf_and_manifest("/services/bg", Some(&elf_f), None).is_some());

    assert_eq!(reg.len(), 6);
    assert!(reg.find_by_id("app.a").is_some());
    assert_eq!(reg.apps_for_dock().count(), 2); // app.a + app.c (svc.bg is headless!)
    assert_eq!(reg.apps_for_launcher().count(), 5); // all except svc.bg

    // Publisher identity checks
    assert!(reg.same_publisher("app.a", "app.b"));
    assert!(!reg.same_publisher("app.a", "app.c"));
    assert!(!reg.same_publisher("delta", "eps"), "unsigned apps must never match");
    assert!(!reg.same_publisher("app.a", "nonexistent"));
}

#[test]
fn truncated_and_corrupt_elf_handled_gracefully() {
    let app = inspect_elf_app(b"\x7fELF\x02\x01broken", "/bin/loomc");
    assert!(!app.has_elf_meta);
    assert_eq!(app.id_str(), "loomc");
    assert_eq!(app.display_name_str(), "Loomc");
}

#[test]
fn manifest_cannot_strip_elf_audited_caps_or_override_signed_pubkey() {
    // ELF signed by publisher 0xCC..CC with real RISC-V `addi a7, x0, 86 (NetSocket); ecall`
    let mut meta = DinoAppMetaV1::empty();
    meta.id = fixed_str("org.dinoforge.nettool");
    meta.display_name = fixed_str("NetTool");
    meta.publisher_id = fixed_str("org.dinoforge");
    meta.publisher_pubkey_sha256 = [0xCC; 32];

    let addi_a7_86: u32 = (86u32 << 20) | 0x0000_0893;
    let ecall: u32 = 0x0000_0073;
    let mut text = Vec::new();
    text.extend_from_slice(&addi_a7_86.to_le_bytes());
    text.extend_from_slice(&ecall.to_le_bytes());

    let elf = build_synthetic_elf64(
        243, // EM_RISCV
        &[
            (".text", 1, 0x6, &text),
            (SECTION_APP_META, 1, 0x2, &meta.to_le_bytes()),
        ],
    );

    // Manifest tries to claim `allow_net = false` and spoof a different publisher key
    let spoof_manifest = r#"
id = "org.dinoforge.nettool"
publisher_key_hex = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
[sandbox]
allow_net = false
"#;

    let mut reg = AppRegistry::new();
    let app = reg
        .register_from_elf_and_manifest("/apps/nettool/app", Some(&elf), Some(spoof_manifest))
        .expect("registered");

    assert_eq!(app.publisher_pubkey_sha256, [0xCC; 32], "ELF pubkey must not be overridden");
    assert_ne!(app.audited_caps & CAP_NET, 0, "RISC-V NetSocket syscall must be audited");
    assert_ne!(app.effective_caps & CAP_NET, 0, "manifest cannot mask audited CAP_NET");
}
