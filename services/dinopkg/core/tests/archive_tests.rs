use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_core::{DinopkgError, DpkArchive, DpkBuilder, PackageManifest, validate_symlink_target};

fn sample_manifest() -> PackageManifest {
    PackageManifest::parse_toml(
        r#"
name = "hello-dino"
version = "0.2.1"
arch = "x86_64"
abi_version = 1
license = "Apache-2.0"
description = "Deterministic .dpk archive test package"
publisher_id = "org.dinoforge"
"#,
    )
    .unwrap()
}

#[test]
fn deterministic_dpk_pack_unpack_and_verify() {
    let m1 = sample_manifest();
    let m2 = sample_manifest();

    // Add entries in two different orders; canonical sorting must yield identical bytes and digests.
    let mut b1 = DpkBuilder::new(m1).unwrap();
    b1.add_file("bin/hello", 0o755, true, b"\x7fELFhello-binary".to_vec())
        .unwrap();
    b1.add_file("share/readme.txt", 0o644, false, b"Hello DinoForgeOS!\n".to_vec())
        .unwrap();
    b1.add_symlink("bin/hi", "hello").unwrap();
    let a1 = b1.build().unwrap();

    let mut b2 = DpkBuilder::new(m2).unwrap();
    b2.add_symlink("bin/hi", "hello").unwrap();
    b2.add_file("share/readme.txt", 0o644, false, b"Hello DinoForgeOS!\n".to_vec())
        .unwrap();
    b2.add_file("bin/hello", 0o755, true, b"\x7fELFhello-binary".to_vec())
        .unwrap();
    let a2 = b2.build().unwrap();

    assert_eq!(a1.manifest_blake3, a2.manifest_blake3);
    assert_eq!(a1.archive_blake3, a2.archive_blake3);

    let bytes1 = a1.to_dpk_bytes().unwrap();
    let bytes2 = a2.to_dpk_bytes().unwrap();
    assert_eq!(bytes1, bytes2, "compressed .dpk must be bit-identical");

    // Verify Zstd magic appears immediately after the 80-byte DPK1 header.
    assert_eq!(&bytes1[0..4], b"DPK1");
    assert_eq!(&bytes1[80..84], &[0x28, 0xB5, 0x2F, 0xFD]);

    let decoded = DpkArchive::from_dpk_bytes(&bytes1).unwrap();
    assert_eq!(decoded, a1);
    assert_eq!(decoded.entries.len(), 3);
    assert!(decoded.get("bin/hello").unwrap().meta.is_exec);
    assert!(decoded.get("bin/hi").unwrap().meta.is_symlink);
    assert_eq!(
        decoded.get("bin/hi").unwrap().meta.blake3_hex(),
        hex::encode(blake3::hash(b"hello").as_bytes())
    );

    // Verify safe unpacking to a unique scratch directory.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!("dinopkg_unpack_test_{nanos}"));
    decoded.unpack_to_dir(&tmp_dir).unwrap();
    assert_eq!(
        fs::read(tmp_dir.join("share/readme.txt")).unwrap(),
        b"Hello DinoForgeOS!\n"
    );
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn rejects_path_traversal_and_symlink_escapes() {
    let mut builder = DpkBuilder::new(sample_manifest()).unwrap();

    for bad_path in [
        "",
        "/etc/passwd",
        "../outside",
        "bin/../../etc/shadow",
        "bin/./hello",
        "bin//hello",
        "bin/hello/",
        "bin\\hello",
        "C:hello",
        "bin/hel\0lo",
    ] {
        let err = builder
            .add_file(bad_path, 0o644, false, b"x".to_vec())
            .expect_err(&format!("must reject path '{bad_path}'"));
        assert!(
            matches!(err, DinopkgError::UnsafePath { .. }),
            "unexpected error for '{bad_path}': {err:?}"
        );
    }

    // Valid intra-package symlinks succeed.
    assert!(validate_symlink_target("bin/tool", "../lib/tool").is_ok());
    assert!(validate_symlink_target("a/b/c", "../../x/y").is_ok());

    // Symlink escapes must fail.
    for (link, target) in [
        ("bin/escape", "/etc/passwd"),
        ("bin/escape", "../../etc/passwd"),
        ("escape", "../outside"),
        ("a/b/escape", "../../../outside"),
        ("bin/escape", "nul\0byte"),
        ("bin/escape", "..\\outside"),
    ] {
        let err = builder
            .add_symlink(link, target)
            .expect_err(&format!("must reject symlink {link} -> {target}"));
        assert!(
            matches!(err, DinopkgError::SymlinkEscape { .. }),
            "unexpected error for {link} -> {target}: {err:?}"
        );
    }
}

#[test]
fn rejects_tampered_dpk_header_or_payload() {
    let mut builder = DpkBuilder::new(sample_manifest()).unwrap();
    builder
        .add_file("bin/app", 0o755, true, b"original-payload-bytes".to_vec())
        .unwrap();
    let archive = builder.build().unwrap();
    let raw = archive.to_dpk_bytes().unwrap();

    // Tamper archive_blake3 in header.
    let mut bad_tree = raw.clone();
    bad_tree[50] ^= 0xFF;
    assert!(matches!(
        DpkArchive::from_dpk_bytes(&bad_tree),
        Err(DinopkgError::DigestMismatch { .. })
    ));

    // Tamper compressed Zstd payload.
    let mut bad_zstd = raw.clone();
    let last = bad_zstd.len() - 1;
    bad_zstd[last] ^= 0x55;
    assert!(DpkArchive::from_dpk_bytes(&bad_zstd).is_err());

    // Tamper entry data in memory before verify().
    let mut tampered = archive;
    tampered.entries[0].data[0] ^= 0x01;
    assert!(matches!(
        tampered.verify(),
        Err(DinopkgError::DigestMismatch { .. })
    ));
}
