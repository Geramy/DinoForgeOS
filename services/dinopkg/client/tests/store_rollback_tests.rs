use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_client::{ClientError, PackageStore, store_dir_name};
use dinopkg_core::{DpkArchive, DpkBuilder, PackageManifest};

fn unique_temp_root(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinopkg_client_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_pkg(name: &str, version: &str, deps: &[(&str, &str)], payload: &[u8]) -> (DpkArchive, Vec<u8>) {
    let mut dep_toml = String::new();
    if !deps.is_empty() {
        dep_toml.push_str("\n[dependencies]\n");
        for (dn, req) in deps {
            dep_toml.push_str(&format!("{dn} = \"{req}\"\n"));
        }
    }
    let toml_src = format!(
        r#"
name = "{name}"
version = "{version}"
arch = "aarch64"
abi_version = 1
license = "MIT"
description = "Test package {name}"
publisher_id = "org.dinoforge"
{dep_toml}
"#
    );
    let manifest = PackageManifest::parse_toml(&toml_src).unwrap();
    let mut builder = DpkBuilder::new(manifest).unwrap();
    builder
        .add_file(format!("bin/{name}"), 0o755, true, payload.to_vec())
        .unwrap();
    let archive = builder.build().unwrap();
    let bytes = archive.to_dpk_bytes().unwrap();
    (archive, bytes)
}

#[test]
fn atomic_generations_and_sub_100ms_rollback() {
    let root = unique_temp_root("rollback");
    let store = PackageStore::new(&root);

    let (arch_v1, dpk_v1) = build_pkg("app", "1.0.0", &[], b"\x7fELF-app-v1");
    let (arch_v2, dpk_v2) = build_pkg("app", "2.0.0", &[], b"\x7fELF-app-v2");

    let rep1 = store.install_verified(&arch_v1, Some(&dpk_v1), None, None).unwrap();
    assert_eq!(rep1.generation, 1);
    assert_eq!(
        rep1.store_id,
        store_dir_name(&arch_v1.archive_blake3, "app", &arch_v1.manifest.version)
    );
    assert_eq!(
        fs::read(store.current_link().join("bin/app")).unwrap(),
        b"\x7fELF-app-v1"
    );

    let rep2 = store.install_verified(&arch_v2, Some(&dpk_v2), None, None).unwrap();
    assert_eq!(rep2.generation, 2);
    assert_eq!(
        fs::read(store.current_link().join("bin/app")).unwrap(),
        b"\x7fELF-app-v2"
    );

    // Measure atomic rollback latency (< 100ms locally; allow shared-VM fsync jitter on CI).
    let rollback_budget_us: u128 = if std::env::var_os("CI").is_some() {
        500_000
    } else {
        100_000
    };
    let rb = store.rollback(None).unwrap();
    println!(
        "measured atomic rollback gen-{} -> gen-{}: {} us ({:.3} ms)",
        rb.from_generation,
        rb.to_generation,
        rb.elapsed_us,
        rb.elapsed_us as f64 / 1000.0
    );
    assert_eq!(rb.from_generation, 2);
    assert_eq!(rb.to_generation, 1);
    assert!(
        rb.elapsed_us < rollback_budget_us,
        "rollback took {}us (>= {}us budget!)",
        rb.elapsed_us,
        rollback_budget_us
    );
    assert_eq!(
        fs::read(store.current_link().join("bin/app")).unwrap(),
        b"\x7fELF-app-v1"
    );

    // Roll forward explicitly to gen-2 and verify latency budget as well.
    let rf = store.rollback(Some(2)).unwrap();
    assert_eq!(rf.to_generation, 2);
    assert!(
        rf.elapsed_us < rollback_budget_us,
        "roll-forward took {}us (>= {}us budget!)",
        rf.elapsed_us,
        rollback_budget_us
    );
    assert_eq!(
        fs::read(store.current_link().join("bin/app")).unwrap(),
        b"\x7fELF-app-v2"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dependency_safe_remove_cascade_and_zero_orphan_gc() {
    let root = unique_temp_root("gc_deps");
    let store = PackageStore::new(&root);

    let (lib_a, lib_dpk) = build_pkg("core-lib", "1.0.0", &[], b"libcore-v1");
    let (app_a, app_dpk) = build_pkg("gui-app", "1.0.0", &[("core-lib", "^1.0")], b"gui-v1");

    // Installing gui-app before core-lib must fail cleanly.
    let missing_err = store
        .install_verified(&app_a, Some(&app_dpk), None, None)
        .unwrap_err();
    assert!(matches!(missing_err, ClientError::MissingDependency { .. }));

    let lib_rep = store
        .install_verified(&lib_a, Some(&lib_dpk), None, None)
        .unwrap();
    let app_rep = store
        .install_verified(&app_a, Some(&app_dpk), None, None)
        .unwrap();

    // Removing core-lib without --cascade must be rejected because gui-app depends on it.
    let conflict = store.remove("core-lib", false).unwrap_err();
    assert!(
        matches!(conflict, ClientError::DependencyConflict { ref dependents, .. } if dependents == &vec!["gui-app".to_owned()])
    );

    // Removing with --cascade removes both gui-app and core-lib cleanly in a new generation.
    let rem = store.remove("core-lib", true).unwrap();
    assert_eq!(rem.to_generation, 3);
    assert!(store.current_generation().unwrap().packages.is_empty());

    // GC keeping 0 old generations (only current empty gen-3) reclaims both store directories (zero orphans!).
    let gc = store.gc(0).unwrap();
    assert_eq!(gc.retained_store_ids, 0);
    assert!(gc.removed_store_ids.contains(&lib_rep.store_id));
    assert!(gc.removed_store_ids.contains(&app_rep.store_id));
    assert!(!store.packages_dir().join(&lib_rep.store_id).exists());
    assert!(!store.packages_dir().join(&app_rep.store_id).exists());

    let _ = fs::remove_dir_all(&root);
}
