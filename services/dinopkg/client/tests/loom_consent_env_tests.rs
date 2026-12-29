use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_client::{
    ClientError, ConsentManager, ConsentOutcome, ConsentPrompter, ElevatedCap, EnvManager,
    PackageStore, PendingConsentRequest, detect_target_isa,
};
use dinopkg_core::{DpkBuilder, PackageManifest};

fn unique_temp_root(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinopkg_features_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn install_time_loomc_gpu_specialization_caches_isa_objects() {
    let root = unique_temp_root("loom_specialize");
    fs::create_dir_all(root.join("config")).unwrap();
    // Simulate Nintendo Switch 1 Maxwell GM20B target in /config/devices.toml.
    fs::write(
        root.join("config/devices.toml"),
        "[machine]\nprofile = \"nintendo-switch-1\"\n[gpu]\ndriver = \"gm20b\"\n",
    )
    .unwrap();

    assert_eq!(detect_target_isa(&root, None), "gm20b");

    let manifest = PackageManifest::parse_toml(
        r#"
name = "loom-fx"
version = "0.3.0"
arch = "aarch64"
abi_version = 1
license = "MIT"
description = "Loom shader test package"
publisher_id = "org.dinoforge"

[[loom_shaders]]
name = "vec_add"
source = "shaders/vec_add.loom"
stage = "compute"
entry = "vec_add"
"#,
    )
    .unwrap();

    let loom_src = br#"
module test.fx;

@kernel(targets = ["gm20b", "gfx1151", "apple-m5-max-gpu"])
fn vec_add(a: global *const u32, b: global *const u32, out: global *mut u32, len: u32) {
    let tid = @loom.global_id_x();
    if tid < len {
        out[tid] = a[tid] + b[tid];
    }
}
"#;

    let mut builder = DpkBuilder::new(manifest).unwrap();
    builder
        .add_file("shaders/vec_add.loom", 0o644, false, loom_src.to_vec())
        .unwrap();
    let archive = builder.build().unwrap();

    let store = PackageStore::new(&root);
    let report = store.install_verified(&archive, None, None, None).unwrap();
    assert_eq!(report.loom_cache.target_isa, "gm20b");
    assert_eq!(report.loom_cache.shaders.len(), 1);

    let lco_path = report.store_path.join("loom-cache/vec_add.lco");
    let lco_bytes = fs::read(&lco_path).unwrap();
    assert_eq!(&lco_bytes[0..4], b"LOOM");
    assert!(report.store_path.join("loom-cache/index.json").is_file());

    let _ = fs::remove_dir_all(&root);
}

struct MockPrompter {
    allow: bool,
    saw_caps: Vec<ElevatedCap>,
}

impl ConsentPrompter for MockPrompter {
    fn prompt_user(&mut self, request: &PendingConsentRequest) -> bool {
        self.saw_caps = request.requested_caps.clone();
        self.allow
    }
}

#[test]
fn pending_consent_queue_never_silently_auto_approves() {
    let root = unique_temp_root("consent");
    let consent = ConsentManager::new(&root);

    let elevated_manifest = PackageManifest::parse_toml(
        r#"
name = "cam-streamer"
version = "1.0.0"
arch = "aarch64"
abi_version = 1
license = "MIT"
description = "Elevated camera + mic + net + usb + raw_device package"
publisher_id = "org.dinoforge"

[permissions.net]
allow = true

[permissions.device]
allow_devices = ["camera", "mic", "usb0", "raw_dma"]
"#,
    )
    .unwrap();

    // Non-interactive call (prompter = None) MUST NOT auto-approve; queues in PendingConsentQueue.
    let err = consent
        .require_consent(&elevated_manifest, "admin", None)
        .unwrap_err();
    let req_id = match err {
        ClientError::ConsentRequired { request_id, caps } => {
            assert!(caps.contains(&"net".to_owned()));
            assert!(caps.contains(&"camera".to_owned()));
            assert!(caps.contains(&"mic".to_owned()));
            assert!(caps.contains(&"usb".to_owned()));
            assert!(caps.contains(&"raw_device".to_owned()));
            request_id
        }
        other => panic!("expected ConsentRequired, got {other:?}"),
    };

    let q = consent.load_queue().unwrap();
    assert_eq!(q.requests.len(), 1);
    assert_eq!(q.requests[0].request_id, req_id);

    // Explicit approval via queue persists to grants.db and unblocks future check.
    consent.resolve_request(&req_id, true).unwrap();
    assert!(consent.load_queue().unwrap().requests.is_empty());
    assert!(matches!(
        consent.evaluate_or_prompt(&elevated_manifest, "admin", None).unwrap(),
        ConsentOutcome::Approved
    ));

    // Explicit denial via prompter writes !deny: and blocks future installs.
    let denied_manifest = PackageManifest::parse_toml(
        r#"
name = "net-probe"
version = "0.1.0"
arch = "any"
abi_version = 1
license = "MIT"
description = "Denied net test"
publisher_id = "org.dinoforge"

[permissions.net]
allow = true
"#,
    )
    .unwrap();
    let mut deny_prompter = MockPrompter {
        allow: false,
        saw_caps: Vec::new(),
    };
    assert!(matches!(
        consent.require_consent(&denied_manifest, "admin", Some(&mut deny_prompter)),
        Err(ClientError::ConsentDenied { .. })
    ));
    assert_eq!(deny_prompter.saw_caps, vec![ElevatedCap::Net]);
    assert!(matches!(
        consent.require_consent(&denied_manifest, "admin", None),
        Err(ClientError::ConsentDenied { .. })
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dino_env_zero_copy_hardlinks_and_gc_pinning() {
    let root = unique_temp_root("dino_env");
    let store = PackageStore::new(&root);

    let m = PackageManifest::parse_toml(
        r#"
name = "clang"
version = "21.1.0"
arch = "aarch64"
abi_version = 1
license = "Apache-2.0"
description = "Zero-copy clang toolchain"
publisher_id = "org.dinoforge"
"#,
    )
    .unwrap();
    let mut b = DpkBuilder::new(m).unwrap();
    b.add_file("bin/clang", 0o755, true, b"#!/bin/sh\necho clang-21\n".to_vec())
        .unwrap();
    b.add_file("include/stdio.h", 0o644, false, b"/* stdio */".to_vec())
        .unwrap();
    let arch = b.build().unwrap();
    let rep = store.install_verified(&arch, None, None, None).unwrap();

    let env_mgr = EnvManager::new(&root);
    let env_manifest = env_mgr
        .create("project-a", &[String::from("clang")])
        .unwrap();
    assert_eq!(env_manifest.bytes_copied, 0);
    assert_eq!(env_manifest.linked_files, 2);

    let store_clang = rep.store_path.join("files/bin/clang");
    let env_clang = env_mgr.env_dir("project-a").unwrap().join("bin/clang");

    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&store_clang).unwrap().ino(),
        fs::metadata(&env_clang).unwrap().ino(),
        "dino env must hardlink /store files with zero byte copies"
    );

    let exports = env_mgr.export_shell("project-a").unwrap();
    assert!(exports.contains("DINO_ENV=\"project-a\""));

    // Remove clang from active OS generation, then run store GC:
    // active `dino env` pins the store_id so clang in /store/packages/ is preserved!
    store.remove("clang", false).unwrap();
    let gc_pinned = store.gc(0).unwrap();
    assert!(store.packages_dir().join(&rep.store_id).exists());
    assert!(!gc_pinned.removed_store_ids.contains(&rep.store_id));

    // Once env is removed, store GC reclaims the unpinned store dir (zero orphans).
    env_mgr.remove("project-a").unwrap();
    let gc_clean = store.gc(0).unwrap();
    assert!(gc_clean.removed_store_ids.contains(&rep.store_id));
    assert!(!store.packages_dir().join(&rep.store_id).exists());

    let _ = fs::remove_dir_all(&root);
}
