use dinocfgc::atomic_lkg::{atomic_write_file, read_blob_file, rollback_from_lkg};
use dinocfgc::cli::{run_dinocfgc_args, run_dinoctl_args};
use dinocfgc::elf_dso::{
    ElfTargetArch, SYSCONFIG_DSO_SONAME, emit_libsysconfig_so, inspect_libsysconfig_so,
};
use dinocfgc::pipeline::{CompileOptions, SysConfigPaths, compile_and_stage};
use dinocfgc::signing::{
    Signature, SigningKey, VerifyingKey, generate_signing_keypair, load_verifying_key, sign_blob,
    verify_signed_blob,
};
use dinocfgc::toml_merge::load_and_merge_sysconfig;
use dinocfgc::watch::{
    WatchConfig, WatchEvent, capture_snapshot, compile_on_save_once, watch_and_compile,
};
use runtime_abi::sysconfig::{SYSCONFIG_FLAG_SIGNED, SysConfigBlob};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const GIB: u64 = 1024 * 1024 * 1024;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinocfgc_test_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn decode_hex_vec(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn setup_profile_root(tag: &str, profile_name: &str) -> (PathBuf, SysConfigPaths) {
    let root = unique_tmp_dir(tag);
    let paths = SysConfigPaths::under_root(&root);
    fs::create_dir_all(paths.base_toml.parent().unwrap()).unwrap();
    fs::create_dir_all(&paths.conf_d_dir).unwrap();
    fs::create_dir_all(paths.dso_path.parent().unwrap()).unwrap();
    let src = repo_root().join("config/sysconfig").join(profile_name);
    fs::copy(&src, &paths.base_toml).unwrap();
    (root, paths)
}

#[test]
fn rfc8032_ed25519_vectors_and_forgery_rejection() {
    // RFC 8032 Section 7.1 TEST 1 (empty message)
    let sk1: [u8; 32] = decode_hex_vec(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    )
    .try_into()
    .unwrap();
    let pk1_expected: [u8; 32] = decode_hex_vec(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )
    .try_into()
    .unwrap();
    let sig1_expected: [u8; 64] = decode_hex_vec(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    )
    .try_into()
    .unwrap();

    let key1 = SigningKey::from_bytes(&sk1);
    assert_eq!(key1.verifying_key().to_bytes(), pk1_expected);
    let sig1 = key1.sign(b"");
    assert_eq!(sig1.to_bytes(), sig1_expected);
    let vk1 = VerifyingKey::from_bytes(&pk1_expected).unwrap();
    vk1.verify_strict(b"", &sig1).unwrap();

    // RFC 8032 Section 7.1 TEST 2 (1 byte 0x72)
    let sk2: [u8; 32] = decode_hex_vec(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    )
    .try_into()
    .unwrap();
    let pk2_expected: [u8; 32] = decode_hex_vec(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    )
    .try_into()
    .unwrap();
    let sig2_expected: [u8; 64] = decode_hex_vec(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    )
    .try_into()
    .unwrap();
    let key2 = SigningKey::from_bytes(&sk2);
    assert_eq!(key2.verifying_key().to_bytes(), pk2_expected);
    let sig2 = key2.sign(&[0x72]);
    assert_eq!(sig2.to_bytes(), sig2_expected);
    VerifyingKey::from_bytes(&pk2_expected)
        .unwrap()
        .verify_strict(&[0x72], &sig2)
        .unwrap();

    // Forged / tampered / small-order rejections
    assert!(vk1.verify_strict(b"tampered", &sig1).is_err());
    assert!(vk1.verify_strict(&[0x72], &sig2).is_err());
    let mut bad_sig = sig1.to_bytes();
    bad_sig[63] ^= 0xff;
    assert!(vk1.verify_strict(b"", &Signature::from_bytes(&bad_sig)).is_err());

    // Identity (small-order) point [1, 0..0] must be rejected
    let mut identity_pk = [0u8; 32];
    identity_pk[0] = 1;
    assert!(VerifyingKey::from_bytes(&identity_pk).is_err());
}

#[test]
fn conf_d_lexicographical_merge_and_security_ram_rejection() {
    let (root, paths) = setup_profile_root("merge", "nintendo-switch-1.toml");

    // 10-net.toml sets max_sockets=320, 20-net.toml overrides to 384 (wins lexicographically)
    fs::write(
        paths.conf_d_dir.join("10-net.toml"),
        "[net]\nmax_sockets = 320\n",
    )
    .unwrap();
    fs::write(
        paths.conf_d_dir.join("20-net.toml"),
        "[net]\nmax_sockets = 384\nooo_seg_limit = 96\n",
    )
    .unwrap();

    let merged =
        load_and_merge_sysconfig(&paths.base_toml, Some(&paths.conf_d_dir), None, true).unwrap();
    assert_eq!(merged.blob.net.max_sockets, 384);
    assert_eq!(merged.blob.net.ooo_seg_limit, 96);
    assert_eq!(merged.overlay_files.len(), 2);

    // Security downgrade in conf.d must be rejected
    let bad_sec = paths.conf_d_dir.join("90-downgrade.toml");
    fs::write(&bad_sec, "[security]\nenforce_wx = false\n").unwrap();
    let err = load_and_merge_sysconfig(&paths.base_toml, Some(&paths.conf_d_dir), None, true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("security downgrade"), "unexpected err: {err}");
    fs::remove_file(&bad_sec).unwrap();

    // Lowering min_aslr_entropy_bits below baseline (32 -> 24) in overlay must be rejected
    let bad_aslr = paths.conf_d_dir.join("91-aslr.toml");
    fs::write(&bad_aslr, "[security]\nmin_aslr_entropy_bits = 24\n").unwrap();
    let err = load_and_merge_sysconfig(&paths.base_toml, Some(&paths.conf_d_dir), None, true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("cannot weaken"), "unexpected err: {err}");
    fs::remove_file(&bad_aslr).unwrap();

    // allow_unsigned_blob = true must be rejected
    let bad_unsigned = paths.conf_d_dir.join("92-unsigned.toml");
    fs::write(&bad_unsigned, "[security]\nallow_unsigned_blob = true\n").unwrap();
    assert!(load_and_merge_sysconfig(&paths.base_toml, Some(&paths.conf_d_dir), None, true).is_err());
    fs::remove_file(&bad_unsigned).unwrap();

    // Unknown key must be rejected
    let bad_key = paths.conf_d_dir.join("93-unknown.toml");
    fs::write(&bad_key, "[net]\nbogus_knob = 42\n").unwrap();
    assert!(load_and_merge_sysconfig(&paths.base_toml, Some(&paths.conf_d_dir), None, true).is_err());
    fs::remove_file(&bad_key).unwrap();

    // RAM oversubscription on 4 GiB Switch 1 must be rejected
    let bad_ram = paths.conf_d_dir.join("94-ram.toml");
    fs::write(&bad_ram, "[fs]\npage_cache_mb = 3072\n").unwrap();
    let err = load_and_merge_sysconfig(&paths.base_toml, Some(&paths.conf_d_dir), None, true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("RamOversubscription"), "unexpected err: {err}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn blob_signing_and_tamper_forgery_detection() {
    let (sk, vk) = generate_signing_keypair().unwrap();
    let (_sk2, wrong_vk) = generate_signing_keypair().unwrap();
    let ram_2g = 2 * GIB;

    let mut blob = SysConfigBlob::baseline_2g();
    blob.set_profile_id(b"qemu-x86_64");
    sign_blob(&mut blob, &sk);
    assert_ne!(blob.header.flags & SYSCONFIG_FLAG_SIGNED, 0);

    verify_signed_blob(&blob, Some(&vk), ram_2g, true).unwrap();

    // Wrong public key rejected
    assert!(verify_signed_blob(&blob, Some(&wrong_vk), ram_2g, true).is_err());

    // Missing verifying key rejected
    assert!(verify_signed_blob(&blob, None, ram_2g, true).is_err());

    // Payload tamper rejected
    let mut tampered = blob;
    tampered.net.max_sockets += 1;
    assert!(verify_signed_blob(&tampered, Some(&vk), ram_2g, true).is_err());

    // Header generation tamper (keeping payload SHA-256 unchanged!) rejected by Ed25519
    let mut gen_tamper = blob;
    gen_tamper.header.generation += 1;
    assert!(verify_signed_blob(&gen_tamper, Some(&vk), ram_2g, true).is_err());

    // Unsigned blob rejected in release mode
    let mut unsigned = SysConfigBlob::baseline_2g();
    unsigned.seal_payload_sha256();
    assert!(verify_signed_blob(&unsigned, Some(&vk), ram_2g, true).is_err());
}

#[test]
fn emits_valid_readonly_elf64_libsysconfig_so_and_verifies_with_readelf() {
    let (root, paths) = setup_profile_root("elf_dso", "apple-m5-max.toml");
    let opts = CompileOptions {
        arch: ElfTargetArch::AArch64,
        ..Default::default()
    };
    let compiled = compile_and_stage(&paths, &opts).unwrap();
    let vk = load_verifying_key(&paths.verifying_key_path).unwrap();

    for arch in [
        ElfTargetArch::AArch64,
        ElfTargetArch::X86_64,
        ElfTargetArch::Riscv64,
    ] {
        let dso_bytes = emit_libsysconfig_so(&compiled.blob, arch).unwrap();
        let inspected = inspect_libsysconfig_so(&dso_bytes).unwrap();
        assert_eq!(inspected.e_machine, arch.e_machine());
        assert_eq!(inspected.soname, SYSCONFIG_DSO_SONAME);
        assert_eq!(inspected.load_segment_count, 1);
        assert!(!inspected.has_writable_segment, "libsysconfig.so must be strictly R--");
        assert!(!inspected.has_executable_segment, "libsysconfig.so must be non-executable");
        assert_eq!(inspected.blob_vaddr % 64, 0);
        assert_eq!(
            inspected.blob_size as usize,
            core::mem::size_of::<SysConfigBlob>()
        );
        assert_eq!(inspected.blob, compiled.blob);
        verify_signed_blob(&inspected.blob, Some(&vk), 64 * GIB, true).unwrap();
    }

    // Verify staged /lib/libsysconfig.so via llvm-readelf if installed
    let readelf_candidates = [
        "/opt/homebrew/Cellar/llvm/23.1.1_1/bin/llvm-readelf",
        "/opt/homebrew/Cellar/llvm@21/21.1.8/bin/llvm-readelf",
        "/opt/homebrew/opt/llvm/bin/llvm-readelf",
    ];
    if let Some(readelf) = readelf_candidates.iter().find(|p| Path::new(p).exists()) {
        let out = Command::new(readelf)
            .args(["-h", "-l", "-S", "-d", "--dyn-syms"])
            .arg(&paths.dso_path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "llvm-readelf failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("DYN (Shared object file)"));
        assert!(stdout.contains("dinoforge_sysconfig_blob"));
        assert!(stdout.contains("libsysconfig.so"));
        assert!(stdout.contains(".rodata"));
        assert!(stdout.contains(".gnu.hash"));
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ab_lkg_promotion_rollback_and_anti_rollback_protection() {
    let (root, paths) = setup_profile_root("lkg", "qemu-x86_64.toml");
    let opts = CompileOptions {
        arch: ElfTargetArch::X86_64,
        ..Default::default()
    };

    // Gen 1 initial compile (max_sockets = 128)
    let r1 = compile_and_stage(&paths, &opts).unwrap();
    assert_eq!(r1.blob.header.generation, 1);
    assert_eq!(r1.blob.net.max_sockets, 128);
    assert!(paths.lkg_path.exists());

    // Gen 2 tune (max_sockets = 256)
    fs::write(
        paths.conf_d_dir.join("10-tune.toml"),
        "[net]\nmax_sockets = 256\n",
    )
    .unwrap();
    let r2 = compile_and_stage(&paths, &opts).unwrap();
    assert_eq!(r2.blob.header.generation, 2);
    assert_eq!(r2.blob.net.max_sockets, 256);

    // Gen 3 tune (max_sockets = 384) -> Gen 2 promoted to LKG
    fs::write(
        paths.conf_d_dir.join("10-tune.toml"),
        "[net]\nmax_sockets = 384\n",
    )
    .unwrap();
    let r3 = compile_and_stage(&paths, &opts).unwrap();
    assert_eq!(r3.blob.header.generation, 3);
    assert_eq!(r3.blob.net.max_sockets, 384);

    // Generation rollback explicitly rejected
    let rollback_opts = CompileOptions {
        generation_override: Some(1),
        ..opts.clone()
    };
    assert!(compile_and_stage(&paths, &rollback_opts).is_err());

    // Corrupt primary lkg file to verify A/B backup slot fallback works
    atomic_write_file(&paths.lkg_path, b"corrupted").unwrap();
    let vk = load_verifying_key(&paths.verifying_key_path).unwrap();
    let restored = rollback_from_lkg(
        &paths.lkg_path,
        &paths.bin_path,
        &paths.dso_path,
        Some(&vk),
        2 * GIB,
        true,
        ElfTargetArch::X86_64,
    )
    .unwrap();
    assert_eq!(restored.header.generation, 2);
    assert_eq!(restored.net.max_sockets, 256);

    // Active bin and libsysconfig.so both match restored gen 2
    assert_eq!(read_blob_file(&paths.bin_path).unwrap(), restored);
    let dso = inspect_libsysconfig_so(&fs::read(&paths.dso_path).unwrap()).unwrap();
    assert_eq!(dso.blob, restored);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dinoctl_tune_cli_and_compile_on_save_watch_e2e() {
    let (root, paths) = setup_profile_root("cli_watch", "moto-edge70-fusion.toml");
    let root_str = root.to_string_lossy().into_owned();

    // 1. Initial dinocfgc compile via CLI args
    let out = run_dinocfgc_args(&[
        "dinocfgc".into(),
        "--root".into(),
        root_str.clone(),
        "--arch".into(),
        "aarch64".into(),
    ])
    .unwrap();
    assert!(out.contains("compiled & staged gen=1"));

    // 2. dinoctl tune list & get
    let listed = run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "tune".into(),
        "list".into(),
        "net".into(),
    ])
    .unwrap();
    assert!(listed.contains("net.max_sockets = 512"));

    let got = run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "tune".into(),
        "get".into(),
        "net.max_sockets".into(),
    ])
    .unwrap();
    assert_eq!(got.trim(), "net.max_sockets = 512");

    // 3. dinoctl tune set --dry-run rejects RAM oversubscription without writing conf.d
    assert!(
        run_dinoctl_args(&[
            "dinoctl".into(),
            "--root".into(),
            root_str.clone(),
            "tune".into(),
            "set".into(),
            "fs.page_cache_mb".into(),
            "7000".into(),
            "--dry-run".into(),
        ])
        .is_err()
    );
    assert!(!paths.conf_d_dir.join("99-dinoctl.toml").exists());

    // 4. dinoctl tune set + diff + apply --dry-run + apply
    run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "tune".into(),
        "set".into(),
        "net.max_sockets".into(),
        "640".into(),
    ])
    .unwrap();

    let diff_out = run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "tune".into(),
        "diff".into(),
    ])
    .unwrap();
    assert!(diff_out.contains("net.max_sockets: 512 -> 640"));

    let dry_apply = run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "--arch".into(),
        "aarch64".into(),
        "tune".into(),
        "apply".into(),
        "--dry-run".into(),
    ])
    .unwrap();
    assert!(dry_apply.contains("dry-run OK: gen=2"));
    // Dry-run must NOT mutate active sysconfig.bin
    assert_eq!(read_blob_file(&paths.bin_path).unwrap().header.generation, 1);

    let applied = run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "--arch".into(),
        "aarch64".into(),
        "tune".into(),
        "apply".into(),
    ])
    .unwrap();
    assert!(applied.contains("applied: gen=2"));
    assert_eq!(read_blob_file(&paths.bin_path).unwrap().net.max_sockets, 640);

    // 5. dinoctl tune rollback restores gen=1
    let rolled = run_dinoctl_args(&[
        "dinoctl".into(),
        "--root".into(),
        root_str.clone(),
        "--arch".into(),
        "aarch64".into(),
        "tune".into(),
        "rollback".into(),
    ])
    .unwrap();
    assert!(rolled.contains("rolled back to LKG gen=1"));
    assert_eq!(read_blob_file(&paths.bin_path).unwrap().net.max_sockets, 512);

    // 6. compile_on_save_once & debounced watch_and_compile
    let opts = CompileOptions {
        arch: ElfTargetArch::AArch64,
        ..Default::default()
    };
    let snap0 = capture_snapshot(&paths).unwrap();
    let (snap1, ev0) = compile_on_save_once(&paths, &opts, &snap0).unwrap();
    assert!(ev0.is_none());

    fs::write(
        paths.conf_d_dir.join("99-zz-watch.toml"),
        "[net]\nmax_sockets = 700\n",
    )
    .unwrap();
    let (_snap2, ev1) = compile_on_save_once(&paths, &opts, &snap1).unwrap();
    match ev1.unwrap() {
        WatchEvent::Compiled(r) => {
            assert_eq!(r.blob.net.max_sockets, 700);
            assert_eq!(r.blob.header.generation, 2);
        }
        WatchEvent::CompileFailed(e) => panic!("unexpected compile failure: {e}"),
    }

    // Background debounced watch loop handles invalid save without clobbering gen=2, then valid save -> gen=3
    let stop = Arc::new(AtomicBool::new(false));
    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let stop_c = Arc::clone(&stop);
    let events_c = Arc::clone(&events);
    let paths_c = paths.clone();
    let opts_c = opts.clone();

    let handle = thread::spawn(move || {
        let cfg = WatchConfig {
            poll_interval: Duration::from_millis(20),
            debounce: Duration::from_millis(40),
            max_events: Some(2),
        };
        watch_and_compile(&paths_c, &opts_c, &cfg, &stop_c, |ev| {
            events_c.lock().unwrap().push(ev);
        })
        .unwrap()
    });

    thread::sleep(Duration::from_millis(40));
    fs::write(
        paths.conf_d_dir.join("99-zz-watch.toml"),
        "[security]\nenforce_wx = false\n",
    )
    .unwrap();
    thread::sleep(Duration::from_millis(140));
    // Active blob remains untouched at gen=2 / max_sockets=700
    assert_eq!(read_blob_file(&paths.bin_path).unwrap().net.max_sockets, 700);

    fs::write(
        paths.conf_d_dir.join("99-zz-watch.toml"),
        "[net]\nmax_sockets = 720\n",
    )
    .unwrap();

    let handled = handle.join().unwrap();
    stop.store(true, Ordering::Release);
    assert_eq!(handled, 2);
    let evs = events.lock().unwrap();
    assert!(matches!(evs[0], WatchEvent::CompileFailed(_)));
    assert!(matches!(&evs[1], WatchEvent::Compiled(r) if r.blob.net.max_sockets == 720));

    // Also exercise compiled `dinocfgc` and `dinoctl` binaries as real subprocesses
    let dinocfgc_out = Command::new(env!("CARGO_BIN_EXE_dinocfgc"))
        .args(["--root", &root_str, "--verify"])
        .output()
        .unwrap();
    assert!(
        dinocfgc_out.status.success(),
        "dinocfgc --verify failed: {}",
        String::from_utf8_lossy(&dinocfgc_out.stderr)
    );
    assert!(String::from_utf8_lossy(&dinocfgc_out.stdout).contains("verified"));

    let dinoctl_out = Command::new(env!("CARGO_BIN_EXE_dinoctl"))
        .args(["--root", &root_str, "tune", "get", "net.max_sockets"])
        .output()
        .unwrap();
    assert!(dinoctl_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&dinoctl_out.stdout).trim(),
        "net.max_sockets = 720"
    );

    let _ = fs::remove_dir_all(&root);
}
