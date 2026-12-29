use std::fs;
use std::path::PathBuf;

use xtask::hygiene::{HygieneOptions, HygieneRule, audit_hygiene};

fn temp_repo(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("xtask_hygiene_{tag}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn clean_crates_and_exempt_font_atlas_pass_hygiene() {
    let repo = temp_repo("clean");
    fs::create_dir_all(repo.join("dinoforge/kernel/core/src")).unwrap();
    fs::create_dir_all(repo.join("dinoforge/kernel/core/tests")).unwrap();
    fs::create_dir_all(repo.join("dinoforge/runtime/loom-gfx/src")).unwrap();

    fs::write(
        repo.join("dinoforge/kernel/core/src/lib.rs"),
        "//! Thin facade\npub mod scheduler;\n",
    )
    .unwrap();
    fs::write(
        repo.join("dinoforge/kernel/core/src/scheduler.rs"),
        "// Note: never use dyn or target_arch here\npub fn tick() -> usize { 1 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("dinoforge/kernel/core/tests/sched_tests.rs"),
        "#[test]\nfn works() { assert_eq!(1, 1); }\n",
    )
    .unwrap();
    // Static glyph table exemption (>400 lines in font_atlas.rs)
    let big_atlas = "pub const GLYPHS: [u8; 4] = [0; 4];\n".repeat(450);
    fs::write(
        repo.join("dinoforge/runtime/loom-gfx/src/font_atlas.rs"),
        big_atlas,
    )
    .unwrap();

    let report = audit_hygiene(&repo, HygieneOptions::default()).unwrap();
    assert!(
        report.violations.is_empty(),
        "expected clean report, got: {:?}",
        report.violations
    );

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn detects_lib_monolith_inline_tests_dyn_target_arch_secrets_and_personal_paths() {
    let repo = temp_repo("violations");
    fs::create_dir_all(repo.join("dinoforge/drivers/net/eth-universal/src")).unwrap();
    fs::create_dir_all(repo.join("dinoforge/kernel/core/src")).unwrap();
    fs::create_dir_all(repo.join("runtime/loom-ui/src")).unwrap();
    fs::create_dir_all(repo.join("config/certs")).unwrap();

    // 1. >80L lib.rs
    let big_lib = "pub fn stub() {}\n".repeat(90);
    fs::write(repo.join("dinoforge/kernel/core/src/lib.rs"), big_lib).unwrap();

    // 2. >400L monolith + inline #[cfg(test)] + dyn + personal home path
    let mut big_src = "pub fn step() {}\n".repeat(410);
    big_src.push_str("pub fn bad_dyn(x: &dyn core::fmt::Debug) { let _ = x; }\n");
    big_src.push_str("const BAD_PATH: &str = \"");
    big_src.push_str(concat!("/", "Users", "/alice/dev"));
    big_src.push_str("\";\n");
    big_src.push_str("#[cfg(test)]\nmod tests {}\n");
    fs::write(
        repo.join("dinoforge/drivers/net/eth-universal/src/nic.rs"),
        big_src,
    )
    .unwrap();

    // 3. target_arch leak in arch-neutral runtime/loom-ui
    fs::write(
        repo.join("runtime/loom-ui/src/glass.rs"),
        "#[cfg(target_arch = \"x86_64\")]\npub fn blur() {}\n",
    )
    .unwrap();

    // 4. Private key material in config/certs
    fs::write(
        repo.join("config/certs/leaked.key"),
        concat!("-----BEGIN ", "PRIVATE ", "KEY-----\nBAD\n"),
    )
    .unwrap();

    let report = audit_hygiene(&repo, HygieneOptions::default()).unwrap();
    let rules: Vec<HygieneRule> = report.violations.iter().map(|v| v.rule).collect();

    assert!(rules.contains(&HygieneRule::LibRsTooLong), "missing LibRsTooLong");
    assert!(rules.contains(&HygieneRule::FileTooLarge), "missing FileTooLarge");
    assert!(rules.contains(&HygieneRule::InlineTestsInSrc), "missing InlineTestsInSrc");
    assert!(rules.contains(&HygieneRule::DynDispatchHotPath), "missing DynDispatchHotPath");
    assert!(rules.contains(&HygieneRule::TargetArchLeak), "missing TargetArchLeak");
    assert!(rules.contains(&HygieneRule::PersonalUsersPath), "missing PersonalUsersPath");
    assert!(rules.contains(&HygieneRule::PrivateKeyMaterial), "missing PrivateKeyMaterial");

    let _ = fs::remove_dir_all(&repo);
}
