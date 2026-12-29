use dinopkg_core::{
    CAP_CAMERA, CAP_DISPLAY, CAP_FS, CAP_GPU, CAP_IPC, CAP_MIC, CAP_NET, DinopkgError,
    LoomShaderStage, PackageArch, PackageManifest, ServicePowerClass, ServiceRestartPolicy,
    ServiceVisibility,
};

fn valid_manifest_toml() -> &'static str {
    r#"
name = "dino-studio"
version = "1.4.2"
arch = "aarch64"
abi_version = 1
license = "MIT OR Apache-2.0"
description = "Loom-accelerated creative studio for DinoForgeOS"
publisher_id = "org.dinoforge"
provides = ["creative-studio", "loom-canvas"]

[dependencies]
loom-rt = "^0.4.0"
syslib = ">=0.1.0, <2.0.0"

[permissions.net]
allow = true
outbound_ports = [443, 8443]
allow_hosts = ["registry.dinoforge.example"]

[permissions.fs]
read_paths = ["/apps/dino-studio/assets"]
write_paths = ["/var/lib/dino-studio"]
max_vmo_mib = 128

[permissions.device]
allow_devices = ["gpu", "camera", "audio", "display"]

[permissions.ipc]
requested_services = ["compositor", "fs"]
exposed_services = ["org.dinoforge.studio.render"]

[[loom_shaders]]
name = "glass_blur"
source = "shaders/glass_blur.loom"
stage = "compositor"
entry = "blur_main"

[[entrypoints]]
id = "org.dinoforge.studio"
name = "Dino Studio"
exec = "bin/dino-studio"
args = ["--gpu"]
category = "Graphics"
icon = "studio"
pin_dock = true

[[service_units]]
name = "studiod"
service_id = "org.dinoforge.studiod"
exec = "bin/studiod"
args = ["--daemon"]
after = ["userd"]
enabled = true
power_class = "interactive"
restart_policy = "on_failure"
visibility = "same_publisher"
required_caps = 0x0D
cpu_quota_pct = 75
wake_interval_ms = 500
"#
}

#[test]
fn parses_valid_declarative_manifest_and_derives_caps() {
    let manifest = PackageManifest::parse_toml(valid_manifest_toml()).expect("valid Package.toml");
    assert_eq!(manifest.name, "dino-studio");
    assert_eq!(manifest.version.to_string(), "1.4.2");
    assert_eq!(manifest.arch, PackageArch::Aarch64);
    assert_eq!(manifest.abi_version, 1);
    assert_eq!(manifest.publisher_id, "org.dinoforge");
    assert_eq!(manifest.dependencies.len(), 2);
    assert_eq!(manifest.loom_shaders.len(), 1);
    assert_eq!(manifest.loom_shaders[0].stage, LoomShaderStage::Compositor);
    assert_eq!(manifest.entrypoints.len(), 1);
    assert_eq!(manifest.service_units.len(), 1);
    assert_eq!(
        manifest.service_units[0].power_class,
        ServicePowerClass::Interactive
    );
    assert_eq!(
        manifest.service_units[0].restart_policy,
        ServiceRestartPolicy::OnFailure
    );
    assert_eq!(
        manifest.service_units[0].visibility,
        ServiceVisibility::SamePublisher
    );

    let caps = manifest.permissions.implied_caps();
    assert_ne!(caps & CAP_NET, 0);
    assert_ne!(caps & CAP_FS, 0);
    assert_ne!(caps & CAP_IPC, 0);
    assert_ne!(caps & CAP_GPU, 0);
    assert_ne!(caps & CAP_CAMERA, 0);
    assert_ne!(caps & CAP_MIC, 0);
    assert_ne!(caps & CAP_DISPLAY, 0);

    // Canonical bytes and BLAKE3 digest are deterministic across repeated parses.
    let reparsed = PackageManifest::parse_toml(valid_manifest_toml()).unwrap();
    assert_eq!(
        manifest.canonical_bytes().unwrap(),
        reparsed.canonical_bytes().unwrap()
    );
    assert_eq!(
        manifest.blake3_digest().unwrap(),
        reparsed.blake3_digest().unwrap()
    );
}

#[test]
fn rejects_all_forbidden_install_script_and_hook_keys() {
    let base = r#"
name = "bad-pkg"
version = "0.1.0"
arch = "any"
abi_version = 1
license = "MIT"
description = "Attempted script package"
publisher_id = "org.example"
"#;

    for forbidden_key in [
        "postinst",
        "preinst",
        "postrm",
        "prerm",
        "install_script",
        "uninstall_script",
        "script",
        "scripts",
        "hooks",
        "shell",
    ] {
        let toml_top = format!("{base}{forbidden_key} = \"/bin/sh -c id\"\n");
        let err = PackageManifest::parse_toml(&toml_top)
            .expect_err(&format!("must reject top-level {forbidden_key}"));
        assert!(
            matches!(err, DinopkgError::ForbiddenInstallScript(ref k) if k == forbidden_key),
            "unexpected error for {forbidden_key}: {err:?}"
        );

        let toml_table = format!("{base}[{forbidden_key}]\ncmd = \"echo pwned\"\n");
        let err_tbl = PackageManifest::parse_toml(&toml_table)
            .expect_err(&format!("must reject table [{forbidden_key}]"));
        assert!(
            matches!(err_tbl, DinopkgError::ForbiddenInstallScript(_)),
            "unexpected error for table [{forbidden_key}]: {err_tbl:?}"
        );
    }
}

#[test]
fn rejects_unknown_keys_and_path_traversal_in_manifest() {
    let unknown_field = r#"
name = "pkg-unknown"
version = "1.0.0"
arch = "x86_64"
abi_version = 1
license = "MIT"
description = "Unknown field test"
publisher_id = "org.example"
arbitrary_exec = "rm -rf /"
"#;
    assert!(PackageManifest::parse_toml(unknown_field).is_err());

    let traversal_shader = r#"
name = "pkg-traversal"
version = "1.0.0"
arch = "any"
abi_version = 1
license = "MIT"
description = "Traversal shader test"
publisher_id = "org.example"

[[loom_shaders]]
name = "evil"
source = "../escape.loom"
stage = "compute"
entry = "main"
"#;
    assert!(matches!(
        PackageManifest::parse_toml(traversal_shader),
        Err(DinopkgError::UnsafePath { .. })
    ));

    let abs_exec = r#"
name = "pkg-abs"
version = "1.0.0"
arch = "any"
abi_version = 1
license = "MIT"
description = "Absolute entrypoint test"
publisher_id = "org.example"

[[entrypoints]]
id = "org.example.app"
name = "App"
exec = "/usr/bin/app"
"#;
    assert!(matches!(
        PackageManifest::parse_toml(abs_exec),
        Err(DinopkgError::UnsafePath { .. })
    ));

    let non_loom_shader = r#"
name = "pkg-badshader"
version = "1.0.0"
arch = "any"
abi_version = 1
license = "MIT"
description = "Non-loom shader test"
publisher_id = "org.example"

[[loom_shaders]]
name = "shader"
source = "shaders/foo.spv"
stage = "compute"
entry = "main"
"#;
    assert!(matches!(
        PackageManifest::parse_toml(non_loom_shader),
        Err(DinopkgError::InvalidManifest {
            field: "loom_shaders.source",
            ..
        })
    ));
}
