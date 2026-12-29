use std::collections::BTreeMap;

use dinopkg_core::{
    DpkArchive, PackageManifest, SigningKey, canonical_log_leaf_payload, generate_keypair,
    key_id_from_pubkey,
};
use dinopkg_verifier::{
    BuildSpec, ChannelSink, DiagnosticSeverity, GateEvent, SubmissionInput, SubmissionPayload,
    VecSink, VerificationPipeline, VerifierConfig, now_ms, sign_submission,
};
use semver::Version;

const VALID_LOOM_SHADER: &str = r#"
module test.edge_shader;

@kernel(targets = ["gfx1151", "apple-m5-max-gpu", "adreno_830", "gm20b", "cpu"])
fn vec_add(a: global *const u32, b: global *const u32, out: global *mut u32, len: u32) {
    let tid = @loom.global_id_x();
    if tid < len {
        out[tid] = a[tid] + b[tid];
    }
}
"#;

fn build_elf64(e_machine: u16, code: &[u8]) -> Vec<u8> {
    let phoff = 64usize;
    let code_vaddr = 0x40_0000u64;
    let code_off = 256usize;
    let code_len = code.len().max(16);
    let data_off = code_off + code_len;
    let mut buf = vec![0u8; data_off + 32];

    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&code_vaddr.to_le_bytes());
    buf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&2u16.to_le_bytes());

    let p0 = phoff;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    buf[p0 + 8..p0 + 16].copy_from_slice(&(code_off as u64).to_le_bytes());
    buf[p0 + 16..p0 + 24].copy_from_slice(&code_vaddr.to_le_bytes());
    buf[p0 + 24..p0 + 32].copy_from_slice(&code_vaddr.to_le_bytes());
    buf[p0 + 32..p0 + 40].copy_from_slice(&(code_len as u64).to_le_bytes());
    buf[p0 + 40..p0 + 48].copy_from_slice(&(code_len as u64).to_le_bytes());

    let p1 = phoff + 56;
    buf[p1..p1 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes()); // PF_R
    buf[p1 + 8..p1 + 16].copy_from_slice(&(data_off as u64).to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&(code_vaddr + 0x1000).to_le_bytes());
    buf[p1 + 24..p1 + 32].copy_from_slice(&(code_vaddr + 0x1000).to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&16u64.to_le_bytes());
    buf[p1 + 40..p1 + 48].copy_from_slice(&16u64.to_le_bytes());

    buf[code_off..code_off + code.len()].copy_from_slice(code);
    buf
}

fn manifest_toml(version: &str, arch: &str, extra: &str) -> String {
    format!(
        r#"name = "edge-app"
version = "{version}"
arch = "{arch}"
abi_version = 1
license = "Apache-2.0"
description = "Edge case verification package"
publisher_id = "edge-pub"

{extra}

[[loom_shaders]]
name = "vec_add"
source = "shaders/vec_add.loom"
stage = "compute"
entry = "vec_add"

[[entrypoints]]
id = "main"
name = "Edge App"
exec = "bin/edge-app"
"#
    )
}

fn signed_input(
    sub_id: &str,
    version: &str,
    arch: &str,
    toml: &str,
    extra_files: Vec<(&str, Vec<u8>)>,
    pub_sk: &SigningKey,
    nonce: &str,
    ts_ms: u64,
    prior_version: Option<Version>,
) -> SubmissionInput {
    let mut files = BTreeMap::new();
    files.insert("Package.toml".to_owned(), toml.as_bytes().to_vec());
    for (k, v) in extra_files {
        files.insert(k.to_owned(), v);
    }
    let payload = SubmissionPayload::SourceBundle { files, build: None };
    let manifest = PackageManifest::parse_toml(toml)
        .unwrap_or_else(|_| PackageManifest::parse_toml(&manifest_toml(version, arch, "")).unwrap());
    let sig = sign_submission(&manifest, &payload, nonce, ts_ms, pub_sk).unwrap();
    SubmissionInput {
        submission_id: sub_id.to_owned(),
        package_name: "edge-app".to_owned(),
        version: version.to_owned(),
        arch: arch.to_owned(),
        publisher_id: "edge-pub".to_owned(),
        payload,
        publisher_pubkey: pub_sk.verifying_key().to_bytes(),
        publisher_signature: sig,
        package_envelope: None,
        nonce: nonce.to_owned(),
        timestamp_ms: ts_ms,
        prior_dpk: None,
        prior_version,
        output_dir: None,
    }
}

#[test]
fn gate1_rejects_expired_timestamp_non_monotonic_version_postinst_and_traversal() {
    let (pub_sk, _) = generate_keypair().unwrap();
    let (reg_sk, _) = generate_keypair().unwrap();
    let pipeline = VerificationPipeline::new(VerifierConfig::default(), reg_sk);
    let elf = build_elf64(62, &[0x31, 0xC0, 0x0F, 0x05]);
    let toml = manifest_toml("1.0.0", "x86_64", "");

    // 1. Expired timestamp outside anti-replay skew window.
    let stale_ts = now_ms().saturating_sub(1_000_000);
    let stale = signed_input(
        "edge-stale",
        "1.0.0",
        "x86_64",
        &toml,
        vec![
            ("bin/edge-app", elf.clone()),
            ("shaders/vec_add.loom", VALID_LOOM_SHADER.as_bytes().to_vec()),
        ],
        &pub_sk,
        "nonce-stale",
        stale_ts,
        None,
    );
    let out_stale = pipeline.verify(stale, &VecSink::new());
    assert!(!out_stale.accepted);
    assert_eq!(out_stale.final_gate, 1);
    assert!(out_stale.diagnostics.iter().any(|d| d.code == "G1_TIMESTAMP_EXPIRED"));

    // 2. Non-monotonic version (1.0.0 <= prior 1.0.0).
    let non_mono = signed_input(
        "edge-mono",
        "1.0.0",
        "x86_64",
        &toml,
        vec![
            ("bin/edge-app", elf.clone()),
            ("shaders/vec_add.loom", VALID_LOOM_SHADER.as_bytes().to_vec()),
        ],
        &pub_sk,
        "nonce-mono",
        now_ms(),
        Some(Version::new(1, 0, 0)),
    );
    let out_mono = pipeline.verify(non_mono, &VecSink::new());
    assert!(!out_mono.accepted);
    assert_eq!(out_mono.final_gate, 1);
    assert!(
        out_mono
            .diagnostics
            .iter()
            .any(|d| d.code == "G1_NON_MONOTONIC_VERSION")
    );

    // 3. Forbidden `postinst` key in Package.toml.
    let postinst_toml = manifest_toml("1.0.0", "x86_64", "postinst = \"rm -rf /\"");
    let postinst = signed_input(
        "edge-postinst",
        "1.0.0",
        "x86_64",
        &postinst_toml,
        vec![("bin/edge-app", elf.clone())],
        &pub_sk,
        "nonce-postinst",
        now_ms(),
        None,
    );
    let out_postinst = pipeline.verify(postinst, &VecSink::new());
    assert!(!out_postinst.accepted);
    assert_eq!(out_postinst.final_gate, 1);
    assert!(
        out_postinst
            .diagnostics
            .iter()
            .any(|d| d.code == "G1_FORBIDDEN_SCRIPT" && d.file == "Package.toml")
    );

    // 4. Path traversal in SourceBundle.
    let traversal = signed_input(
        "edge-trav",
        "1.0.0",
        "x86_64",
        &toml,
        vec![("../etc/evil", b"oops".to_vec())],
        &pub_sk,
        "nonce-trav",
        now_ms(),
        None,
    );
    let out_trav = pipeline.verify(traversal, &VecSink::new());
    assert!(!out_trav.accepted);
    assert_eq!(out_trav.final_gate, 1);
    assert!(
        out_trav
            .diagnostics
            .iter()
            .any(|d| d.code == "G1_PATH_TRAVERSAL")
    );
}

#[test]
fn gate2_rejects_fork_dlopen_and_cve_advisory_with_exact_lines() {
    let (pub_sk, _) = generate_keypair().unwrap();
    let (reg_sk, _) = generate_keypair().unwrap();
    let pipeline = VerificationPipeline::new(VerifierConfig::default(), reg_sk);
    let elf = build_elf64(62, &[0x31, 0xC0, 0x0F, 0x05]);

    // 1. fork() + dlopen() in C source.
    let toml = manifest_toml("1.0.0", "x86_64", "");
    let bad_c = "int main() {\n    int pid = fork();\n    void* h = dlopen(\"evil.so\", 1);\n    return pid;\n}\n";
    let bad_src_input = signed_input(
        "edge-fork-ffi",
        "1.0.0",
        "x86_64",
        &toml,
        vec![
            ("bin/edge-app", elf.clone()),
            ("src/main.c", bad_c.as_bytes().to_vec()),
            ("shaders/vec_add.loom", VALID_LOOM_SHADER.as_bytes().to_vec()),
        ],
        &pub_sk,
        "nonce-fork-1",
        now_ms(),
        None,
    );
    let out_fork = pipeline.verify(bad_src_input, &VecSink::new());
    assert!(!out_fork.accepted);
    assert_eq!(out_fork.final_gate, 2);
    assert!(out_fork.diagnostics.iter().any(|d| {
        d.file == "src/main.c" && d.line == 2 && d.code == "G2_FORBIDDEN_FORK"
    }));
    assert!(out_fork.diagnostics.iter().any(|d| {
        d.file == "src/main.c" && d.line == 3 && d.code == "G2_SUSPICIOUS_FFI"
    }));

    // 2. Vulnerable dependency matching CVE-2025-1042 in Cargo.lock.
    let lock = "[[package]]\nname = \"insecure-tls\"\nversion = \"0.3.1\"\nchecksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n";
    let cve_input = signed_input(
        "edge-cve",
        "1.0.0",
        "x86_64",
        &toml,
        vec![
            ("bin/edge-app", elf),
            ("Cargo.lock", lock.as_bytes().to_vec()),
            ("shaders/vec_add.loom", VALID_LOOM_SHADER.as_bytes().to_vec()),
        ],
        &pub_sk,
        "nonce-cve-1",
        now_ms(),
        None,
    );
    let out_cve = pipeline.verify(cve_input, &VecSink::new());
    assert!(!out_cve.accepted);
    assert_eq!(out_cve.final_gate, 2);
    assert!(out_cve.diagnostics.iter().any(|d| {
        d.file == "Cargo.lock"
            && d.code == "G2_CVE_ADVISORY"
            && d.message.contains("CVE-2025-1042")
            && d.severity == DiagnosticSeverity::Error
    }));
}

#[test]
fn gate3_deterministic_dpk_and_gate4_allows_declared_net_and_gpu_capabilities() {
    let (pub_sk, pub_vk) = generate_keypair().unwrap();
    let (reg_sk, reg_vk) = generate_keypair().unwrap();
    let pipeline = VerificationPipeline::new(VerifierConfig::default(), reg_sk);

    // Declared net + gpu permissions in Package.toml!
    let perms = r#"
[permissions.net]
allow = true
outbound_ports = [443]

[permissions.device]
allow_devices = ["gpu0"]
"#;
    let toml = manifest_toml("1.0.0", "x86_64", perms);
    // x86_64 binary calling NetSocket (86), NetConnect (87), and DmaMap (20).
    let code = vec![
        0xB8, 86, 0, 0, 0, 0x0F, 0x05,
        0xB8, 87, 0, 0, 0, 0x0F, 0x05,
        0x6A, 20, 0x58, 0x0F, 0x05,
    ];
    let elf = build_elf64(62, &code);

    let in1 = signed_input(
        "edge-det-1",
        "1.0.0",
        "x86_64",
        &toml,
        vec![
            ("bin/edge-app", elf.clone()),
            ("shaders/vec_add.loom", VALID_LOOM_SHADER.as_bytes().to_vec()),
        ],
        &pub_sk,
        "nonce-det-1",
        now_ms(),
        None,
    );
    let in2 = signed_input(
        "edge-det-2",
        "1.0.0",
        "x86_64",
        &toml,
        vec![
            ("bin/edge-app", elf),
            ("shaders/vec_add.loom", VALID_LOOM_SHADER.as_bytes().to_vec()),
        ],
        &pub_sk,
        "nonce-det-2",
        now_ms(),
        None,
    );

    let (tx, rx) = std::sync::mpsc::channel::<GateEvent>();
    let sink = ChannelSink::new(tx);
    let out1 = pipeline.verify(in1, &sink);
    let out2 = pipeline.verify(in2, &VecSink::new());

    assert!(out1.accepted, "declared caps should pass: {:?}", out1.diagnostics);
    assert!(out2.accepted);
    // Deterministic .dpk archive must be byte-for-byte identical across builds!
    assert_eq!(out1.dpk_bytes, out2.dpk_bytes);
    assert_eq!(out1.package_blake3, out2.package_blake3);

    // Sequential Merkle log indices: 0 then 1, and both verify against their respective checkpoints!
    let p1 = out1.merkle_proof.unwrap();
    let p2 = out2.merkle_proof.unwrap();
    assert_eq!(p1.leaf_index, 0);
    assert_eq!(p1.tree_size, 1);
    assert_eq!(p2.leaf_index, 1);
    assert_eq!(p2.tree_size, 2);

    let cp2 = out2.checkpoint.unwrap();
    cp2.verify(&reg_vk.to_bytes()).unwrap();
    let arch2 = DpkArchive::from_dpk_bytes(out2.dpk_bytes.as_ref().unwrap()).unwrap();
    let pub_key_id = key_id_from_pubkey(&pub_vk.to_bytes());
    let leaf2 = canonical_log_leaf_payload(
        &arch2.manifest,
        &arch2.manifest_blake3,
        &arch2.archive_blake3,
        &pub_key_id,
        &pub_vk.to_bytes(),
    )
    .unwrap();
    p2.verify_inclusion(&leaf2, &cp2.root_hash).unwrap();

    // ChannelSink received streamed events for gate 1..=6.
    let streamed: Vec<GateEvent> = rx.try_iter().collect();
    assert!(streamed.iter().any(|e| matches!(e, GateEvent::Passed { gate: 6, .. })));
}

#[test]
fn gate3_multi_arch_any_runs_hermetic_build_for_aarch64_and_x86_64() {
    if !std::path::Path::new("/usr/bin/env").exists() {
        return;
    }
    let (pub_sk, _) = generate_keypair().unwrap();
    let (reg_sk, _) = generate_keypair().unwrap();
    let pipeline = VerificationPipeline::new(VerifierConfig::default(), reg_sk);

    let toml = manifest_toml("1.0.0", "any", "");
    let elf = build_elf64(183, &[0x01, 0x00, 0x00, 0xD4]); // aarch64 svc #0 (DebugWrite=0)
    let mut files = BTreeMap::new();
    files.insert("Package.toml".to_owned(), toml.as_bytes().to_vec());
    files.insert("bin/edge-app".to_owned(), elf);
    files.insert("shaders/vec_add.loom".to_owned(), VALID_LOOM_SHADER.as_bytes().to_vec());

    let manifest = PackageManifest::parse_toml(&toml).unwrap();
    let payload = SubmissionPayload::SourceBundle {
        files,
        build: Some(BuildSpec::Command {
            program: "/usr/bin/env".to_owned(),
            args: vec![],
            target_archs: vec![],
            artifact_paths: vec!["bin/edge-app".to_owned()],
        }),
    };
    let ts = now_ms();
    let sig = sign_submission(&manifest, &payload, "nonce-multiarch", ts, &pub_sk).unwrap();
    let sink = VecSink::new();
    let out = pipeline.verify(
        SubmissionInput {
            submission_id: "edge-multiarch".to_owned(),
            package_name: "edge-app".to_owned(),
            version: "1.0.0".to_owned(),
            arch: "any".to_owned(),
            publisher_id: "edge-pub".to_owned(),
            payload,
            publisher_pubkey: pub_sk.verifying_key().to_bytes(),
            publisher_signature: sig,
            package_envelope: None,
            nonce: "nonce-multiarch".to_owned(),
            timestamp_ms: ts,
            prior_dpk: None,
            prior_version: None,
            output_dir: None,
        },
        &sink,
    );
    assert!(out.accepted, "multi-arch hermetic build failed: {:?}", out.diagnostics);
    let events = sink.snapshot();
    assert!(events.iter().any(|e| matches!(e, GateEvent::Log { gate: 3, message, .. } if message.contains("aarch64"))));
    assert!(events.iter().any(|e| matches!(e, GateEvent::Log { gate: 3, message, .. } if message.contains("x86_64"))));
}
