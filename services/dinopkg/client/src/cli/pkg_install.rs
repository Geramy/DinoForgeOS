use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use dinopkg_core::{
    ArtifactClass, Checkpoint, InclusionProof, PackageSignatureEnvelope,
};

use super::pkg_verify::verify_x509_from_args;
use super::{current_user, default_host_arch, parse_arch, parse_artifact_tier, req_val};
use crate::consent::{ConsentManager, ConsentPrompter, PendingConsentRequest};
use crate::error::{ClientError, IoContextExt, Result};
use crate::hub_client::{DEFAULT_HUB_URL, fetch_and_verify_from_hub};
use crate::store::PackageStore;
use crate::verify::{OfflineBundle, TrustStore, classify_package_artifact, verify_dpk_full};

struct InteractiveConsentPrompter;

impl ConsentPrompter for InteractiveConsentPrompter {
    fn prompt_user(&mut self, request: &PendingConsentRequest) -> bool {
        let caps: Vec<&str> = request.requested_caps.iter().map(|c| c.as_str()).collect();
        eprint!(
            "Package '{}' ({}) requests elevated capabilities {:?}. Grant? [y/N]: ",
            request.package, request.version, caps
        );
        let _ = io::stderr().flush();
        let mut line = String::new();
        if io::stdin().lock().read_line(&mut line).is_err() {
            return false;
        }
        matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    }
}

pub(super) fn run_pkg_install(
    root: &Path,
    store: &PackageStore,
    trust: TrustStore,
    consent: &ConsentManager,
    args: &[String],
) -> Result<i32> {
    let mut target = None;
    let mut offline = false;
    let mut bundle_dir: Option<PathBuf> = None;
    let mut env_path: Option<PathBuf> = None;
    let mut proof_path: Option<PathBuf> = None;
    let mut cp_path: Option<PathBuf> = None;
    let mut hub = DEFAULT_HUB_URL.to_owned();
    let mut isa_override: Option<String> = None;
    let mut arch = default_host_arch();
    let mut interactive_prompt = false;
    let mut x509_cert_path: Option<PathBuf> = None;
    let mut x509_sig_path: Option<PathBuf> = None;
    let mut x509_chain_path: Option<PathBuf> = None;
    let mut crl_path: Option<PathBuf> = None;
    let mut explicit_tier: Option<ArtifactClass> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--offline" => {
                offline = true;
                i += 1;
            }
            "--interactive" => {
                interactive_prompt = true;
                i += 1;
            }
            "--bundle" => {
                bundle_dir = Some(PathBuf::from(req_val(args, i, "--bundle")?));
                offline = true;
                i += 2;
            }
            "--envelope" => {
                env_path = Some(PathBuf::from(req_val(args, i, "--envelope")?));
                i += 2;
            }
            "--proof" => {
                proof_path = Some(PathBuf::from(req_val(args, i, "--proof")?));
                i += 2;
            }
            "--checkpoint" => {
                cp_path = Some(PathBuf::from(req_val(args, i, "--checkpoint")?));
                i += 2;
            }
            "--x509-cert" => {
                x509_cert_path = Some(PathBuf::from(req_val(args, i, "--x509-cert")?));
                i += 2;
            }
            "--x509-sig" => {
                x509_sig_path = Some(PathBuf::from(req_val(args, i, "--x509-sig")?));
                i += 2;
            }
            "--x509-chain" => {
                x509_chain_path = Some(PathBuf::from(req_val(args, i, "--x509-chain")?));
                i += 2;
            }
            "--crl" => {
                crl_path = Some(PathBuf::from(req_val(args, i, "--crl")?));
                i += 2;
            }
            "--tier" => {
                explicit_tier = Some(parse_artifact_tier(req_val(args, i, "--tier")?)?);
                i += 2;
            }
            "--hub" => {
                hub = req_val(args, i, "--hub")?.to_owned();
                i += 2;
            }
            "--isa" => {
                isa_override = Some(req_val(args, i, "--isa")?.to_owned());
                i += 2;
            }
            "--arch" => {
                arch = parse_arch(req_val(args, i, "--arch")?)?;
                i += 2;
            }
            arg if !arg.starts_with('-') && target.is_none() => {
                target = Some(arg.to_owned());
                i += 1;
            }
            other => {
                return Err(ClientError::InvalidArg(format!(
                    "unexpected argument '{other}' in dino pkg install"
                )));
            }
        }
    }

    let verified = if let Some(bdir) = bundle_dir {
        let bundle = OfflineBundle::load_from_dir(&bdir)?;
        verify_dpk_full(
            &bundle.dpk_bytes,
            &bundle.envelope,
            &bundle.inclusion_proof,
            &bundle.checkpoint,
            bundle.consistency_proof.as_ref(),
            &trust,
        )?
    } else {
        let spec = target.ok_or_else(|| {
            ClientError::InvalidArg("dino pkg install requires <pkg-or-dpk>".to_owned())
        })?;
        if offline || spec.ends_with(".dpk") {
            let dpk_bytes = fs::read(&spec).io_ctx(|| format!("read dpk '{spec}'"))?;
            let e_path = env_path.ok_or_else(|| {
                ClientError::InvalidArg(
                    "offline .dpk install requires --envelope <file> (or --bundle <dir>)"
                        .to_owned(),
                )
            })?;
            let p_path = proof_path.ok_or_else(|| {
                ClientError::InvalidArg("offline .dpk install requires --proof <file>".to_owned())
            })?;
            let c_path = cp_path.ok_or_else(|| {
                ClientError::InvalidArg(
                    "offline .dpk install requires --checkpoint <file>".to_owned(),
                )
            })?;
            let envelope: PackageSignatureEnvelope = serde_json::from_slice(
                &fs::read(&e_path).io_ctx(|| format!("read '{}'", e_path.display()))?,
            )?;
            let proof: InclusionProof = serde_json::from_slice(
                &fs::read(&p_path).io_ctx(|| format!("read '{}'", p_path.display()))?,
            )?;
            let checkpoint: Checkpoint = serde_json::from_slice(
                &fs::read(&c_path).io_ctx(|| format!("read '{}'", c_path.display()))?,
            )?;
            verify_dpk_full(&dpk_bytes, &envelope, &proof, &checkpoint, None, &trust)?
        } else {
            let (name, ver) = match spec.split_once('@') {
                Some((n, v)) => (n, Some(v)),
                None => (spec.as_str(), None),
            };
            fetch_and_verify_from_hub(&hub, store, &trust, name, ver, arch)?
        }
    };

    if let Some(cert_p) = x509_cert_path {
        let artifact_class =
            explicit_tier.unwrap_or_else(|| classify_package_artifact(&verified.archive.manifest));
        verify_x509_from_args(
            root,
            &cert_p,
            x509_sig_path.as_deref(),
            x509_chain_path.as_deref(),
            crl_path.as_deref(),
            artifact_class,
            &verified.raw_dpk_bytes,
        )?;
    }

    let user = current_user();
    let mut prompter = InteractiveConsentPrompter;
    let p_opt: Option<&mut dyn ConsentPrompter> = if interactive_prompt {
        Some(&mut prompter)
    } else {
        None
    };
    consent.require_consent(&verified.archive.manifest, &user, p_opt)?;

    let report = store.install_verified(
        &verified.archive,
        Some(&verified.raw_dpk_bytes),
        Some(&verified.envelope),
        isa_override.as_deref(),
    )?;

    let mut updated_trust = trust;
    updated_trust.pinned_checkpoint = Some(verified.checkpoint);
    updated_trust.save(root)?;

    println!(
        "installed {} {} -> {} (gen-{}, loom_isa={}, shaders={})",
        verified.archive.manifest.name,
        verified.archive.manifest.version,
        report.store_id,
        report.generation,
        report.loom_cache.target_isa,
        report.loom_cache.shaders.len()
    );
    Ok(0)
}

pub(super) fn run_pkg_update(
    root: &Path,
    store: &PackageStore,
    trust: TrustStore,
    consent: &ConsentManager,
    args: &[String],
) -> Result<i32> {
    let mut pkg_name: Option<String> = None;
    let mut hub = DEFAULT_HUB_URL.to_owned();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--hub" => {
                hub = req_val(args, i, "--hub")?.to_owned();
                i += 2;
            }
            arg if !arg.starts_with('-') && pkg_name.is_none() => {
                pkg_name = Some(arg.to_owned());
                i += 1;
            }
            other => {
                return Err(ClientError::InvalidArg(format!(
                    "unexpected argument '{other}' in dino pkg update"
                )));
            }
        }
    }
    let cur = store.current_generation()?;
    let names: Vec<String> = match pkg_name {
        Some(n) => {
            if !cur.packages.contains_key(&n) {
                return Err(ClientError::NotFound(n));
            }
            vec![n]
        }
        None => cur.packages.keys().cloned().collect(),
    };
    let user = current_user();
    let mut updated_trust = trust;
    for name in names {
        let rec = &cur.packages[&name];
        let verified =
            fetch_and_verify_from_hub(&hub, store, &updated_trust, &name, None, rec.arch)?;
        if verified.archive.manifest.version > rec.version {
            consent.require_consent(&verified.archive.manifest, &user, None)?;
            let report = store.install_verified(
                &verified.archive,
                Some(&verified.raw_dpk_bytes),
                Some(&verified.envelope),
                None,
            )?;
            updated_trust.pinned_checkpoint = Some(verified.checkpoint);
            println!(
                "updated {name} {} -> {} (gen-{})",
                rec.version, verified.archive.manifest.version, report.generation
            );
        }
    }
    updated_trust.save(root)?;
    Ok(0)
}
