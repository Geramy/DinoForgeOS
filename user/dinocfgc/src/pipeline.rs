use anyhow::{Context, Result, bail};
use runtime_abi::sysconfig::SysConfigBlob;
use std::path::{Path, PathBuf};

use crate::atomic_lkg::{LkgStatus, atomic_write_file, promote_to_lkg, read_blob_file};
use crate::elf_dso::{ElfTargetArch, emit_libsysconfig_so, emit_libsysconfig_so_with_pki};
use crate::pki_tier1::{
    OracleSignResponse, PkiTrustAnchor, SysConfigPkiBundle, SysConfigPkiStatus,
    bundle_from_oracle_response, encode_attached_sysconfig_bin, load_pki_bundle_file,
    save_pki_bundle_file, sign_blob_tier1_p384, verify_blob_tier1_pki,
};
use crate::signing::{
    SigningKey, VerifyingKey, generate_signing_keypair, load_signing_key, load_verifying_key,
    save_signing_key, save_verifying_key, sign_blob, verify_signed_blob,
};
use crate::toml_merge::{ConfigDiffEntry, diff_blobs, load_and_merge_sysconfig};
use kernel_crypto_pki::ValidityClock;

#[derive(Debug, Clone)]
pub struct SysConfigPaths {
    pub base_toml: PathBuf,
    pub conf_d_dir: PathBuf,
    pub bin_path: PathBuf,
    pub lkg_path: PathBuf,
    pub dso_path: PathBuf,
    pub signing_key_path: PathBuf,
    pub verifying_key_path: PathBuf,
    pub pki_bundle_path: PathBuf,
    pub pki_cert_path: Option<PathBuf>,
    pub pki_key_path: Option<PathBuf>,
    pub pki_root_ca_path: Option<PathBuf>,
    pub pki_tier1_ca_path: Option<PathBuf>,
    pub pki_crl_path: Option<PathBuf>,
}

impl SysConfigPaths {
    pub fn system_defaults() -> Self {
        Self {
            base_toml: PathBuf::from("/etc/dinoforge/sysconfig.toml"),
            conf_d_dir: PathBuf::from("/etc/dinoforge/conf.d"),
            bin_path: PathBuf::from("/etc/dinoforge/sysconfig.bin"),
            lkg_path: PathBuf::from("/etc/dinoforge/sysconfig.lkg"),
            dso_path: PathBuf::from("/lib/libsysconfig.so"),
            signing_key_path: PathBuf::from("/etc/dinoforge/keys/sysconfig.key"),
            verifying_key_path: PathBuf::from("/etc/dinoforge/keys/sysconfig.pub"),
            pki_bundle_path: PathBuf::from("/etc/dinoforge/sysconfig.pki.json"),
            pki_cert_path: None,
            pki_key_path: None,
            pki_root_ca_path: None,
            pki_tier1_ca_path: None,
            pki_crl_path: None,
        }
    }

    pub fn under_root(root: &Path) -> Self {
        let etc = root.join("etc/dinoforge");
        Self {
            base_toml: etc.join("sysconfig.toml"),
            conf_d_dir: etc.join("conf.d"),
            bin_path: etc.join("sysconfig.bin"),
            lkg_path: etc.join("sysconfig.lkg"),
            dso_path: root.join("lib/libsysconfig.so"),
            signing_key_path: etc.join("keys/sysconfig.key"),
            verifying_key_path: etc.join("keys/sysconfig.pub"),
            pki_bundle_path: etc.join("sysconfig.pki.json"),
            pki_cert_path: None,
            pki_key_path: None,
            pki_root_ca_path: None,
            pki_tier1_ca_path: None,
            pki_crl_path: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub ram_override_bytes: Option<u64>,
    pub release_mode: bool,
    pub dry_run: bool,
    pub arch: ElfTargetArch,
    pub auto_keygen: bool,
    pub generation_override: Option<u64>,
    pub promote_previous_to_lkg: bool,
    pub attach_pki: bool,
    pub require_tier1_pki: bool,
    pub oracle_response_path: Option<PathBuf>,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            ram_override_bytes: None,
            release_mode: true,
            dry_run: false,
            arch: ElfTargetArch::host_default(),
            auto_keygen: true,
            generation_override: None,
            promote_previous_to_lkg: true,
            attach_pki: false,
            require_tier1_pki: false,
            oracle_response_path: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompileResult {
    pub blob: SysConfigBlob,
    pub target_ram_bytes: u64,
    pub diffs: Vec<ConfigDiffEntry>,
    pub dry_run: bool,
    pub dso_size_bytes: usize,
    pub lkg_status: Option<LkgStatus>,
    pub pki_bundle: Option<SysConfigPkiBundle>,
    pub pki_status: Option<SysConfigPkiStatus>,
}

/// Resolves or generates the Ed25519 signing/verifying keypair.
pub fn resolve_keys(
    paths: &SysConfigPaths,
    auto_keygen: bool,
) -> Result<(SigningKey, VerifyingKey)> {
    if paths.signing_key_path.exists() {
        let sk = load_signing_key(&paths.signing_key_path)?;
        let vk = if paths.verifying_key_path.exists() {
            let loaded_vk = load_verifying_key(&paths.verifying_key_path)?;
            if loaded_vk != sk.verifying_key() {
                bail!(
                    "verifying key {} does not match signing key {}",
                    paths.verifying_key_path.display(),
                    paths.signing_key_path.display()
                );
            }
            loaded_vk
        } else {
            let derived = sk.verifying_key();
            save_verifying_key(&paths.verifying_key_path, &derived)?;
            derived
        };
        return Ok((sk, vk));
    }

    if !auto_keygen {
        bail!(
            "signing key missing at {} and auto_keygen disabled",
            paths.signing_key_path.display()
        );
    }

    let (sk, vk) = generate_signing_keypair()?;
    save_signing_key(&paths.signing_key_path, &sk)?;
    save_verifying_key(&paths.verifying_key_path, &vk)?;
    Ok((sk, vk))
}

/// Compiles `/etc/dinoforge/sysconfig.toml` + `conf.d/*.toml`, validates bounds/RAM/security,
/// checks anti-rollback monotonicity, signs with SHA-256 + Ed25519, promotes previous `sysconfig.bin`
/// to A/B `sysconfig.lkg`, and atomically emits `sysconfig.bin` + `libsysconfig.so`.
pub fn compile_and_stage(
    paths: &SysConfigPaths,
    opts: &CompileOptions,
) -> Result<CompileResult> {
    let mut merged = load_and_merge_sysconfig(
        &paths.base_toml,
        Some(&paths.conf_d_dir),
        opts.ram_override_bytes,
        opts.release_mode,
    )?;

    let prev_blob = if paths.bin_path.exists() {
        Some(read_blob_file(&paths.bin_path)?)
    } else {
        None
    };

    let diffs = match prev_blob {
        Some(ref prev) => diff_blobs(prev, &merged.blob),
        None => Vec::new(),
    };

    if let Some(gen_override) = opts.generation_override {
        merged.blob.header.generation = gen_override;
    } else if let Some(ref prev) = prev_blob {
        if diffs.is_empty() {
            merged.blob.header.generation = merged.blob.header.generation.max(prev.header.generation);
        } else {
            merged.blob.header.generation = prev.header.generation.saturating_add(1);
        }
    }

    if let Some(ref prev) = prev_blob
        && let Err(e) = merged.blob.validate_upgrade_from(prev)
    {
        bail!("upgrade monotonicity check failed: {e:?}");
    }

    let (sk, vk) = if opts.dry_run && !paths.signing_key_path.exists() {
        generate_signing_keypair()?
    } else {
        resolve_keys(paths, opts.auto_keygen)?
    };

    sign_blob(&mut merged.blob, &sk);
    verify_signed_blob(
        &merged.blob,
        Some(&vk),
        merged.target_ram_bytes,
        opts.release_mode,
    )
    .context("internal self-verification of newly signed SysConfigBlob failed")?;

    let crl_pem_opt = match paths.pki_crl_path {
        Some(ref p) => Some(
            std::fs::read_to_string(p)
                .with_context(|| format!("failed to read CRL PEM {}", p.display()))?,
        ),
        None => None,
    };

    let pki_bundle: Option<SysConfigPkiBundle> = if let Some(ref resp_path) =
        opts.oracle_response_path
    {
        let raw = std::fs::read(resp_path)
            .with_context(|| format!("failed to read oracle response {}", resp_path.display()))?;
        let resp: OracleSignResponse = serde_json::from_slice(&raw)
            .with_context(|| format!("invalid OracleSignResponse JSON {}", resp_path.display()))?;
        Some(bundle_from_oracle_response(
            &merged.blob,
            &resp,
            "sysconfig.bin",
            crl_pem_opt.as_deref(),
        )?)
    } else if let (Some(cert_path), Some(key_path)) =
        (&paths.pki_cert_path, &paths.pki_key_path)
    {
        let cert_chain = std::fs::read_to_string(cert_path)
            .with_context(|| format!("failed to read Tier-1 cert chain {}", cert_path.display()))?;
        let priv_key = std::fs::read(key_path)
            .with_context(|| format!("failed to read Tier-1 private key {}", key_path.display()))?;
        Some(sign_blob_tier1_p384(
            &merged.blob,
            &cert_chain,
            &priv_key,
            crl_pem_opt.as_deref(),
        )?)
    } else if opts.require_tier1_pki && paths.pki_bundle_path.exists() {
        Some(load_pki_bundle_file(&paths.pki_bundle_path)?)
    } else {
        None
    };

    let pki_status = if pki_bundle.is_some() || opts.require_tier1_pki {
        Some(verify_bundle_with_paths(
            &merged.blob,
            pki_bundle.as_ref(),
            paths,
            opts.require_tier1_pki,
        )?)
    } else {
        None
    };

    let pki_json_bytes = match pki_bundle {
        Some(ref b) => Some(serde_json::to_vec(b)?),
        None => None,
    };

    let dso_bytes = if opts.attach_pki || pki_json_bytes.is_some() {
        emit_libsysconfig_so_with_pki(&merged.blob, pki_json_bytes.as_deref(), opts.arch)?
    } else {
        emit_libsysconfig_so(&merged.blob, opts.arch)?
    };

    if opts.dry_run {
        return Ok(CompileResult {
            blob: merged.blob,
            target_ram_bytes: merged.target_ram_bytes,
            diffs,
            dry_run: true,
            dso_size_bytes: dso_bytes.len(),
            lkg_status: None,
            pki_bundle,
            pki_status,
        });
    }

    // Promote prior verified sysconfig.bin to A/B LKG before replacing it
    let mut lkg_status = None;
    if opts.promote_previous_to_lkg && paths.bin_path.exists() {
        // Verify previous blob if verifying key exists before promoting it as LKG
        if let Ok(prev) = read_blob_file(&paths.bin_path)
            && verify_signed_blob(&prev, Some(&vk), merged.target_ram_bytes, opts.release_mode).is_ok()
        {
            lkg_status = Some(promote_to_lkg(&paths.bin_path, &paths.lkg_path)?);
        }
    }

    let bin_bytes = match (opts.attach_pki, &pki_bundle) {
        (true, Some(bundle)) => encode_attached_sysconfig_bin(&merged.blob, bundle)?,
        (true, None) => bail!("--attach-pki requested without Tier-1 PKI certificate/key or oracle response"),
        (false, _) => merged.blob.as_bytes().to_vec(),
    };
    atomic_write_file(&paths.bin_path, &bin_bytes)?;
    atomic_write_file(&paths.dso_path, &dso_bytes)?;
    if let Some(ref bundle) = pki_bundle {
        save_pki_bundle_file(&paths.pki_bundle_path, bundle)?;
    }

    // Seed initial LKG if none existed yet
    if lkg_status.is_none() && !paths.lkg_path.exists() {
        lkg_status = Some(promote_to_lkg(&paths.bin_path, &paths.lkg_path)?);
    }

    Ok(CompileResult {
        blob: merged.blob,
        target_ram_bytes: merged.target_ram_bytes,
        diffs,
        dry_run: false,
        dso_size_bytes: dso_bytes.len(),
        lkg_status,
        pki_bundle,
        pki_status,
    })
}

/// Verifies a [`SysConfigBlob`] and optional [`SysConfigPkiBundle`] using trust anchors in `paths`.
pub fn verify_bundle_with_paths(
    blob: &SysConfigBlob,
    bundle: Option<&SysConfigPkiBundle>,
    paths: &SysConfigPaths,
    enforcing: bool,
) -> Result<SysConfigPkiStatus> {
    let trust = match paths.pki_root_ca_path {
        Some(ref p) => {
            let pem = std::fs::read_to_string(p)
                .with_context(|| format!("failed to read Root CA PEM {}", p.display()))?;
            PkiTrustAnchor::CustomRootPem(pem)
        }
        None => PkiTrustAnchor::PinnedRoot,
    };
    let extra_ca_pem = match paths.pki_tier1_ca_path {
        Some(ref p) => Some(
            std::fs::read_to_string(p)
                .with_context(|| format!("failed to read Tier-1 CA PEM {}", p.display()))?,
        ),
        None => None,
    };
    let extra_crl_pem = match paths.pki_crl_path {
        Some(ref p) => Some(
            std::fs::read_to_string(p)
                .with_context(|| format!("failed to read CRL PEM {}", p.display()))?,
        ),
        None => None,
    };

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let clock = if now_unix > 0 {
        ValidityClock::UnixTime(now_unix)
    } else {
        ValidityClock::MonotonicFloor(1_700_000_000)
    };

    let extra_cas: Vec<&str> = extra_ca_pem.as_deref().into_iter().collect();
    let extra_crls: Vec<&str> = extra_crl_pem.as_deref().into_iter().collect();
    verify_blob_tier1_pki(blob, bundle, &trust, &extra_cas, &extra_crls, clock, enforcing)
}

/// Computes diff between active `sysconfig.bin` (if present) and current merged TOML candidate.
pub fn diff_active_vs_pending(
    paths: &SysConfigPaths,
    ram_override_bytes: Option<u64>,
    release_mode: bool,
) -> Result<Vec<ConfigDiffEntry>> {
    let pending = load_and_merge_sysconfig(
        &paths.base_toml,
        Some(&paths.conf_d_dir),
        ram_override_bytes,
        release_mode,
    )?;
    if !paths.bin_path.exists() {
        return Ok(Vec::new());
    }
    let active = read_blob_file(&paths.bin_path)?;
    Ok(diff_blobs(&active, &pending.blob))
}
