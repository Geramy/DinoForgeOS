mod tune;

use anyhow::{Context, Result, bail};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use crate::atomic_lkg::{read_blob_and_pki_file, read_blob_file};
use crate::elf_dso::ElfTargetArch;
use crate::pipeline::{
    CompileOptions, SysConfigPaths, compile_and_stage, resolve_keys, verify_bundle_with_paths,
};
use crate::pki_tier1::{
    SysConfigPkiStatus, build_oracle_sign_request, load_pki_bundle_file,
};
use crate::signing::{load_verifying_key, verify_signed_blob};
use crate::watch::{WatchConfig, WatchEvent, watch_and_compile};

pub use tune::run_dinoctl_args;

#[derive(Debug, Clone)]
pub(crate) struct CommonFlags {
    pub(crate) root_dir: Option<PathBuf>,
    pub(crate) paths: SysConfigPaths,
    pub(crate) ram_override_bytes: Option<u64>,
    pub(crate) arch: ElfTargetArch,
    pub(crate) release_mode: bool,
    pub(crate) dry_run: bool,
    pub(crate) attach_pki: bool,
    pub(crate) require_tier1_pki: bool,
    pub(crate) oracle_response_path: Option<PathBuf>,
}

impl Default for CommonFlags {
    fn default() -> Self {
        Self {
            root_dir: None,
            paths: SysConfigPaths::system_defaults(),
            ram_override_bytes: None,
            arch: ElfTargetArch::host_default(),
            release_mode: true,
            dry_run: false,
            attach_pki: false,
            require_tier1_pki: false,
            oracle_response_path: None,
        }
    }
}

pub(crate) fn take_arg(args: &[String], i: &mut usize, flag: &str) -> Result<String> {
    if *i + 1 >= args.len() {
        bail!("missing value for {flag}");
    }
    *i += 1;
    Ok(args[*i].clone())
}

pub(crate) fn parse_common_flag(
    args: &[String],
    i: &mut usize,
    common: &mut CommonFlags,
) -> Result<bool> {
    match args[*i].as_str() {
        "--root" => {
            let r = PathBuf::from(take_arg(args, i, "--root")?);
            common.paths = SysConfigPaths::under_root(&r);
            common.root_dir = Some(r);
            Ok(true)
        }
        "--config" => {
            common.paths.base_toml = PathBuf::from(take_arg(args, i, "--config")?);
            Ok(true)
        }
        "--conf-d" => {
            common.paths.conf_d_dir = PathBuf::from(take_arg(args, i, "--conf-d")?);
            Ok(true)
        }
        "--out-bin" => {
            common.paths.bin_path = PathBuf::from(take_arg(args, i, "--out-bin")?);
            Ok(true)
        }
        "--out-dso" => {
            common.paths.dso_path = PathBuf::from(take_arg(args, i, "--out-dso")?);
            Ok(true)
        }
        "--lkg" => {
            common.paths.lkg_path = PathBuf::from(take_arg(args, i, "--lkg")?);
            Ok(true)
        }
        "--key" => {
            common.paths.signing_key_path = PathBuf::from(take_arg(args, i, "--key")?);
            Ok(true)
        }
        "--pub" => {
            common.paths.verifying_key_path = PathBuf::from(take_arg(args, i, "--pub")?);
            Ok(true)
        }
        "--ram-bytes" => {
            let raw = take_arg(args, i, "--ram-bytes")?;
            common.ram_override_bytes = Some(raw.parse::<u64>().context("invalid --ram-bytes")?);
            Ok(true)
        }
        "--arch" => {
            let a = take_arg(args, i, "--arch")?;
            common.arch = ElfTargetArch::from_name(&a)?;
            Ok(true)
        }
        "--dry-run" => {
            common.dry_run = true;
            Ok(true)
        }
        "--dev-allow-unsigned" => {
            common.release_mode = false;
            Ok(true)
        }
        "--pki-bundle" => {
            common.paths.pki_bundle_path = PathBuf::from(take_arg(args, i, "--pki-bundle")?);
            Ok(true)
        }
        "--pki-cert" => {
            common.paths.pki_cert_path = Some(PathBuf::from(take_arg(args, i, "--pki-cert")?));
            Ok(true)
        }
        "--pki-key" => {
            common.paths.pki_key_path = Some(PathBuf::from(take_arg(args, i, "--pki-key")?));
            Ok(true)
        }
        "--pki-root-ca" => {
            common.paths.pki_root_ca_path = Some(PathBuf::from(take_arg(args, i, "--pki-root-ca")?));
            Ok(true)
        }
        "--pki-tier1-ca" => {
            common.paths.pki_tier1_ca_path =
                Some(PathBuf::from(take_arg(args, i, "--pki-tier1-ca")?));
            Ok(true)
        }
        "--pki-crl" => {
            common.paths.pki_crl_path = Some(PathBuf::from(take_arg(args, i, "--pki-crl")?));
            Ok(true)
        }
        "--oracle-response" => {
            common.oracle_response_path =
                Some(PathBuf::from(take_arg(args, i, "--oracle-response")?));
            Ok(true)
        }
        "--attach-pki" => {
            common.attach_pki = true;
            Ok(true)
        }
        "--require-tier1-pki" => {
            common.require_tier1_pki = true;
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub fn run_dinocfgc_args(args: &[String]) -> Result<String> {
    let mut common = CommonFlags::default();
    let mut watch = false;
    let mut verify = false;
    let mut keygen = false;
    let mut emit_oracle_req = false;
    let mut oracle_tag = "dev".to_string();
    let mut oracle_repo = "Geramy/DinoForgeOS".to_string();
    let mut oracle_run_id = "local-1".to_string();

    let mut i = 1usize;
    while i < args.len() {
        if parse_common_flag(args, &mut i, &mut common)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--watch" => watch = true,
            "--verify" => verify = true,
            "--keygen" => keygen = true,
            "--emit-oracle-request" => emit_oracle_req = true,
            "--tag" => oracle_tag = take_arg(args, &mut i, "--tag")?,
            "--repo" => oracle_repo = take_arg(args, &mut i, "--repo")?,
            "--run-id" => oracle_run_id = take_arg(args, &mut i, "--run-id")?,
            "-h" | "--help" => {
                return Ok(
                    "Usage: dinocfgc [--root <dir>] [--config <toml>] [--conf-d <dir>] \
                     [--out-bin <bin>] [--out-dso <so>] [--lkg <lkg>] [--key <sk>] [--pub <vk>] \
                     [--pki-bundle <json>] [--pki-cert <pem>] [--pki-key <pem>] [--pki-root-ca <pem>] \
                     [--pki-tier1-ca <pem>] [--pki-crl <pem>] [--oracle-response <json>] [--attach-pki] [--require-tier1-pki] \
                     [--arch aarch64|x86_64|riscv64] [--ram-bytes <N>] [--dry-run] [--watch] [--verify] [--keygen] [--emit-oracle-request]\n"
                        .to_string(),
                );
            }
            other => bail!("unknown dinocfgc flag '{other}'"),
        }
        i += 1;
    }

    if emit_oracle_req {
        let blob = read_blob_file(&common.paths.bin_path)?;
        let req = build_oracle_sign_request(&blob, &oracle_tag, &oracle_repo, &oracle_run_id, "sysconfig.bin");
        return Ok(format!("{}\n", serde_json::to_string_pretty(&req)?));
    }

    if keygen {
        let (_, vk) = resolve_keys(&common.paths, true)?;
        return Ok(format!(
            "generated Ed25519 keypair: sk={} vk={} ({})\n",
            common.paths.signing_key_path.display(),
            common.paths.verifying_key_path.display(),
            hex_prefix(&vk.to_bytes())
        ));
    }

    if verify {
        let (blob, attached_pki) = read_blob_and_pki_file(&common.paths.bin_path)?;
        let vk = if common.paths.verifying_key_path.exists() {
            Some(load_verifying_key(&common.paths.verifying_key_path)?)
        } else {
            None
        };
        let ram = common
            .ram_override_bytes
            .unwrap_or_else(|| blob.header.min_ram_bytes.max(512 * 1024 * 1024));
        verify_signed_blob(&blob, vk.as_ref(), ram, common.release_mode)?;

        let pki_bundle = match attached_pki {
            Some(b) => Some(b),
            None if common.paths.pki_bundle_path.exists() => Some(load_pki_bundle_file(&common.paths.pki_bundle_path)?),
            None => None,
        };
        let pki_note = if pki_bundle.is_some() || common.require_tier1_pki {
            match verify_bundle_with_paths(
                &blob,
                pki_bundle.as_ref(),
                &common.paths,
                common.require_tier1_pki || pki_bundle.is_some(),
            )? {
                SysConfigPkiStatus::Verified { tier, subject_cn, serial_hex, .. } => format!(
                    " pki=Verified(tier={:?}, cn={}, serial={})",
                    tier,
                    subject_cn.as_deref().unwrap_or("<none>"),
                    serial_hex
                ),
                SysConfigPkiStatus::UnlockedDev { reason } => format!(" pki=UnlockedDev({reason})"),
            }
        } else {
            String::new()
        };

        return Ok(format!(
            "verified {} (gen={}, estimated_ram={} B{})\n",
            common.paths.bin_path.display(),
            blob.header.generation,
            blob.header.estimated_ram_bytes,
            pki_note
        ));
    }

    let opts = CompileOptions {
        ram_override_bytes: common.ram_override_bytes,
        release_mode: common.release_mode,
        dry_run: common.dry_run,
        arch: common.arch,
        auto_keygen: true,
        generation_override: None,
        promote_previous_to_lkg: true,
        attach_pki: common.attach_pki,
        require_tier1_pki: common.require_tier1_pki,
        oracle_response_path: common.oracle_response_path.clone(),
    };

    let res = compile_and_stage(&common.paths, &opts)?;
    let mut out = format!(
        "dinocfgc: {} gen={} estimated_ram={}B dso={}B\n",
        if res.dry_run { "dry-run OK" } else { "compiled & staged" },
        res.blob.header.generation,
        res.blob.header.estimated_ram_bytes,
        res.dso_size_bytes
    );

    if watch && !common.dry_run {
        let stop = AtomicBool::new(false);
        let cfg = WatchConfig::default();
        watch_and_compile(&common.paths, &opts, &cfg, &stop, |ev| match ev {
            WatchEvent::Compiled(r) => {
                eprintln!("[dinocfgc watch] recompiled gen={} ({} changes)", r.blob.header.generation, r.diffs.len());
            }
            WatchEvent::CompileFailed(err) => {
                eprintln!("[dinocfgc watch] rejected save: {err}");
            }
        })?;
        writeln!(out, "watch loop exited")?;
    }

    Ok(out)
}

fn hex_prefix(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes.iter().take(8) {
        let _ = write!(s, "{b:02x}");
    }
    s
}
