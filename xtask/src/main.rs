use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use forge_manifest::MachineManifest;
use std::path::{Path, PathBuf};

use xtask::build::cmd_build;
use xtask::hygiene::run_hygiene_cli;
use xtask::kernel_sig::{attach_kernel_signature_cli, verify_signed_kernel_cli};
use xtask::mkfs::cmd_mkfs;
use xtask::pki::{generate_secure_boot_bundle, is_strict_pki_profile, stage_pki_and_ca_bundle};
use xtask::probe::{cmd_probe, resolve_profile};
use xtask::qemu::{RunOptions, run_qemu};
use xtask::qmp::parse_xy;

#[derive(Parser)]
#[command(name = "xtask", about = "DinoForgeOS build, PKI, QEMU runner, and CI hygiene CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Auto-probe host hardware and write/reuse a cached hardware descriptor TOML
    Probe {
        #[arg(long, default_value = "target/forge/host-machine.toml")]
        cache: PathBuf,
        #[arg(long)]
        refresh: bool,
        #[arg(long)]
        print: bool,
    },
    /// Generate machine_cfg and build UEFI stub + specialized kernel for a profile
    Build {
        #[arg(long, default_value = "qemu-x86_64")]
        profile: String,
    },
    /// Format and pack a sparse DinoFS disk image offline (`mkfs.dinofs`)
    Mkfs {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 512)]
        disk_mb: u64,
        #[arg(long)]
        rootfs: Option<PathBuf>,
        #[arg(long, default_value_t = 4)]
        alloc_groups: u32,
    },
    /// Attach or verify a Tier-0 `.dinoforge.sig` envelope on a kernel ELF64 or ARM64/Switch Image
    SignKernel {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        detached_out: Option<PathBuf>,
        #[arg(long)]
        sig: Option<PathBuf>,
        #[arg(long)]
        oracle_json: Option<PathBuf>,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        chain: Option<PathBuf>,
        #[arg(long)]
        root_ca: Option<PathBuf>,
        #[arg(long)]
        verify_only: bool,
    },
    /// Generate UEFI Secure Boot enrollment bundle (`PK.esl`, `KEK.esl`, `db.esl`, `.cer`) from public certs
    SecureBootBundle {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        root_ca: Option<PathBuf>,
        #[arg(long)]
        tier0_ca: Option<PathBuf>,
    },
    /// Audit AGENTS.md hygiene invariants (thin lib.rs, <=400L src, no inline tests, zero dyn/target_arch/secrets)
    AuditHygiene {
        /// Fail on any violation including >400L src/ monoliths (default behavior unless --summary)
        #[arg(long)]
        strict: bool,
        /// Print grouped per-rule summary counts (still exits non-zero on hard violations)
        #[arg(long)]
        summary: bool,
    },
    /// Build and boot DinoForgeOS in QEMU with EDK2 UEFI firmware
    Run {
        #[arg(long, default_value = "qemu-x86_64")]
        profile: String,
        #[arg(long)]
        headless: bool,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long)]
        ram: Option<u32>,
        #[arg(long, default_value_t = 512)]
        disk_mb: u64,
        #[arg(long)]
        fresh_disk: bool,
        #[arg(long)]
        wait_serial: Option<String>,
        #[arg(long)]
        screenshot_out: Option<PathBuf>,
        #[arg(long = "qmp-click", value_name = "X,Y")]
        qmp_clicks: Vec<String>,
    },
}

fn resolve_rel(repo_root: &Path, p: PathBuf) -> PathBuf {
    if p.is_relative() {
        repo_root.join(p)
    } else {
        p
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("xtask must live inside repo root")?
        .to_path_buf();

    match cli.command {
        Commands::Probe { cache, refresh, print } => cmd_probe(&repo_root, cache, refresh, print)?,
        Commands::Build { profile } => cmd_build(&repo_root, &profile)?,
        Commands::Mkfs { out, disk_mb, rootfs, alloc_groups } => {
            cmd_mkfs(&repo_root, out, disk_mb, rootfs, alloc_groups)?;
        }
        Commands::SignKernel {
            input,
            out,
            detached_out,
            sig,
            oracle_json,
            cert,
            chain,
            root_ca,
            verify_only,
        } => {
            let input_abs = resolve_rel(&repo_root, input);
            let out_abs = out.map(|p| resolve_rel(&repo_root, p));
            let detached_abs = detached_out.map(|p| resolve_rel(&repo_root, p));
            let sig_abs = sig.map(|p| resolve_rel(&repo_root, p));
            let oracle_abs = oracle_json.map(|p| resolve_rel(&repo_root, p));
            let cert_abs = resolve_rel(
                &repo_root,
                cert.unwrap_or_else(|| PathBuf::from("config/certs/dinoforge-tier0-kernel-ca.crt")),
            );
            let chain_abs = resolve_rel(
                &repo_root,
                chain.unwrap_or_else(|| PathBuf::from("config/certs/dinoforge-root-ca.crt")),
            );
            let root_ca_abs = resolve_rel(
                &repo_root,
                root_ca.unwrap_or_else(|| PathBuf::from("config/certs/dinoforge-root-ca.crt")),
            );
            if verify_only {
                verify_signed_kernel_cli(&input_abs, detached_abs.as_deref(), &root_ca_abs)?;
                println!("[xtask] Verified Tier-0 .dinoforge.sig for {}", input_abs.display());
            } else {
                attach_kernel_signature_cli(
                    &input_abs,
                    out_abs.as_deref(),
                    detached_abs.as_deref(),
                    sig_abs.as_deref(),
                    oracle_abs.as_deref(),
                    &cert_abs,
                    Some(&chain_abs),
                    &root_ca_abs,
                )?;
                println!("[xtask] Attached & verified Tier-0 .dinoforge.sig for {}", input_abs.display());
            }
        }
        Commands::SecureBootBundle { out, root_ca, tier0_ca } => {
            let out_abs = resolve_rel(&repo_root, out);
            let root_abs = resolve_rel(
                &repo_root,
                root_ca.unwrap_or_else(|| PathBuf::from("config/certs/dinoforge-root-ca.crt")),
            );
            let tier0_abs = resolve_rel(
                &repo_root,
                tier0_ca.unwrap_or_else(|| PathBuf::from("config/certs/dinoforge-tier0-kernel-ca.crt")),
            );
            generate_secure_boot_bundle(&out_abs, &root_abs, &tier0_abs)?;
            println!(
                "[xtask] Generated public UEFI Secure Boot bundle (PK.esl, KEK.esl, db.esl) in {}",
                out_abs.display()
            );
        }
        Commands::AuditHygiene { strict, summary } => {
            run_hygiene_cli(&repo_root, strict, summary)?;
        }
        Commands::Run {
            profile,
            headless,
            timeout,
            ram,
            disk_mb,
            fresh_disk,
            wait_serial,
            screenshot_out,
            qmp_clicks,
        } => {
            let parsed_clicks = qmp_clicks.iter().map(|s| parse_xy(s)).collect::<Result<Vec<_>>>()?;
            let screenshot_abs = screenshot_out.map(|p| resolve_rel(&repo_root, p));
            let profile_path = resolve_profile(&repo_root, &profile);
            let manifest = MachineManifest::load(&profile_path)?;
            let artifacts = forge_builder::build_profile(&repo_root, &profile_path)?;
            let strict_pki = is_strict_pki_profile(&manifest);
            let pki_report =
                stage_pki_and_ca_bundle(&repo_root, &artifacts.rootfs_dir, strict_pki)?;
            println!(
                "[xtask] Staged PKI ({} tier certs, {} CA bundles) into {}",
                pki_report.pki_certs_staged,
                pki_report.ca_bundles_staged,
                artifacts.rootfs_dir.display()
            );
            run_qemu(
                &repo_root,
                &manifest,
                &artifacts.esp_dir,
                RunOptions {
                    headless,
                    timeout_secs: timeout,
                    ram_mb: ram,
                    disk_mb,
                    fresh_disk,
                    wait_serial: wait_serial.as_deref(),
                    screenshot_out: screenshot_abs.as_deref(),
                    qmp_clicks: &parsed_clicks,
                    rootfs_dir: Some(&artifacts.rootfs_dir),
                },
            )?;
        }
    }
    Ok(())
}
