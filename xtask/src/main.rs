use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use forge_manifest::{ArchKind, MachineManifest};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "xtask", about = "DinoForgeOS build and QEMU runner")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Auto-probe host hardware and write/reuse a cached hardware descriptor TOML
    Probe {
        /// Path to the cached hardware descriptor TOML file
        #[arg(long, default_value = "target/forge/host-machine.toml")]
        cache: PathBuf,
        /// Force a fresh hardware probe, overwriting any existing cache file
        #[arg(long)]
        refresh: bool,
        /// Print the generated/cached TOML manifest to stdout
        #[arg(long)]
        print: bool,
    },
    /// Generate machine_cfg and build UEFI stub + specialized kernel for a profile
    Build {
        #[arg(long, default_value = "qemu-x86_64")]
        profile: String,
    },
    /// Build and boot DinoForgeOS in QEMU with EDK2 UEFI firmware
    Run {
        #[arg(long, default_value = "qemu-x86_64")]
        profile: String,
        /// Disable graphical window and route serial directly to stdio
        #[arg(long)]
        headless: bool,
        /// Optional timeout in seconds (useful for automated boot checks)
        #[arg(long)]
        timeout: Option<u64>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("xtask must live inside repo root")?
        .to_path_buf();

    match cli.command {
        Commands::Probe {
            cache,
            refresh,
            print,
        } => {
            let cache_path = if cache.is_relative() {
                repo_root.join(&cache)
            } else {
                cache
            };
            let hit_cache = !refresh && cache_path.exists();
            let manifest = forge_probe::probe_or_load_cached_manifest(&cache_path, refresh)?;
            println!(
                "[xtask] {} hardware descriptor at {}",
                if hit_cache {
                    "Loaded cached"
                } else {
                    "Probed & cached"
                },
                cache_path.display()
            );
            println!(
                "[xtask] Machine '{}' ({}, target_cpu={}, cores={}, page_size={}, irq={}, iommu={})",
                manifest.machine.id,
                manifest.machine.arch.as_str(),
                manifest.machine.target_cpu,
                manifest.cpu.cores,
                manifest.cpu.page_size,
                manifest.cpu.irq_chip,
                manifest.cpu.iommu
            );
            println!(
                "[xtask] Detected {} fixed drivers (fingerprint={})",
                manifest.drivers.fixed.len(),
                manifest.machine.fingerprint_blake3
            );
            for drv in &manifest.drivers.fixed {
                println!(
                    "  - {:12} driver={:16} bus={:8} base={:?} irq={:?} bdf={:?}",
                    drv.name,
                    drv.driver,
                    drv.bus,
                    drv.base.map(|b| format!("0x{b:x}")),
                    drv.irq,
                    drv.effective_bdf(),
                );
            }
            if print {
                let raw = fs::read_to_string(&cache_path)?;
                println!("\n{raw}");
            }
        }
        Commands::Build { profile } => {
            let profile_path = resolve_profile(&repo_root, &profile);
            forge_builder::build_profile(&repo_root, &profile_path)?;
        }
        Commands::Run {
            profile,
            headless,
            timeout,
        } => {
            let profile_path = resolve_profile(&repo_root, &profile);
            let manifest = MachineManifest::load(&profile_path)?;
            let artifacts = forge_builder::build_profile(&repo_root, &profile_path)?;
            run_qemu(&repo_root, &manifest, &artifacts.esp_dir, headless, timeout)?;
        }
    }
    Ok(())
}

fn resolve_profile(repo_root: &Path, profile: &str) -> PathBuf {
    let p = Path::new(profile);
    if p.exists() {
        p.to_path_buf()
    } else if repo_root.join(p).exists() {
        repo_root.join(p)
    } else {
        let sub_path = repo_root
            .join("dinoforge/forge/profiles")
            .join(format!("{profile}.toml"));
        if sub_path.exists() {
            sub_path
        } else {
            repo_root.join("forge/profiles").join(format!("{profile}.toml"))
        }
    }
}

fn find_ovmf_pair() -> Result<(PathBuf, PathBuf)> {
    let candidates = [
        (
            "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
            "/opt/homebrew/share/qemu/edk2-i386-vars.fd",
        ),
        (
            "/usr/local/share/qemu/edk2-x86_64-code.fd",
            "/usr/local/share/qemu/edk2-i386-vars.fd",
        ),
        (
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/OVMF/OVMF_VARS.fd",
        ),
        (
            "/usr/share/edk2/ovmf/OVMF_CODE.fd",
            "/usr/share/edk2/ovmf/OVMF_VARS.fd",
        ),
    ];
    for (code, vars) in candidates {
        let code_p = PathBuf::from(code);
        let vars_p = PathBuf::from(vars);
        if code_p.exists() && vars_p.exists() {
            return Ok((code_p, vars_p));
        }
    }
    bail!("could not locate OVMF/EDK2 x86_64 firmware files")
}

fn find_aavmf_code() -> Result<PathBuf> {
    let candidates = [
        "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
        "/usr/local/share/qemu/edk2-aarch64-code.fd",
        "/usr/share/AAVMF/AAVMF_CODE.fd",
        "/usr/share/edk2/aarch64/QEMU_EFI.fd",
    ];
    for code in candidates {
        let p = PathBuf::from(code);
        if p.exists() {
            return Ok(p);
        }
    }
    bail!("could not locate AAVMF/EDK2 aarch64 firmware file")
}

fn run_qemu(
    repo_root: &Path,
    manifest: &MachineManifest,
    esp_dir: &Path,
    headless: bool,
    timeout_secs: Option<u64>,
) -> Result<()> {
    let mut cmd = match manifest.machine.arch {
        ArchKind::X86_64 => {
            let (ovmf_code, ovmf_vars_template) = find_ovmf_pair()?;
            let ovmf_vars = repo_root
                .join("target/forge")
                .join(&manifest.machine.id)
                .join("ovmf-vars.fd");
            if !ovmf_vars.exists() {
                fs::copy(&ovmf_vars_template, &ovmf_vars)?;
            }

            let disk_img = repo_root
                .join("target/forge")
                .join(&manifest.machine.id)
                .join("v1-disk.img");
            let need_new_disk = !disk_img.exists()
                || fs::metadata(&disk_img).map(|m| m.len()).unwrap_or(0) < 32 * 1024 * 1024;
            if need_new_disk {
                let mut img = vec![0u8; 32 * 1024 * 1024];
                let sig = b"DINOFS_V1_TEST::DinoForgeOS_Block0";
                img[..sig.len()].copy_from_slice(sig);
                fs::write(&disk_img, &img)?;
            }

            let nvme_img = repo_root
                .join("target/forge")
                .join(&manifest.machine.id)
                .join("nvme-disk.img");
            if !nvme_img.exists() {
                let mut img = vec![0u8; 2 * 1024 * 1024];
                let sig = b"DINOFORGE_NVME_2.0_OK::PCIe_Gen4";
                img[..sig.len()].copy_from_slice(sig);
                fs::write(&nvme_img, &img)?;
            }

            let mut c = Command::new("qemu-system-x86_64");
            c.args([
                "-machine",
                "q35",
                "-cpu",
                "max",
                "-smp",
                &manifest.cpu.cores.to_string(),
                "-m",
                "512M",
                "-no-reboot",
                "-drive",
                &format!(
                    "if=pflash,format=raw,readonly=on,file={}",
                    ovmf_code.display()
                ),
                "-drive",
                &format!("if=pflash,format=raw,file={}", ovmf_vars.display()),
                "-drive",
                &format!("format=raw,file=fat:rw:{}", esp_dir.display()),
                "-drive",
                &format!("if=none,id=blk0,format=raw,file={}", disk_img.display()),
                "-device",
                "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
                "-drive",
                &format!("if=none,id=nvme0,format=raw,file={}", nvme_img.display()),
                "-device",
                "nvme,drive=nvme0,serial=DINOFORGE001",
                "-device",
                "qemu-xhci,id=xhci0",
                "-netdev",
                "user,id=net0,guestfwd=tcp:10.0.2.100:80-cmd:printf 'HTTP/1.0 200 OK\\r\\n\\r\\nDinoForgeOS Live TCP/HTTP OK!'",
                "-device",
                "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
                "-netdev",
                "user,id=net1",
                "-device",
                "e1000e,netdev=net1",
                "-device",
                "virtio-keyboard-pci,disable-legacy=on,disable-modern=off",
                "-device",
                "virtio-tablet-pci,disable-legacy=on,disable-modern=off",
                "-vga",
                "none",
                "-device",
                "virtio-gpu-pci,disable-legacy=on,disable-modern=off",
                "-serial",
                "stdio",
            ]);
            c
        }
        ArchKind::Aarch64 => {
            let aavmf_code = find_aavmf_code()?;
            let qemu_bin = if Path::new("/opt/homebrew/bin/qemu-system-aarch64").exists() {
                "/opt/homebrew/bin/qemu-system-aarch64"
            } else {
                "qemu-system-aarch64"
            };
            let disk_img = repo_root
                .join("target/forge")
                .join(&manifest.machine.id)
                .join("v1-disk.img");
            let need_new_disk = !disk_img.exists()
                || fs::metadata(&disk_img).map(|m| m.len()).unwrap_or(0) < 32 * 1024 * 1024;
            if need_new_disk {
                let mut img = vec![0u8; 32 * 1024 * 1024];
                let sig = b"DINOFS_V1_TEST::DinoForgeOS_ARM64";
                img[..sig.len()].copy_from_slice(sig);
                fs::write(&disk_img, &img)?;
            }
            let nvme_img = repo_root
                .join("target/forge")
                .join(&manifest.machine.id)
                .join("nvme-disk.img");
            if !nvme_img.exists() {
                let mut img = vec![0u8; 2 * 1024 * 1024];
                let sig = b"DINOFORGE_NVME_2.0_OK::ARM64_PCI";
                img[..sig.len()].copy_from_slice(sig);
                fs::write(&nvme_img, &img)?;
            }
            let mut c = Command::new(qemu_bin);
            if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                // Native Apple Silicon Hypervisor.framework acceleration (~50x faster than TCG!)
                c.args([
                    "-accel",
                    "hvf",
                    "-machine",
                    "virt,gic-version=3,highmem=on",
                    "-cpu",
                    "host",
                ]);
            } else {
                c.args(["-machine", "virt,gic-version=3", "-cpu", "cortex-a72"]);
            }
            c.args([
                "-smp",
                &manifest.cpu.cores.to_string(),
                "-m",
                "1024M",
                "-no-reboot",
                "-bios",
                aavmf_code.to_str().unwrap(),
                // Mount FAT ESP over virtio-scsi so virtio-blk-pci is exclusively the DinoFS disk
                "-device",
                "virtio-scsi-pci,id=scsi0",
                "-drive",
                &format!("if=none,id=esp,format=raw,file=fat:rw:{}", esp_dir.display()),
                "-device",
                "scsi-hd,drive=esp,bus=scsi0.0",
                "-drive",
                &format!("if=none,id=blk0,format=raw,file={}", disk_img.display()),
                "-device",
                "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
                "-drive",
                &format!("if=none,id=nvme0,format=raw,file={}", nvme_img.display()),
                "-device",
                "nvme,drive=nvme0,serial=DINOFORGEARM1",
                "-netdev",
                "user,id=net0,guestfwd=tcp:10.0.2.100:80-cmd:printf 'HTTP/1.0 200 OK\\r\\n\\r\\nDinoForgeOS Live TCP/HTTP OK!'",
                "-device",
                "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
                "-device",
                "virtio-keyboard-pci,disable-legacy=on,disable-modern=off",
                "-device",
                "virtio-tablet-pci,disable-legacy=on,disable-modern=off",
                "-vga",
                "none",
                "-device",
                "virtio-gpu-pci,disable-legacy=on,disable-modern=off",
                "-serial",
                "stdio",
            ]);
            c
        }
        ArchKind::Riscv64 => {
            let qemu_bin = if Path::new("/opt/homebrew/bin/qemu-system-riscv64").exists() {
                "/opt/homebrew/bin/qemu-system-riscv64"
            } else {
                "qemu-system-riscv64"
            };
            let kernel_elf = esp_dir.join("EFI/DINOFORGE/KERNEL.ELF");
            let mut c = Command::new(qemu_bin);
            c.args([
                "-machine",
                "virt",
                "-smp",
                &manifest.cpu.cores.to_string(),
                "-m",
                "512M",
                "-bios",
                "default",
                "-kernel",
                kernel_elf.to_str().unwrap(),
                "-serial",
                "stdio",
            ]);
            c
        }
    };

    if headless {
        cmd.args(["-display", "none"]);
    }

    println!(
        "[xtask] Launching QEMU ({}) for '{}'...",
        manifest.machine.arch.as_str(),
        manifest.machine.id
    );
    if let Some(secs) = timeout_secs {
        let mut child = cmd.spawn().context("failed to spawn QEMU")?;
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    bail!("QEMU exited early with status {status}");
                }
                return Ok(());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    } else {
        let status = cmd.status().context("failed to execute QEMU")?;
        if !status.success() {
            bail!("QEMU exited with status {status}");
        }
        Ok(())
    }
}
