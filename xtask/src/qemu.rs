use anyhow::{Context, Result, bail};
use forge_manifest::{ArchKind, MachineManifest};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use crate::mkfs::ensure_dinofs_disk;
use crate::qmp::perform_qmp_actions;

pub struct RunOptions<'a> {
    pub headless: bool,
    pub timeout_secs: Option<u64>,
    pub ram_mb: Option<u32>,
    pub disk_mb: u64,
    pub fresh_disk: bool,
    pub wait_serial: Option<&'a str>,
    pub screenshot_out: Option<&'a Path>,
    pub qmp_clicks: &'a [(u32, u32)],
    pub rootfs_dir: Option<&'a Path>,
}

struct ChildGuard {
    child: Option<Child>,
    qmp_sock: Option<PathBuf>,
}

impl ChildGuard {
    fn new(child: Child, qmp_sock: Option<PathBuf>) -> Self {
        Self {
            child: Some(child),
            qmp_sock,
        }
    }

    fn terminate_and_reap(&mut self) {
        if let Some(ref mut ch) = self.child {
            match ch.try_wait() {
                Ok(Some(_)) => {}
                _ => {
                    let _ = ch.kill();
                    let _ = ch.wait();
                }
            }
        }
        self.child = None;
        if let Some(ref sock) = self.qmp_sock {
            let _ = fs::remove_file(sock);
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.terminate_and_reap();
    }
}

fn resolve_qemu_bin(arch: ArchKind) -> String {
    if let Ok(env_bin) = std::env::var("QEMU_BIN")
        && !env_bin.trim().is_empty()
    {
        return env_bin;
    }
    let (brew_path, fallback) = match arch {
        ArchKind::X86_64 => ("/opt/homebrew/bin/qemu-system-x86_64", "qemu-system-x86_64"),
        ArchKind::Aarch64 => ("/opt/homebrew/bin/qemu-system-aarch64", "qemu-system-aarch64"),
        ArchKind::Riscv64 => ("/opt/homebrew/bin/qemu-system-riscv64", "qemu-system-riscv64"),
    };
    if Path::new(brew_path).exists() {
        brew_path.to_string()
    } else {
        fallback.to_string()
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

fn build_qemu_command(
    out_dir: &Path,
    manifest: &MachineManifest,
    esp_dir: &Path,
    opts: &RunOptions<'_>,
    qemu_bin: &str,
) -> Result<Command> {
    match manifest.machine.arch {
        ArchKind::X86_64 => {
            let ram_mb = opts.ram_mb.unwrap_or(512);
            if ram_mb == 0 {
                bail!("--ram must be > 0");
            }
            let (ovmf_code, ovmf_vars_template) = find_ovmf_pair()?;
            let ovmf_vars = out_dir.join("ovmf-vars.fd");
            if !ovmf_vars.exists() {
                fs::copy(&ovmf_vars_template, &ovmf_vars)?;
            }
            let disk_img = ensure_dinofs_disk(
                out_dir,
                opts.disk_mb,
                opts.fresh_disk,
                manifest.cpu.cores as u32,
                opts.rootfs_dir,
            )?;
            let nvme_img = out_dir.join("nvme-disk.img");
            if !nvme_img.exists() {
                let mut img = vec![0u8; 2 * 1024 * 1024];
                let sig = b"DINOFORGE_NVME_2.0_OK::PCIe_Gen4";
                img[..sig.len()].copy_from_slice(sig);
                fs::write(&nvme_img, &img)?;
            }

            let mut c = Command::new(qemu_bin);
            c.args([
                "-machine", "q35",
                "-cpu", "max",
                "-smp", &manifest.cpu.cores.to_string(),
                "-m", &format!("{ram_mb}M"),
                "-no-reboot",
                "-drive", &format!("if=pflash,format=raw,readonly=on,file={}", ovmf_code.display()),
                "-drive", &format!("if=pflash,format=raw,file={}", ovmf_vars.display()),
                "-drive", &format!("format=raw,file=fat:rw:{}", esp_dir.display()),
                "-drive", &format!("if=none,id=blk0,format=raw,file={}", disk_img.display()),
                "-device", "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
                "-drive", &format!("if=none,id=nvme0,format=raw,file={}", nvme_img.display()),
                "-device", "nvme,drive=nvme0,serial=DINOFORGE001",
                "-device", "qemu-xhci,id=xhci0",
                "-netdev", "user,id=net0,guestfwd=tcp:10.0.2.100:80-cmd:printf 'HTTP/1.0 200 OK\\r\\n\\r\\nDinoForgeOS Live TCP/HTTP OK!'",
                "-device", "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
                "-netdev", "user,id=net1",
                "-device", "e1000e,netdev=net1",
                "-device", "virtio-keyboard-pci,disable-legacy=on,disable-modern=off",
                "-device", "virtio-tablet-pci,disable-legacy=on,disable-modern=off",
                "-vga", "none",
                "-device", "virtio-gpu-pci,disable-legacy=on,disable-modern=off",
                "-serial", "stdio",
            ]);
            Ok(c)
        }
        ArchKind::Aarch64 => {
            let ram_mb = opts.ram_mb.unwrap_or(1024);
            if ram_mb == 0 {
                bail!("--ram must be > 0");
            }
            let aavmf_code = find_aavmf_code()?;
            let disk_img = ensure_dinofs_disk(
                out_dir,
                opts.disk_mb,
                opts.fresh_disk,
                manifest.cpu.cores as u32,
                opts.rootfs_dir,
            )?;
            let nvme_img = out_dir.join("nvme-disk.img");
            if !nvme_img.exists() {
                let mut img = vec![0u8; 2 * 1024 * 1024];
                let sig = b"DINOFORGE_NVME_2.0_OK::ARM64_PCI";
                img[..sig.len()].copy_from_slice(sig);
                fs::write(&nvme_img, &img)?;
            }
            let mut c = Command::new(qemu_bin);
            if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                c.args(["-accel", "hvf", "-machine", "virt,gic-version=3,highmem=on", "-cpu", "host"]);
            } else {
                c.args(["-machine", "virt,gic-version=3", "-cpu", "cortex-a72"]);
            }
            c.args([
                "-smp", &manifest.cpu.cores.to_string(),
                "-m", &format!("{ram_mb}M"),
                "-no-reboot",
                "-bios", aavmf_code.to_str().unwrap(),
                "-device", "virtio-scsi-pci,id=scsi0",
                "-drive", &format!("if=none,id=esp,format=raw,file=fat:rw:{}", esp_dir.display()),
                "-device", "scsi-hd,drive=esp,bus=scsi0.0",
                "-drive", &format!("if=none,id=blk0,format=raw,file={}", disk_img.display()),
                "-device", "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
                "-drive", &format!("if=none,id=nvme0,format=raw,file={}", nvme_img.display()),
                "-device", "nvme,drive=nvme0,serial=DINOFORGEARM1",
                "-netdev", "user,id=net0,guestfwd=tcp:10.0.2.100:80-cmd:printf 'HTTP/1.0 200 OK\\r\\n\\r\\nDinoForgeOS Live TCP/HTTP OK!'",
                "-device", "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
                "-device", "virtio-keyboard-pci,disable-legacy=on,disable-modern=off",
                "-device", "virtio-tablet-pci,disable-legacy=on,disable-modern=off",
                "-vga", "none",
                "-device", "virtio-gpu-pci,disable-legacy=on,disable-modern=off",
                "-serial", "stdio",
            ]);
            Ok(c)
        }
        ArchKind::Riscv64 => {
            let ram_mb = opts.ram_mb.unwrap_or(512);
            if ram_mb == 0 {
                bail!("--ram must be > 0");
            }
            let kernel_elf = esp_dir.join("EFI/DINOFORGE/KERNEL.ELF");
            let mut c = Command::new(qemu_bin);
            c.args([
                "-machine", "virt",
                "-smp", &manifest.cpu.cores.to_string(),
                "-m", &format!("{ram_mb}M"),
                "-bios", "default",
                "-kernel", kernel_elf.to_str().unwrap(),
                "-serial", "stdio",
            ]);
            Ok(c)
        }
    }
}

pub fn run_qemu(
    repo_root: &Path,
    manifest: &MachineManifest,
    esp_dir: &Path,
    opts: RunOptions<'_>,
) -> Result<()> {
    let out_dir = repo_root.join("target/forge").join(&manifest.machine.id);
    fs::create_dir_all(&out_dir)?;
    let qemu_bin = resolve_qemu_bin(manifest.machine.arch);

    let mut cmd = build_qemu_command(&out_dir, manifest, esp_dir, &opts, &qemu_bin)?;
    if opts.headless {
        cmd.args(["-display", "none"]);
    }

    let need_qmp = opts.screenshot_out.is_some() || !opts.qmp_clicks.is_empty();
    let qmp_sock = if need_qmp {
        let sock = std::env::temp_dir().join(format!("df-qmp-{}.sock", std::process::id()));
        if sock.exists() {
            let _ = fs::remove_file(&sock);
        }
        cmd.args(["-qmp", &format!("unix:{},server=on,wait=off", sock.display())]);
        Some(sock)
    } else {
        None
    };

    if opts.wait_serial.is_some() {
        cmd.stdout(Stdio::piped());
    }

    println!(
        "[xtask] Launching QEMU ({}, bin={}) for '{}'...",
        manifest.machine.arch.as_str(),
        qemu_bin,
        manifest.machine.id
    );

    let need_managed_loop = opts.timeout_secs.is_some() || opts.wait_serial.is_some() || need_qmp;
    if !need_managed_loop {
        let status = cmd.status().context("failed to execute QEMU")?;
        if !status.success() {
            bail!("QEMU exited with status {status}");
        }
        return Ok(());
    }

    let mut child = cmd.spawn().context("failed to spawn QEMU")?;
    let marker_seen = Arc::new(AtomicBool::new(false));
    let reader_handle = opts.wait_serial.map(|marker| {
        let stdout = child.stdout.take().expect("piped stdout");
        let marker_owned = marker.to_string();
        let flag = Arc::clone(&marker_seen);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = Vec::new();
            let mut rolling = String::new();
            let mut out = std::io::stdout();
            loop {
                line.clear();
                match reader.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let _ = out.write_all(&line);
                        let _ = out.flush();
                        rolling.push_str(&String::from_utf8_lossy(&line));
                        if rolling.contains(&marker_owned) {
                            flag.store(true, Ordering::Release);
                        }
                        if rolling.len() > 8192 {
                            let keep = rolling.len().saturating_sub(4096);
                            rolling.drain(..keep);
                        }
                    }
                }
            }
        })
    });

    let mut guard = ChildGuard::new(child, qmp_sock.clone());
    let deadline = opts
        .timeout_secs
        .map(|s| Instant::now() + Duration::from_secs(s));

    let res = (|| -> Result<()> {
        if opts.wait_serial.is_some() {
            loop {
                if marker_seen.load(Ordering::Acquire) {
                    break;
                }
                if let Some(ref mut ch) = guard.child
                    && let Some(status) = ch.try_wait()?
                {
                    bail!("QEMU exited ({status}) before serial marker appeared");
                }
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    bail!(
                        "timed out after {}s waiting for serial marker '{}'",
                        opts.timeout_secs.unwrap_or(0),
                        opts.wait_serial.unwrap_or("")
                    );
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            perform_qmp_actions(qmp_sock.as_deref(), opts.qmp_clicks, opts.screenshot_out)?;
            return Ok(());
        }

        loop {
            if let Some(ref mut ch) = guard.child
                && let Some(status) = ch.try_wait()?
            {
                if !status.success() {
                    bail!("QEMU exited early with status {status}");
                }
                return Ok(());
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                perform_qmp_actions(qmp_sock.as_deref(), opts.qmp_clicks, opts.screenshot_out)?;
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    })();

    guard.terminate_and_reap();
    if let Some(h) = reader_handle {
        let _ = h.join();
    }
    res
}
