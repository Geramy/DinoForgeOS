use anyhow::{Result, bail};
use forge_builder::{DinoFsImageConfig, format_and_pack_dinofs_image};
use std::fs;
use std::path::{Path, PathBuf};

pub fn cmd_mkfs(
    repo_root: &Path,
    out: PathBuf,
    disk_mb: u64,
    rootfs: Option<PathBuf>,
    alloc_groups: u32,
) -> Result<()> {
    let out_path = if out.is_relative() {
        repo_root.join(&out)
    } else {
        out
    };
    let rootfs_abs = rootfs.map(|p| {
        if p.is_relative() {
            repo_root.join(p)
        } else {
            p
        }
    });
    let summary = format_and_pack_dinofs_image(
        &out_path,
        rootfs_abs.as_deref(),
        DinoFsImageConfig {
            disk_mb,
            alloc_groups,
        },
    )?;
    println!(
        "[xtask] Formatted DinoFS sparse disk {} ({} MiB, {} blocks, {} dirs, {} files packed)",
        summary.image_path.display(),
        summary.disk_bytes / (1024 * 1024),
        summary.total_blocks,
        summary.dirs_written,
        summary.files_written
    );
    Ok(())
}

pub fn ensure_dinofs_disk(
    out_dir: &Path,
    disk_mb: u64,
    fresh_disk: bool,
    alloc_groups: u32,
    rootfs_dir: Option<&Path>,
) -> Result<PathBuf> {
    if disk_mb < 32 {
        bail!("--disk-mb must be >= 32 (got {disk_mb})");
    }
    let disk_img = out_dir.join("v1-disk.img");
    let min_bytes = disk_mb * 1024 * 1024;
    let cur_len = fs::metadata(&disk_img).map(|m| m.len()).unwrap_or(0);
    if fresh_disk || !disk_img.exists() || cur_len < min_bytes {
        let sum = format_and_pack_dinofs_image(
            &disk_img,
            rootfs_dir,
            DinoFsImageConfig {
                disk_mb,
                alloc_groups,
            },
        )?;
        println!(
            "[xtask] Formatted DinoFS sparse disk {} ({} MiB, {} files packed)",
            sum.image_path.display(),
            disk_mb,
            sum.files_written
        );
    }
    Ok(disk_img)
}
