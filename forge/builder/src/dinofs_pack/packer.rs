//! DinoFS v4 offline image formatter, directory tree walker, and `BINFS.PACK` serializer.

use super::aead::compute_file_aead_tag;
use super::format::{
    BLOCK_SIZE, DINOFS_MAGIC, DINOFS_VERSION, DinoExtentRaw, DinoFsImageConfig, DinoInodeRaw,
    DinoSnapshotRaw, DinoSuperblockRaw, FIRST_DATA_BLOCK, INODE_DIR, INODE_FILE,
    INODES_PER_BLOCK, INLINE_INODES, MAX_EXTENTS, MAX_INODES, MAX_NAME_LEN, MAX_SNAPSHOTS,
    META_SLOT_A_BLOCK, PackedImageSummary, SUPERBLOCK_A_LBA, SUPERBLOCK_B_LBA,
    infer_protection_class, normalize_dinofs_path,
};
use super::superblock::{crc32c, superblock_checksum};
use anyhow::{Context, Result, bail};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

enum StagedNode {
    Dir { dino_path: String },
    File { dino_path: String, data: Vec<u8> },
}

fn collect_dir_tree(base: &Path, cur: &Path, out: &mut Vec<StagedNode>) -> Result<()> {
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(cur).with_context(|| format!("reading dir {}", cur.display()))? {
        entries.push(entry?.path());
    }
    entries.sort();

    for path in entries {
        let rel = path
            .strip_prefix(base)
            .context("computing relative path")?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if path.is_dir() {
            let norm = normalize_dinofs_path(&rel_str)?;
            out.push(StagedNode::Dir { dino_path: norm });
            collect_dir_tree(base, &path, out)?;
        } else if path.is_file() {
            let norm = normalize_dinofs_path(&rel_str)?;
            let data =
                fs::read(&path).with_context(|| format!("reading file {}", path.display()))?;
            out.push(StagedNode::File {
                dino_path: norm,
                data,
            });
        }
    }
    Ok(())
}

/// Decodes a `BINFS.PACK` buffer into `(path, bytes)` entries.
pub fn unpack_binfs_entries(binfs_pack: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    if binfs_pack.is_empty() {
        return Ok(Vec::new());
    }
    if binfs_pack.len() < 4 {
        bail!("BINFS.PACK truncated (< 4 bytes)");
    }
    let count = u32::from_le_bytes(binfs_pack[0..4].try_into().unwrap()) as usize;
    let mut off = 4usize;
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        if off + 1 > binfs_pack.len() {
            bail!("BINFS.PACK truncated at entry {idx} name_len");
        }
        let nlen = binfs_pack[off] as usize;
        off += 1;
        if off + nlen + 4 > binfs_pack.len() {
            bail!("BINFS.PACK truncated at entry {idx} header");
        }
        let name = std::str::from_utf8(&binfs_pack[off..off + nlen])
            .context("invalid UTF-8 path in BINFS.PACK")?
            .to_string();
        off += nlen;
        let len = u32::from_le_bytes(binfs_pack[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if off + len > binfs_pack.len() {
            bail!("BINFS.PACK truncated at entry {idx} payload");
        }
        out.push((name, binfs_pack[off..off + len].to_vec()));
        off += len;
    }
    Ok(out)
}

/// Formats a sparse DinoFS v4 image at `image_path` (`config.disk_mb` MiB) and optionally
/// packs all directories and files under `staging_dir`.
pub fn format_and_pack_dinofs_image(
    image_path: &Path,
    staging_dir: Option<&Path>,
    config: DinoFsImageConfig,
) -> Result<PackedImageSummary> {
    let mut nodes = Vec::new();
    if let Some(dir) = staging_dir
        && dir.exists()
    {
        collect_dir_tree(dir, dir, &mut nodes)?;
    }
    write_dinofs_image_nodes(image_path, &nodes, config)
}

/// Formats a sparse DinoFS v4 image at `image_path` (`config.disk_mb` MiB) and packs the
/// given `(dino_path, payload)` entries directly.
pub fn pack_entries_to_dinofs_image(
    image_path: &Path,
    entries: &[(String, Vec<u8>)],
    config: DinoFsImageConfig,
) -> Result<PackedImageSummary> {
    let mut nodes = Vec::with_capacity(entries.len());
    for (p, data) in entries {
        nodes.push(StagedNode::File {
            dino_path: normalize_dinofs_path(p)?,
            data: data.clone(),
        });
    }
    write_dinofs_image_nodes(image_path, &nodes, config)
}

fn write_dinofs_image_nodes(
    image_path: &Path,
    nodes: &[StagedNode],
    config: DinoFsImageConfig,
) -> Result<PackedImageSummary> {
    let disk_bytes = config
        .disk_mb
        .checked_mul(1024 * 1024)
        .context("disk_mb overflow")?;
    let total_blocks = disk_bytes / (BLOCK_SIZE as u64);
    if total_blocks < FIRST_DATA_BLOCK + 8 {
        bail!(
            "disk_mb={} ({} blocks) too small for DinoFS metadata (need >= {})",
            config.disk_mb,
            total_blocks,
            FIRST_DATA_BLOCK + 8
        );
    }

    if let Some(parent) = image_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(image_path)
        .with_context(|| format!("opening DinoFS image {}", image_path.display()))?;
    file.set_len(disk_bytes)
        .with_context(|| format!("sizing sparse DinoFS image {}", image_path.display()))?;

    let mut inodes = vec![DinoInodeRaw::empty(); MAX_INODES];
    let mut next_free_block = FIRST_DATA_BLOCK;
    let mut write_epoch = 0u64;
    let mut inode_cursor = 0usize;
    let mut dirs_written = 0usize;
    let mut files_written = 0usize;
    let mut bytes_written = 0u64;
    let mut blk_buf = [0u8; BLOCK_SIZE];

    for node in nodes {
        if inode_cursor >= MAX_INODES {
            bail!("DinoFS v4 inode table full (MAX_INODES={MAX_INODES})");
        }
        match node {
            StagedNode::Dir { dino_path } => {
                let (prot_class, owner_id) = infer_protection_class(dino_path);
                let mut name_arr = [0u8; MAX_NAME_LEN];
                let nb = dino_path.as_bytes();
                name_arr[..nb.len()].copy_from_slice(nb);

                inodes[inode_cursor] = DinoInodeRaw {
                    in_use: 1,
                    kind: INODE_DIR,
                    name_len: nb.len() as u16,
                    protection_class: prot_class,
                    _pad0: 0,
                    owner_id,
                    alloc_group: 0,
                    _pad1: 0,
                    data_crc32c: 0,
                    size_bytes: 0,
                    _pad2: 0,
                    write_epoch: 0,
                    extents: [DinoExtentRaw::empty(); MAX_EXTENTS],
                    aead_tag: [0; 16],
                    name: name_arr,
                    _rsvd: [0; 16],
                };
                inode_cursor += 1;
                dirs_written += 1;
            }
            StagedNode::File { dino_path, data } => {
                let size_u32 = u32::try_from(data.len())
                    .with_context(|| format!("file '{}' exceeds 4 GiB", dino_path))?;
                let blocks_needed = if data.is_empty() {
                    0u64
                } else {
                    data.len().div_ceil(BLOCK_SIZE) as u64
                };
                if next_free_block + blocks_needed > total_blocks {
                    bail!(
                        "DinoFS image out of space packing '{}' (need {} blocks, {} free)",
                        dino_path,
                        blocks_needed,
                        total_blocks.saturating_sub(next_free_block)
                    );
                }

                let mut extents = [DinoExtentRaw::empty(); MAX_EXTENTS];
                let start_block = if blocks_needed > 0 {
                    let sb = next_free_block;
                    extents[0] = DinoExtentRaw {
                        start_block: sb,
                        block_count: blocks_needed as u32,
                    };
                    file.seek(SeekFrom::Start(sb * (BLOCK_SIZE as u64)))?;
                    for chunk in data.chunks(BLOCK_SIZE) {
                        if chunk.len() == BLOCK_SIZE {
                            file.write_all(chunk)?;
                        } else {
                            blk_buf.fill(0);
                            blk_buf[..chunk.len()].copy_from_slice(chunk);
                            file.write_all(&blk_buf)?;
                        }
                    }
                    next_free_block += blocks_needed;
                    sb
                } else {
                    0
                };

                write_epoch += 1;
                let (prot_class, owner_id) = infer_protection_class(dino_path);
                let aead_tag = compute_file_aead_tag(
                    prot_class,
                    owner_id,
                    start_block,
                    size_u32,
                    write_epoch,
                    data,
                );
                let data_crc32c = crc32c(data);
                let mut name_arr = [0u8; MAX_NAME_LEN];
                let nb = dino_path.as_bytes();
                name_arr[..nb.len()].copy_from_slice(nb);

                inodes[inode_cursor] = DinoInodeRaw {
                    in_use: 1,
                    kind: INODE_FILE,
                    name_len: nb.len() as u16,
                    protection_class: prot_class,
                    _pad0: 0,
                    owner_id,
                    alloc_group: 0,
                    _pad1: 0,
                    data_crc32c,
                    size_bytes: size_u32,
                    _pad2: 0,
                    write_epoch,
                    extents,
                    aead_tag,
                    name: name_arr,
                    _rsvd: [0; 16],
                };
                inode_cursor += 1;
                files_written += 1;
                bytes_written = bytes_written.saturating_add(data.len() as u64);
            }
        }
    }

    let inline_bytes = unsafe {
        std::slice::from_raw_parts(
            inodes.as_ptr() as *const u8,
            INLINE_INODES * std::mem::size_of::<DinoInodeRaw>(),
        )
    };
    file.seek(SeekFrom::Start(META_SLOT_A_BLOCK * (BLOCK_SIZE as u64)))?;
    file.write_all(inline_bytes)?;

    let (ext_meta_block, ext_meta_blocks) = if inode_cursor > INLINE_INODES {
        let ext_blocks = (inode_cursor - INLINE_INODES).div_ceil(INODES_PER_BLOCK) as u32;
        if next_free_block + (ext_blocks as u64) > total_blocks {
            bail!(
                "DinoFS image out of space writing extended inode table (need {} blocks)",
                ext_blocks
            );
        }
        let ext_start = next_free_block;
        let ext_inodes = (ext_blocks as usize) * INODES_PER_BLOCK;
        let ext_bytes = unsafe {
            std::slice::from_raw_parts(
                inodes[INLINE_INODES..].as_ptr() as *const u8,
                ext_inodes * std::mem::size_of::<DinoInodeRaw>(),
            )
        };
        file.seek(SeekFrom::Start(ext_start * (BLOCK_SIZE as u64)))?;
        file.write_all(ext_bytes)?;
        next_free_block += ext_blocks as u64;
        (ext_start, ext_blocks)
    } else {
        (0u64, 0u32)
    };

    let mut sb = DinoSuperblockRaw {
        magic: DINOFS_MAGIC,
        version: DINOFS_VERSION,
        block_size: BLOCK_SIZE as u32,
        total_blocks,
        alloc_groups: config.alloc_groups.max(1),
        snapshot_count: 0,
        active_meta_block: META_SLOT_A_BLOCK,
        generation: 1,
        next_free_block,
        write_epoch,
        crc32c: 0,
        _pad: 0,
        snapshots: [DinoSnapshotRaw::empty(); MAX_SNAPSHOTS],
        ext_meta_block,
        ext_meta_blocks,
        max_inodes: MAX_INODES as u32,
        snap_ext_blocks: [0; MAX_SNAPSHOTS],
    };
    sb.crc32c = superblock_checksum(&sb);

    let zero_sec = [0u8; 512];
    file.seek(SeekFrom::Start(SUPERBLOCK_B_LBA * 512))?;
    file.write_all(&zero_sec)?;

    let mut sb_sec = [0u8; 512];
    let sb_bytes = unsafe {
        std::slice::from_raw_parts(
            (&sb as *const DinoSuperblockRaw) as *const u8,
            std::mem::size_of::<DinoSuperblockRaw>(),
        )
    };
    sb_sec[..sb_bytes.len()].copy_from_slice(sb_bytes);
    file.seek(SeekFrom::Start(SUPERBLOCK_A_LBA * 512))?;
    file.write_all(&sb_sec)?;
    file.sync_all()?;

    Ok(PackedImageSummary {
        image_path: image_path.to_path_buf(),
        disk_bytes,
        total_blocks,
        dirs_written,
        files_written,
        bytes_written,
        next_free_block,
    })
}

/// Writes `(dino_path, payload)` entries into a host staging directory tree (`rootfs_dir`)
/// so `format_and_pack_dinofs_image` can pack them offline alongside sysroot/app bundles.
pub fn stage_entries_to_dir(rootfs_dir: &Path, entries: &[(String, Vec<u8>)]) -> Result<usize> {
    fs::create_dir_all(rootfs_dir)?;
    let mut written = 0usize;
    for (dino_path, data) in entries {
        let norm = normalize_dinofs_path(dino_path)?;
        let dst = rootfs_dir.join(&norm);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dst, data).with_context(|| format!("staging {}", dst.display()))?;
        written += 1;
    }
    Ok(written)
}
