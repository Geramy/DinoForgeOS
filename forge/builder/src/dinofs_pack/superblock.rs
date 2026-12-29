//! DinoFS superblock CRC32C checksum and validation parser.

use super::format::{
    BLOCK_SIZE, DINOFS_MAGIC, DINOFS_VERSION, DinoSuperblockHeader, DinoSuperblockRaw,
    SUPERBLOCK_A_LBA, SUPERBLOCK_B_LBA,
};
use anyhow::{Context, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

/// Castagnoli CRC32C (`0x82F6_3B78`) matching `kernel_hal::crc32c_sw`.
pub fn crc32c(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut i = 0usize;
        while i < 256 {
            let mut crc = i as u32;
            let mut bit = 0;
            while bit < 8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
                bit += 1;
            }
            table[i] = crc;
            i += 1;
        }
        table
    };
    let mut crc: u32 = !0;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ TABLE[idx];
    }
    !crc
}

pub(super) fn superblock_checksum(sb: &DinoSuperblockRaw) -> u32 {
    let mut copy = *sb;
    copy.crc32c = 0;
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&copy as *const DinoSuperblockRaw) as *const u8,
            std::mem::size_of::<DinoSuperblockRaw>(),
        )
    };
    crc32c(bytes)
}

/// Reads and validates the latest DinoFS superblock from `image_path` (checking magic, version,
/// block size, and CRC32C).
pub fn parse_dinofs_superblock(image_path: &Path) -> Result<DinoSuperblockHeader> {
    let mut f = File::open(image_path)?;
    let mut best: Option<DinoSuperblockRaw> = None;
    for lba in [SUPERBLOCK_A_LBA, SUPERBLOCK_B_LBA] {
        let mut sec = [0u8; 512];
        f.seek(SeekFrom::Start(lba * 512))?;
        f.read_exact(&mut sec)?;
        let sb = unsafe { std::ptr::read_unaligned(sec.as_ptr() as *const DinoSuperblockRaw) };
        if sb.magic == DINOFS_MAGIC
            && sb.version == DINOFS_VERSION
            && sb.block_size == BLOCK_SIZE as u32
            && superblock_checksum(&sb) == sb.crc32c
            && best.is_none_or(|b| sb.generation > b.generation)
        {
            best = Some(sb);
        }
    }
    let sb = best.context("no valid DinoFS superblock found")?;
    Ok(DinoSuperblockHeader {
        magic: sb.magic,
        version: sb.version,
        block_size: sb.block_size,
        total_blocks: sb.total_blocks,
        alloc_groups: sb.alloc_groups,
        snapshot_count: sb.snapshot_count,
        active_meta_block: sb.active_meta_block,
        generation: sb.generation,
        next_free_block: sb.next_free_block,
        write_epoch: sb.write_epoch,
        crc32c: sb.crc32c,
        ext_meta_block: sb.ext_meta_block,
        ext_meta_blocks: sb.ext_meta_blocks,
        max_inodes: sb.max_inodes,
    })
}

use std::path::Path;
