//! On-disk DinoFS v4 layout structs, constants, and path/protection metadata helpers.

use anyhow::{Result, bail};
use std::path::PathBuf;

pub const DINOFS_MAGIC: [u8; 8] = *b"DINOFS01";
pub const DINOFS_VERSION: u32 = 4;
pub const BLOCK_SIZE: usize = 4096;
pub const SECTORS_PER_BLOCK: u64 = 8;

pub const SUPERBLOCK_A_LBA: u64 = 8;
pub const SUPERBLOCK_B_LBA: u64 = 9;

pub const MAX_INODES: usize = 4096;
pub const MAX_NAME_LEN: usize = 256;
pub const MAX_EXTENTS: usize = 16;
pub const MAX_SNAPSHOTS: usize = 8;

pub const META_BLOCKS_PER_SLOT: u64 = 16;
pub const META_SLOT_A_BLOCK: u64 = 2;
pub const META_SLOT_B_BLOCK: u64 = META_SLOT_A_BLOCK + META_BLOCKS_PER_SLOT;
pub const FIRST_DATA_BLOCK: u64 = META_SLOT_B_BLOCK + META_BLOCKS_PER_SLOT; // 34
pub const INODES_PER_BLOCK: usize = BLOCK_SIZE / std::mem::size_of::<DinoInodeRaw>();
pub const INLINE_INODES: usize = (META_BLOCKS_PER_SLOT as usize) * INODES_PER_BLOCK;

pub const INODE_FILE: u8 = 1;
pub const INODE_DIR: u8 = 2;

#[derive(Debug, Clone, Copy)]
pub struct DinoFsImageConfig {
    pub disk_mb: u64,
    pub alloc_groups: u32,
}

impl Default for DinoFsImageConfig {
    fn default() -> Self {
        Self {
            disk_mb: 512,
            alloc_groups: 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PackedImageSummary {
    pub image_path: PathBuf,
    pub disk_bytes: u64,
    pub total_blocks: u64,
    pub dirs_written: usize,
    pub files_written: usize,
    pub bytes_written: u64,
    pub next_free_block: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DinoSuperblockHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub block_size: u32,
    pub total_blocks: u64,
    pub alloc_groups: u32,
    pub snapshot_count: u32,
    pub active_meta_block: u64,
    pub generation: u64,
    pub next_free_block: u64,
    pub write_epoch: u64,
    pub crc32c: u32,
    pub ext_meta_block: u64,
    pub ext_meta_blocks: u32,
    pub max_inodes: u32,
}

#[repr(C, packed(4))]
#[derive(Clone, Copy)]
pub(super) struct DinoExtentRaw {
    pub(super) start_block: u64,
    pub(super) block_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DinoSnapshotRaw {
    pub(super) in_use: u8,
    pub(super) name_len: u8,
    pub(super) file_count: u16,
    pub(super) root_crc32c: u32,
    pub(super) generation: u64,
    pub(super) meta_block: u64,
    pub(super) name: [u8; 24],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DinoSuperblockRaw {
    pub(super) magic: [u8; 8],
    pub(super) version: u32,
    pub(super) block_size: u32,
    pub(super) total_blocks: u64,
    pub(super) alloc_groups: u32,
    pub(super) snapshot_count: u32,
    pub(super) active_meta_block: u64,
    pub(super) generation: u64,
    pub(super) next_free_block: u64,
    pub(super) write_epoch: u64,
    pub(super) crc32c: u32,
    pub(super) _pad: u32,
    pub(super) snapshots: [DinoSnapshotRaw; MAX_SNAPSHOTS],
    pub(super) ext_meta_block: u64,
    pub(super) ext_meta_blocks: u32,
    pub(super) max_inodes: u32,
    pub(super) snap_ext_blocks: [u16; MAX_SNAPSHOTS],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DinoInodeRaw {
    pub(super) in_use: u8,
    pub(super) kind: u8,
    pub(super) name_len: u16,
    pub(super) protection_class: u8,
    pub(super) _pad0: u8,
    pub(super) owner_id: u16,
    pub(super) alloc_group: u16,
    pub(super) _pad1: u16,
    pub(super) data_crc32c: u32,
    pub(super) size_bytes: u32,
    pub(super) _pad2: u32,
    pub(super) write_epoch: u64,
    pub(super) extents: [DinoExtentRaw; MAX_EXTENTS],
    pub(super) aead_tag: [u8; 16],
    pub(super) name: [u8; MAX_NAME_LEN],
    pub(super) _rsvd: [u8; 16],
}

const _: () = assert!(std::mem::size_of::<DinoExtentRaw>() == 12);
const _: () = assert!(std::mem::size_of::<DinoSnapshotRaw>() == 48);
const _: () = assert!(std::mem::size_of::<DinoSuperblockRaw>() == 488);
const _: () = assert!(std::mem::size_of::<DinoSuperblockRaw>() <= 512);
const _: () = assert!(std::mem::size_of::<DinoInodeRaw>() == 512);
const _: () = assert!(BLOCK_SIZE % std::mem::size_of::<DinoInodeRaw>() == 0);
const _: () = assert!(MAX_INODES >= 4096);
const _: () = assert!(MAX_NAME_LEN >= 256);
const _: () = assert!(MAX_EXTENTS >= 16);

impl DinoExtentRaw {
    pub(super) const fn empty() -> Self {
        Self {
            start_block: 0,
            block_count: 0,
        }
    }
}

impl DinoSnapshotRaw {
    pub(super) const fn empty() -> Self {
        Self {
            in_use: 0,
            name_len: 0,
            file_count: 0,
            root_crc32c: 0,
            generation: 0,
            meta_block: 0,
            name: [0; 24],
        }
    }
}

impl DinoInodeRaw {
    pub(super) const fn empty() -> Self {
        Self {
            in_use: 0,
            kind: 0,
            name_len: 0,
            protection_class: 0,
            _pad0: 0,
            owner_id: 0,
            alloc_group: 0,
            _pad1: 0,
            data_crc32c: 0,
            size_bytes: 0,
            _pad2: 0,
            write_epoch: 0,
            extents: [DinoExtentRaw::empty(); MAX_EXTENTS],
            aead_tag: [0; 16],
            name: [0; MAX_NAME_LEN],
            _rsvd: [0; 16],
        }
    }
}

pub(super) fn infer_protection_class(path: &str) -> (u8, u16) {
    if path.starts_with("config/") {
        (1, 0)
    } else if let Some(rest) = path.strip_prefix("data/services/") {
        let sid = if rest.starts_with("userd") {
            1
        } else if rest.starts_with("sessiond") {
            2
        } else {
            3
        };
        (2, sid)
    } else if path.starts_with("users/") {
        if path.contains("/vault") {
            (4, 1000)
        } else {
            (3, 1000)
        }
    } else {
        (0, 0)
    }
}

pub(super) fn normalize_dinofs_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_LEN {
        bail!("invalid DinoFS path length for '{}'", raw);
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("invalid DinoFS path segment in '{}'", raw);
        }
    }
    Ok(trimmed.to_string())
}
