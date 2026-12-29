//! Host-side offline `mkfs.dinofs` formatter and directory tree packer.

mod aead;
mod format;
mod packer;
mod superblock;

pub use format::{
    BLOCK_SIZE, DINOFS_MAGIC, DINOFS_VERSION, DinoFsImageConfig, DinoSuperblockHeader,
    FIRST_DATA_BLOCK, INODE_DIR, INODE_FILE, INODES_PER_BLOCK, INLINE_INODES, MAX_EXTENTS,
    MAX_INODES, MAX_NAME_LEN, MAX_SNAPSHOTS, META_BLOCKS_PER_SLOT, META_SLOT_A_BLOCK,
    META_SLOT_B_BLOCK, PackedImageSummary, SECTORS_PER_BLOCK, SUPERBLOCK_A_LBA, SUPERBLOCK_B_LBA,
};
pub use packer::{
    format_and_pack_dinofs_image, pack_entries_to_dinofs_image, stage_entries_to_dir,
    unpack_binfs_entries,
};
pub use superblock::{crc32c, parse_dinofs_superblock};
