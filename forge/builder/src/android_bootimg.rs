//! Android Boot Image Header v4 (`ANDROID!`) packer and parser for `fastboot boot`.
//!
//! Produces Qualcomm ABL / Android GKI-compliant `boot.img` v4 images with:
//! - Exact 1584-byte `boot_img_hdr_v4` (`header_version = 4`, `header_size = 1584`)
//! - 4096-byte page alignment across header, kernel, and ramdisk sections
//! - 64-byte ARM64 Linux `Image` header (`ARMd`, `flags = 0x0A`) prepended to the AArch64 kernel
//! - DinoForgeOS `BINFS.PACK` packed directly as the boot image ramdisk.

use anyhow::{Result, bail};

/// 8-byte AOSP boot image magic (`"ANDROID!"`).
pub const BOOT_MAGIC: [u8; 8] = *b"ANDROID!";
/// Exact AOSP `boot_img_hdr_v4` struct size in bytes.
pub const BOOT_IMAGE_HEADER_V4_SIZE: u32 = 1584;
/// AOSP boot image header version 4.
pub const BOOT_IMAGE_HEADER_VERSION: u32 = 4;
/// Fixed page size for Android Boot Image v3/v4.
pub const BOOT_IMAGE_PAGE_SIZE: usize = 4096;
/// Combined `cmdline` (`BOOT_ARGS_SIZE` 512 + `BOOT_EXTRA_ARGS_SIZE` 1024).
pub const BOOT_CMDLINE_SIZE: usize = 1536;

/// Size of the standard ARM64 Linux `Image` boot header prepended before kernel code.
pub const ARM64_IMAGE_HEADER_SIZE: usize = 64;
/// ARM64 Linux `Image` header magic (`0x644D5241` = `"ARMd"` LE).
pub const ARM64_IMAGE_MAGIC: u32 = 0x644D_5241;
/// Standard AArch64 `b #0x40` instruction jumping past the 64-byte `ARMd` header.
pub const ARM64_BRANCH_OVER_HEADER: u32 = 0x1400_0010;
/// Default ARM64 load offset (512 KiB).
pub const ARM64_DEFAULT_TEXT_OFFSET: u64 = 0x0008_0000;
/// Little-endian + 4 KiB pages + place anywhere in RAM (`0x0A`).
pub const ARM64_DEFAULT_FLAGS: u64 = 0x0A;

/// Default Android OS version/patch level encoded into `boot.img` v4 (Android 15.0.0, 2026-04).
pub const DEFAULT_OS_VERSION: u32 = encode_os_version(15, 0, 0, 2026, 4);

/// Encodes AOSP `os_version` (`(os_ver << 11) | patch_level`).
pub const fn encode_os_version(
    major: u32,
    minor: u32,
    patch: u32,
    year: u32,
    month: u32,
) -> u32 {
    let ver = ((major & 0x7F) << 14) | ((minor & 0x7F) << 7) | (patch & 0x7F);
    let y = year.saturating_sub(2000) & 0x7F;
    let lvl = (y << 4) | (month & 0x0F);
    (ver << 11) | lvl
}

/// Aligns `len` up to the next multiple of `BOOT_IMAGE_PAGE_SIZE` (4096 bytes).
pub const fn align_up_page(len: usize) -> usize {
    let mask = BOOT_IMAGE_PAGE_SIZE - 1;
    (len + mask) & !mask
}

/// Builds a 64-byte ARM64 Linux `Image` header (`ARMd`, `flags = 0x0A`) accepted by Qualcomm ABL.
pub fn build_arm64_linux_image_header(
    text_offset: u64,
    image_size: u64,
    flags: u64,
) -> [u8; ARM64_IMAGE_HEADER_SIZE] {
    let mut hdr = [0u8; ARM64_IMAGE_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&ARM64_BRANCH_OVER_HEADER.to_le_bytes());
    hdr[4..8].copy_from_slice(&0u32.to_le_bytes());
    hdr[8..16].copy_from_slice(&text_offset.to_le_bytes());
    hdr[16..24].copy_from_slice(&image_size.to_le_bytes());
    hdr[24..32].copy_from_slice(&flags.to_le_bytes());
    // res2..res4 (bytes 32..56) remain 0
    hdr[56..60].copy_from_slice(&ARM64_IMAGE_MAGIC.to_le_bytes());
    hdr[60..64].copy_from_slice(&0u32.to_le_bytes());
    hdr
}

/// Prepends the 64-byte ARM64 Linux `Image` header (`ARMd`) onto `kernel_binary` unless it
/// already starts with a valid `ARMd` header.
pub fn prepend_arm64_image_header(kernel_binary: &[u8]) -> Vec<u8> {
    if kernel_binary.len() >= ARM64_IMAGE_HEADER_SIZE {
        let existing_magic = u32::from_le_bytes([
            kernel_binary[56],
            kernel_binary[57],
            kernel_binary[58],
            kernel_binary[59],
        ]);
        if existing_magic == ARM64_IMAGE_MAGIC {
            return kernel_binary.to_vec();
        }
    }

    let total_len = ARM64_IMAGE_HEADER_SIZE + kernel_binary.len();
    let image_size = align_up_page(total_len) as u64;
    let hdr = build_arm64_linux_image_header(
        ARM64_DEFAULT_TEXT_OFFSET,
        image_size,
        ARM64_DEFAULT_FLAGS,
    );
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(kernel_binary);
    out
}

/// Exact AOSP `boot_img_hdr_v4` (1584 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootImgV4Header {
    pub magic: [u8; 8],
    pub kernel_size: u32,
    pub ramdisk_size: u32,
    pub os_version: u32,
    pub header_size: u32,
    pub reserved: [u32; 4],
    pub header_version: u32,
    pub cmdline: [u8; BOOT_CMDLINE_SIZE],
    pub signature_size: u32,
}

impl BootImgV4Header {
    pub fn new(
        kernel_size: u32,
        ramdisk_size: u32,
        os_version: u32,
        cmdline_str: &str,
    ) -> Result<Self> {
        let cmd_bytes = cmdline_str.as_bytes();
        if cmd_bytes.len() >= BOOT_CMDLINE_SIZE {
            bail!(
                "boot.img v4 cmdline length {} exceeds max {}",
                cmd_bytes.len(),
                BOOT_CMDLINE_SIZE - 1
            );
        }
        let mut cmdline = [0u8; BOOT_CMDLINE_SIZE];
        cmdline[..cmd_bytes.len()].copy_from_slice(cmd_bytes);
        Ok(Self {
            magic: BOOT_MAGIC,
            kernel_size,
            ramdisk_size,
            os_version,
            header_size: BOOT_IMAGE_HEADER_V4_SIZE,
            reserved: [0u32; 4],
            header_version: BOOT_IMAGE_HEADER_VERSION,
            cmdline,
            signature_size: 0,
        })
    }

    /// Serializes into the exact 1584-byte little-endian `boot_img_hdr_v4` layout.
    pub fn to_bytes(&self) -> [u8; BOOT_IMAGE_HEADER_V4_SIZE as usize] {
        let mut buf = [0u8; BOOT_IMAGE_HEADER_V4_SIZE as usize];
        buf[0..8].copy_from_slice(&self.magic);
        buf[8..12].copy_from_slice(&self.kernel_size.to_le_bytes());
        buf[12..16].copy_from_slice(&self.ramdisk_size.to_le_bytes());
        buf[16..20].copy_from_slice(&self.os_version.to_le_bytes());
        buf[20..24].copy_from_slice(&self.header_size.to_le_bytes());
        for (i, &r) in self.reserved.iter().enumerate() {
            let off = 24 + i * 4;
            buf[off..off + 4].copy_from_slice(&r.to_le_bytes());
        }
        buf[40..44].copy_from_slice(&self.header_version.to_le_bytes());
        buf[44..44 + BOOT_CMDLINE_SIZE].copy_from_slice(&self.cmdline);
        buf[1580..1584].copy_from_slice(&self.signature_size.to_le_bytes());
        buf
    }

    /// Parses and validates a 1584-byte `boot_img_hdr_v4` header.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < BOOT_IMAGE_HEADER_V4_SIZE as usize {
            bail!(
                "buffer too small for boot_img_hdr_v4: {} < {}",
                bytes.len(),
                BOOT_IMAGE_HEADER_V4_SIZE
            );
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != BOOT_MAGIC {
            bail!("invalid Android boot.img magic: {:?}", magic);
        }
        let kernel_size = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let ramdisk_size = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let os_version = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let header_size = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mut reserved = [0u32; 4];
        for (i, slot) in reserved.iter_mut().enumerate() {
            let off = 24 + i * 4;
            *slot = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        }
        let header_version = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
        let mut cmdline = [0u8; BOOT_CMDLINE_SIZE];
        cmdline.copy_from_slice(&bytes[44..44 + BOOT_CMDLINE_SIZE]);
        let signature_size = u32::from_le_bytes([bytes[1580], bytes[1581], bytes[1582], bytes[1583]]);

        if header_version != BOOT_IMAGE_HEADER_VERSION {
            bail!("unexpected boot.img header_version {header_version} (expected 4)");
        }
        if header_size != BOOT_IMAGE_HEADER_V4_SIZE {
            bail!("unexpected boot.img header_size {header_size} (expected 1584)");
        }

        Ok(Self {
            magic,
            kernel_size,
            ramdisk_size,
            os_version,
            header_size,
            reserved,
            header_version,
            cmdline,
            signature_size,
        })
    }

    pub fn cmdline_str(&self) -> &str {
        let end = self
            .cmdline
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.cmdline.len());
        std::str::from_utf8(&self.cmdline[..end]).unwrap_or("")
    }
}

/// Parsed view over a packed Android `boot.img` v4 image.
#[derive(Debug)]
pub struct ParsedBootImgV4<'a> {
    pub header: BootImgV4Header,
    pub kernel: &'a [u8],
    pub ramdisk: &'a [u8],
}

impl<'a> ParsedBootImgV4<'a> {
    pub fn arm64_magic(&self) -> Option<u32> {
        if self.kernel.len() < ARM64_IMAGE_HEADER_SIZE {
            return None;
        }
        Some(u32::from_le_bytes([
            self.kernel[56],
            self.kernel[57],
            self.kernel[58],
            self.kernel[59],
        ]))
    }

    pub fn arm64_text_offset(&self) -> Option<u64> {
        if self.kernel.len() < ARM64_IMAGE_HEADER_SIZE {
            return None;
        }
        Some(u64::from_le_bytes(
            self.kernel[8..16].try_into().ok()?,
        ))
    }

    pub fn arm64_image_size(&self) -> Option<u64> {
        if self.kernel.len() < ARM64_IMAGE_HEADER_SIZE {
            return None;
        }
        Some(u64::from_le_bytes(
            self.kernel[16..24].try_into().ok()?,
        ))
    }

    pub fn arm64_flags(&self) -> Option<u64> {
        if self.kernel.len() < ARM64_IMAGE_HEADER_SIZE {
            return None;
        }
        Some(u64::from_le_bytes(
            self.kernel[24..32].try_into().ok()?,
        ))
    }

    pub fn has_valid_arm64_header(&self) -> bool {
        self.arm64_magic() == Some(ARM64_IMAGE_MAGIC)
            && self.arm64_flags() == Some(ARM64_DEFAULT_FLAGS)
    }

    /// Returns the raw kernel payload immediately following the 64-byte `ARMd` header.
    pub fn kernel_payload(&self) -> &'a [u8] {
        if self.kernel.len() >= ARM64_IMAGE_HEADER_SIZE {
            &self.kernel[ARM64_IMAGE_HEADER_SIZE..]
        } else {
            &[]
        }
    }
}

/// Packs an AArch64 kernel binary + `BINFS.PACK` ramdisk into a `fastboot boot`-ready
/// Android Boot Image v4 (`ANDROID!`, 4096-byte page aligned).
pub fn pack_boot_img_v4(
    kernel_binary: &[u8],
    ramdisk_bytes: &[u8],
    cmdline: &str,
    os_version: u32,
) -> Result<Vec<u8>> {
    if kernel_binary.is_empty() {
        bail!("cannot pack boot.img v4 with empty kernel binary");
    }
    let arm64_kernel = prepend_arm64_image_header(kernel_binary);
    let kernel_size = u32::try_from(arm64_kernel.len())
        .map_err(|_| anyhow::anyhow!("kernel image exceeds u32::MAX"))?;
    let ramdisk_size = u32::try_from(ramdisk_bytes.len())
        .map_err(|_| anyhow::anyhow!("ramdisk exceeds u32::MAX"))?;

    let header = BootImgV4Header::new(kernel_size, ramdisk_size, os_version, cmdline)?;
    let hdr_bytes = header.to_bytes();

    let header_pages_bytes = BOOT_IMAGE_PAGE_SIZE;
    let kernel_pages_bytes = align_up_page(arm64_kernel.len());
    let ramdisk_pages_bytes = align_up_page(ramdisk_bytes.len());
    let total_size = header_pages_bytes + kernel_pages_bytes + ramdisk_pages_bytes;

    let mut image = vec![0u8; total_size];
    image[..hdr_bytes.len()].copy_from_slice(&hdr_bytes);

    let kernel_off = header_pages_bytes;
    image[kernel_off..kernel_off + arm64_kernel.len()].copy_from_slice(&arm64_kernel);

    let ramdisk_off = kernel_off + kernel_pages_bytes;
    if !ramdisk_bytes.is_empty() {
        image[ramdisk_off..ramdisk_off + ramdisk_bytes.len()].copy_from_slice(ramdisk_bytes);
    }

    Ok(image)
}

/// Parses and validates an Android Boot Image v4 blob, returning header + kernel + ramdisk slices.
pub fn parse_boot_img_v4(img: &[u8]) -> Result<ParsedBootImgV4<'_>> {
    if img.len() < BOOT_IMAGE_PAGE_SIZE || (img.len() % BOOT_IMAGE_PAGE_SIZE) != 0 {
        bail!(
            "boot.img v4 size {} must be a non-zero multiple of 4096 bytes",
            img.len()
        );
    }
    let header = BootImgV4Header::parse(img)?;
    let kernel_off = BOOT_IMAGE_PAGE_SIZE;
    let kernel_len = header.kernel_size as usize;
    let kernel_end = kernel_off
        .checked_add(kernel_len)
        .ok_or_else(|| anyhow::anyhow!("kernel size overflow"))?;
    if kernel_end > img.len() {
        bail!("boot.img v4 truncated in kernel section");
    }

    let ramdisk_off = kernel_off + align_up_page(kernel_len);
    let ramdisk_len = header.ramdisk_size as usize;
    let ramdisk_end = ramdisk_off
        .checked_add(ramdisk_len)
        .ok_or_else(|| anyhow::anyhow!("ramdisk size overflow"))?;
    if ramdisk_end > img.len() {
        bail!("boot.img v4 truncated in ramdisk section");
    }

    Ok(ParsedBootImgV4 {
        header,
        kernel: &img[kernel_off..kernel_end],
        ramdisk: &img[ramdisk_off..ramdisk_end],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_and_parses_android_bootimg_v4_with_arm64_header_and_ramdisk() {
        let fake_kernel = vec![0xD5u8; 5123]; // intentionally unaligned size
        let fake_binfs_pack = b"BINFS_PACK_TEST_PAYLOAD_0123456789".to_vec();
        let cmdline = "console=tty0 earlycon dinoforge.profile=moto-edge70-fusion";

        let img = pack_boot_img_v4(&fake_kernel, &fake_binfs_pack, cmdline, DEFAULT_OS_VERSION)
            .expect("pack_boot_img_v4 must succeed");

        // Exact 4096-byte page alignment:
        // page 0 (4096) + kernel (64 + 5123 = 5187 -> 8192) + ramdisk (34 -> 4096) = 16384
        assert_eq!(img.len() % BOOT_IMAGE_PAGE_SIZE, 0);
        assert_eq!(img.len(), 4096 + 8192 + 4096);
        assert_eq!(&img[0..8], b"ANDROID!");

        let parsed = parse_boot_img_v4(&img).expect("parse_boot_img_v4 must succeed");
        assert_eq!(parsed.header.magic, BOOT_MAGIC);
        assert_eq!(parsed.header.header_size, 1584);
        assert_eq!(parsed.header.header_version, 4);
        assert_eq!(parsed.header.os_version, DEFAULT_OS_VERSION);
        assert_eq!(parsed.header.signature_size, 0);
        assert_eq!(parsed.header.cmdline_str(), cmdline);

        // Embedded ARM64 Linux Image header (`ARMd`, flags = 0x0A, text_offset = 0x80000)
        assert!(parsed.has_valid_arm64_header());
        assert_eq!(parsed.arm64_magic(), Some(0x644D_5241));
        assert_eq!(parsed.arm64_flags(), Some(0x0A));
        assert_eq!(parsed.arm64_text_offset(), Some(0x0008_0000));
        assert_eq!(parsed.arm64_image_size(), Some(8192));
        assert_eq!(parsed.kernel.len(), ARM64_IMAGE_HEADER_SIZE + fake_kernel.len());
        assert_eq!(parsed.kernel_payload(), fake_kernel.as_slice());

        // Ramdisk extraction matches BINFS.PACK byte-for-byte
        assert_eq!(parsed.ramdisk, fake_binfs_pack.as_slice());
    }

    #[test]
    fn does_not_double_prepend_existing_arm64_header() {
        let raw_payload = vec![0xAAu8; 256];
        let once = prepend_arm64_image_header(&raw_payload);
        let twice = prepend_arm64_image_header(&once);
        assert_eq!(once, twice);
        assert_eq!(once.len(), 64 + 256);
    }

    #[test]
    fn rejects_corrupt_magic_and_unaligned_images() {
        let fake_kernel = vec![0x1Fu8; 128];
        let mut img = pack_boot_img_v4(&fake_kernel, b"ramdisk", "console=tty0", DEFAULT_OS_VERSION)
            .unwrap();
        img[0] = b'X';
        assert!(parse_boot_img_v4(&img).is_err());

        let unaligned = vec![0u8; 5000];
        assert!(parse_boot_img_v4(&unaligned).is_err());
    }
}
