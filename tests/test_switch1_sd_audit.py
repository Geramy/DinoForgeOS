"""Host tests for the Switch 1 disposable SD write boundary."""

from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from switch1_sd_audit import (  # noqa: E402
    Fat32Image,
    SectorExtent,
    changed_sectors,
    poison_file_tail,
    sector_digests,
)


def _short_entry(name: bytes, attrs: int, cluster: int, size: int = 0) -> bytes:
    entry = bytearray(32)
    entry[:11] = name
    entry[11] = attrs
    struct.pack_into("<H", entry, 26, cluster)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def _long_entry(name: str) -> bytes:
    entry = bytearray(b"\xff" * 32)
    entry[0] = 0x41
    entry[11] = 0x0F
    entry[12] = 0
    entry[13] = 0
    entry[26:28] = b"\x00\x00"
    chars = (name + "\x00").encode("utf-16le").ljust(26, b"\xff")
    entry[1:11] = chars[:10]
    entry[14:26] = chars[10:22]
    entry[28:32] = chars[22:26]
    return bytes(entry)


def _sample_image(path: Path) -> None:
    image = bytearray(64 * 512)
    struct.pack_into("<I", image, 454, 1)
    struct.pack_into("<I", image, 458, 63)
    image[510:512] = b"\x55\xaa"
    bpb = memoryview(image)[512:1024]
    struct.pack_into("<H", bpb, 11, 512)
    bpb[13] = 1
    struct.pack_into("<H", bpb, 14, 1)
    bpb[16] = 1
    struct.pack_into("<I", bpb, 36, 1)
    struct.pack_into("<I", bpb, 44, 2)
    bpb[510:512] = b"\x55\xaa"
    for cluster in (2, 3, 4, 6, 7):
        struct.pack_into("<I", image, 1024 + cluster * 4, 0x0FFFFFFF)
    struct.pack_into("<I", image, 1024 + 5 * 4, 6)
    image[3 * 512:3 * 512 + 32] = _short_entry(b"EFI        ", 0x10, 3)
    image[4 * 512:4 * 512 + 32] = _long_entry("DINOFORGE")
    image[4 * 512 + 32:4 * 512 + 64] = _short_entry(b"DINOF~1    ", 0x10, 4)
    image[5 * 512:5 * 512 + 32] = _short_entry(b"BOOT    LOG", 0x20, 5, 1024)
    image[5 * 512 + 32:5 * 512 + 64] = _short_entry(b"ROOTFS  IMG", 0x20, 7, 512)
    path.write_bytes(image)


class Switch1SdAuditTests(unittest.TestCase):
    def test_lfn_lookup_and_file_extents(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / "sd.img"
            _sample_image(image)
            fat = Fat32Image(image)
            self.assertEqual(fat.file("EFI/DINOFORGE/BOOT.LOG").extents, (SectorExtent(6, 8),))
            self.assertEqual(fat.file("EFI/DINOFORGE/ROOTFS.IMG").extents, (SectorExtent(8, 9),))

    def test_second_boot_poison_and_unexpected_sector(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / "sd.img"
            _sample_image(image)
            boot_log = Fat32Image(image).file("EFI/DINOFORGE/BOOT.LOG")
            baseline = sector_digests(image)
            poison_file_tail(image, boot_log, b"STALE-BOOT-TAIL")
            with image.open("r+b") as disk:
                disk.seek(20 * 512)
                disk.write(b"unauthorized")
            changed, forbidden = changed_sectors(image, baseline, boot_log.extents)
            self.assertEqual(changed, 2)
            self.assertEqual(forbidden, [20])


if __name__ == "__main__":
    unittest.main()
