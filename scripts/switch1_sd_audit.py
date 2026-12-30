"""Read-only FAT32 extent lookup and sector-delta audit for Switch 1 QEMU disks."""

from __future__ import annotations

import hashlib
import struct
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path

SECTOR_SIZE = 512
SECTOR_DIGEST_SIZE = 16


@dataclass(frozen=True, order=True)
class SectorExtent:
    start: int
    end: int  # exclusive, in whole-image LBAs


@dataclass(frozen=True)
class FatFile:
    size: int
    extents: tuple[SectorExtent, ...]


class Fat32Image:
    """Resolve fixed release files without trusting host mount or mtools output."""

    def __init__(self, path: Path):
        self.path = path
        with path.open("rb") as image:
            mbr = image.read(SECTOR_SIZE)
            if len(mbr) != SECTOR_SIZE or mbr[510:512] != b"\x55\xaa":
                raise ValueError("missing MBR signature")
            self.partition_lba = struct.unpack_from("<I", mbr, 454)[0]
            self.partition_sectors = struct.unpack_from("<I", mbr, 458)[0]
            if self.partition_lba == 0 or self.partition_sectors == 0:
                raise ValueError("missing FAT32 partition")
            image.seek(self.partition_lba * SECTOR_SIZE)
            bpb = image.read(SECTOR_SIZE)
            if len(bpb) != SECTOR_SIZE or bpb[510:512] != b"\x55\xaa":
                raise ValueError("missing FAT32 boot sector")
            bytes_per_sector = struct.unpack_from("<H", bpb, 11)[0]
            self.sectors_per_cluster = bpb[13]
            reserved = struct.unpack_from("<H", bpb, 14)[0]
            fat_count = bpb[16]
            fat_sectors = struct.unpack_from("<I", bpb, 36)[0]
            self.root_cluster = struct.unpack_from("<I", bpb, 44)[0]
            if (
                bytes_per_sector != SECTOR_SIZE
                or self.sectors_per_cluster == 0
                or self.sectors_per_cluster & (self.sectors_per_cluster - 1)
                or reserved == 0
                or fat_count == 0
                or fat_sectors == 0
                or self.root_cluster < 2
            ):
                raise ValueError("invalid FAT32 geometry")
            self.data_lba = self.partition_lba + reserved + fat_count * fat_sectors
            data_sectors = self.partition_sectors - reserved - fat_count * fat_sectors
            if data_sectors <= 0:
                raise ValueError("FAT32 data region is empty")
            self.last_cluster = data_sectors // self.sectors_per_cluster + 1
            if (self.partition_lba + self.partition_sectors) * SECTOR_SIZE > path.stat().st_size:
                raise ValueError("FAT32 partition extends beyond image")
            image.seek((self.partition_lba + reserved) * SECTOR_SIZE)
            self.fat = image.read(fat_sectors * SECTOR_SIZE)
            if len(self.fat) != fat_sectors * SECTOR_SIZE:
                raise ValueError("truncated FAT32 table")

    def _chain(self, first: int) -> list[int]:
        cluster = first
        seen: set[int] = set()
        chain: list[int] = []
        while 2 <= cluster <= self.last_cluster:
            if cluster in seen:
                raise ValueError("cyclic FAT32 chain")
            seen.add(cluster)
            chain.append(cluster)
            off = cluster * 4
            if off + 4 > len(self.fat):
                raise ValueError("FAT32 chain exceeds table")
            next_cluster = struct.unpack_from("<I", self.fat, off)[0] & 0x0FFFFFFF
            if next_cluster >= 0x0FFFFFF8:
                return chain
            cluster = next_cluster
        raise ValueError("invalid FAT32 chain")

    def _entries(self, first: int):
        lfn: list[tuple[int, str]] = []
        with self.path.open("rb") as image:
            for cluster in self._chain(first):
                lba = self.data_lba + (cluster - 2) * self.sectors_per_cluster
                image.seek(lba * SECTOR_SIZE)
                data = image.read(self.sectors_per_cluster * SECTOR_SIZE)
                for off in range(0, len(data), 32):
                    entry = data[off:off + 32]
                    if entry[0] == 0:
                        return
                    if entry[0] == 0xE5:
                        lfn.clear()
                        continue
                    if entry[11] == 0x0F:
                        units = entry[1:11] + entry[14:26] + entry[28:32]
                        chars = units.decode("utf-16le", errors="replace")
                        lfn.append((entry[0] & 0x1F, chars.split("\x00", 1)[0].replace("\uffff", "")))
                        continue
                    stem = entry[0:8].decode("ascii", errors="replace").rstrip()
                    ext = entry[8:11].decode("ascii", errors="replace").rstrip()
                    short_name = f"{stem}.{ext}" if ext else stem
                    long_name = "".join(part for _, part in sorted(lfn)) if lfn else short_name
                    lfn.clear()
                    if entry[11] & 0x08:
                        continue
                    high = struct.unpack_from("<H", entry, 20)[0]
                    low = struct.unpack_from("<H", entry, 26)[0]
                    yield long_name, short_name, entry[11], (high << 16) | low, struct.unpack_from("<I", entry, 28)[0]

    def file(self, path: str) -> FatFile:
        parts = [part for part in path.split("/") if part]
        if not parts:
            raise ValueError("empty FAT32 path")
        directory = self.root_cluster
        for index, part in enumerate(parts):
            found = next(
                (
                    e for e in self._entries(directory)
                    if e[0].casefold() == part.casefold() or e[1].casefold() == part.casefold()
                ),
                None,
            )
            if found is None:
                raise ValueError(f"FAT32 path missing: {'/'.join(parts[:index + 1])}")
            _, _, attrs, first, size = found
            if index != len(parts) - 1:
                if not attrs & 0x10 or first < 2:
                    raise ValueError(f"FAT32 path is not a directory: {part}")
                directory = first
                continue
            if attrs & 0x10 or first < 2 or size == 0:
                raise ValueError(f"FAT32 path is not a nonempty file: {part}")
            clusters_needed = (size + self.sectors_per_cluster * SECTOR_SIZE - 1) // (
                self.sectors_per_cluster * SECTOR_SIZE
            )
            chain = self._chain(first)
            if len(chain) != clusters_needed:
                raise ValueError(f"FAT32 file chain length mismatch: {part}")
            extents: list[SectorExtent] = []
            sectors_left = (size + SECTOR_SIZE - 1) // SECTOR_SIZE
            for cluster in chain:
                start = self.data_lba + (cluster - 2) * self.sectors_per_cluster
                count = min(sectors_left, self.sectors_per_cluster)
                if extents and extents[-1].end == start:
                    extents[-1] = SectorExtent(extents[-1].start, start + count)
                else:
                    extents.append(SectorExtent(start, start + count))
                sectors_left -= count
            return FatFile(size=size, extents=tuple(extents))
        raise AssertionError("unreachable FAT32 lookup")


def sector_digests(path: Path) -> bytes:
    """Keep a compact per-sector baseline; the 2 GiB image needs 64 MiB RAM."""
    digests = bytearray()
    with path.open("rb") as image:
        while chunk := image.read(1024 * 1024):
            if len(chunk) % SECTOR_SIZE:
                raise ValueError("SD image has a partial sector")
            for off in range(0, len(chunk), SECTOR_SIZE):
                digests.extend(hashlib.blake2b(chunk[off:off + SECTOR_SIZE], digest_size=SECTOR_DIGEST_SIZE).digest())
    return bytes(digests)


def changed_sectors(path: Path, baseline: bytes, allowed: tuple[SectorExtent, ...]) -> tuple[int, list[int]]:
    """Return change count and the first 16 LBAs outside allowed file extents."""
    if len(baseline) != path.stat().st_size // SECTOR_SIZE * SECTOR_DIGEST_SIZE:
        raise ValueError("SD image size changed")
    ordered = sorted(allowed)
    starts = [extent.start for extent in ordered]
    changed = 0
    forbidden: list[int] = []
    with path.open("rb") as image:
        lba = 0
        while chunk := image.read(1024 * 1024):
            for off in range(0, len(chunk), SECTOR_SIZE):
                digest = hashlib.blake2b(chunk[off:off + SECTOR_SIZE], digest_size=SECTOR_DIGEST_SIZE).digest()
                old = baseline[lba * SECTOR_DIGEST_SIZE:(lba + 1) * SECTOR_DIGEST_SIZE]
                if digest != old:
                    changed += 1
                    idx = bisect_right(starts, lba) - 1
                    if (idx < 0 or lba >= ordered[idx].end) and len(forbidden) < 16:
                        forbidden.append(lba)
                lba += 1
    return changed, forbidden


def poison_file_tail(path: Path, fat_file: FatFile, marker: bytes) -> None:
    """Plant a second-boot stale-data sentinel inside a disposable SD image."""
    if not marker or len(marker) > SECTOR_SIZE or fat_file.size < SECTOR_SIZE:
        raise ValueError("invalid boot-log poison marker")
    last_sector = fat_file.extents[-1].end - 1
    with path.open("r+b") as image:
        image.seek(last_sector * SECTOR_SIZE + SECTOR_SIZE - len(marker))
        image.write(marker)
