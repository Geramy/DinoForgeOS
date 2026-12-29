// dinoforge-sched-finalize.cpp
//
// Post-link ELF64 finalizer for `.dinoforge.sched.{crit,sp,meta}` -> `.dinoforge.sched` (`DFSC` v1).
// Used by `ports/rust-dinoforge/bin/dinoforge-lld` (wrapping stock `rust-lld` / `ld.lld`)
// and standalone host `-fpass-plugin` builds so emitted ELF64 binaries carry a valid,
// sorted, non-overlapping, CRC32C-verified `.dinoforge.sched` section audited by
// `dinoforge/kernel/core/src/elf_audit.rs`.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr uint32_t DF_SCHED_MAGIC = 0x43534644u; // "DFSC" LE
constexpr uint16_t DF_SCHED_VERSION = 1;
constexpr uint16_t DF_SCHED_HEADER_SIZE = 64;
constexpr uint32_t DF_SCHED_CHECKSUM_OFF = 36;

constexpr uint32_t DF_FLAG_COOP_YIELD = 1u << 0;
constexpr uint32_t DF_FLAG_CRITICAL_SECTIONS = 1u << 1;
constexpr uint32_t DF_FLAG_PIE_RELATIVE = 1u << 2;
constexpr uint32_t DF_FLAG_HAS_SAFE_POINTS = 1u << 3;
constexpr uint32_t DF_FLAG_VALID_MASK = 0x1Fu;

constexpr uint32_t DF_CRIT_VALID_MASK = 0x0Fu;
constexpr uint32_t DF_SP_VALID_MASK = 0x07u;

[[maybe_unused]] constexpr uint16_t DF_ET_EXEC = 2;
constexpr uint16_t DF_ET_DYN = 3;
constexpr uint32_t DF_PT_LOAD = 1;
constexpr uint32_t DF_PF_X = 1;
constexpr uint32_t DF_SHT_NULL = 0;
constexpr uint32_t DF_SHT_PROGBITS = 1;
constexpr uint32_t DF_SHT_STRTAB = 3;
constexpr uint64_t DF_SHF_ALLOC = 2;

struct CritRange {
  uint64_t start_pc;
  uint64_t end_pc;
  uint32_t flags;
  uint32_t max_cycles_hint;
};

struct SafePoint {
  uint64_t pc;
  uint32_t cost_hint;
  uint32_t flags;
};

struct ExecSegment {
  uint64_t vaddr;
  uint64_t memsz;
};

uint16_t readU16(const uint8_t *p) {
  return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t readU32(const uint8_t *p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readU64(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i)
    v |= static_cast<uint64_t>(p[i]) << (i * 8);
  return v;
}

void writeU16(uint8_t *p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFu);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void writeU32(uint8_t *p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFu);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
  p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void writeU64(uint8_t *p, uint64_t v) {
  for (int i = 0; i < 8; ++i)
    p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}

uint32_t crc32cSchedSection(const std::vector<uint8_t> &buf) {
  constexpr uint32_t Poly = 0x82F63B78u;
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < buf.size(); ++i) {
    uint8_t b =
        (i >= DF_SCHED_CHECKSUM_OFF && i < DF_SCHED_CHECKSUM_OFF + 4) ? 0 : buf[i];
    crc ^= b;
    for (int bit = 0; bit < 8; ++bit) {
      if (crc & 1u)
        crc = (crc >> 1) ^ Poly;
      else
        crc >>= 1;
    }
  }
  return crc ^ 0xFFFFFFFFu;
}

bool inExecSegments(uint64_t pc, const std::vector<ExecSegment> &segs) {
  if (segs.empty())
    return pc != 0;
  for (const auto &s : segs) {
    if (pc >= s.vaddr && pc < s.vaddr + s.memsz)
      return true;
  }
  return false;
}

} // namespace

int main(int argc, char **argv) {
  bool verbose = false;
  std::string path;
  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--verbose") == 0 ||
        std::strcmp(argv[i], "-v") == 0) {
      verbose = true;
    } else if (path.empty()) {
      path = argv[i];
    } else {
      std::cerr << "Usage: " << argv[0] << " [--verbose] <elf64-binary>\n";
      return 2;
    }
  }
  if (path.empty()) {
    std::cerr << "Usage: " << argv[0] << " [--verbose] <elf64-binary>\n";
    return 2;
  }

  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) {
    std::cerr << "dinoforge-sched-finalize: failed to open " << path << "\n";
    return 1;
  }
  std::vector<uint8_t> elf((std::istreambuf_iterator<char>(ifs)),
                           std::istreambuf_iterator<char>());
  ifs.close();

  if (elf.size() < 64 || elf[0] != 0x7F || elf[1] != 'E' || elf[2] != 'L' ||
      elf[3] != 'F' || elf[4] != 2 || elf[5] != 1) {
    std::cerr << "dinoforge-sched-finalize: not a little-endian ELF64 file\n";
    return 1;
  }

  uint16_t e_type = readU16(&elf[16]);
  uint64_t e_phoff = readU64(&elf[32]);
  uint64_t e_shoff = readU64(&elf[40]);
  uint16_t e_phentsize = readU16(&elf[54]);
  uint16_t e_phnum = readU16(&elf[56]);
  uint16_t e_shentsize = readU16(&elf[58]);
  uint16_t e_shnum = readU16(&elf[60]);
  uint16_t e_shstrndx = readU16(&elf[62]);

  if (e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 ||
      e_shstrndx >= e_shnum ||
      e_shoff + static_cast<uint64_t>(e_shnum) * e_shentsize > elf.size()) {
    if (verbose)
      std::cerr << "dinoforge-sched-finalize: no section table, skipping\n";
    return 0;
  }

  std::vector<ExecSegment> execSegs;
  uint64_t minLoadVaddr = UINT64_MAX;
  if (e_phoff > 0 && e_phentsize >= 56 &&
      e_phoff + static_cast<uint64_t>(e_phnum) * e_phentsize <= elf.size()) {
    for (uint16_t i = 0; i < e_phnum; ++i) {
      const uint8_t *ph = &elf[e_phoff + static_cast<size_t>(i) * e_phentsize];
      if (readU32(ph) != DF_PT_LOAD)
        continue;
      uint32_t flags = readU32(ph + 4);
      uint64_t vaddr = readU64(ph + 16);
      uint64_t memsz = readU64(ph + 40);
      if (vaddr < minLoadVaddr)
        minLoadVaddr = vaddr;
      if (flags & DF_PF_X)
        execSegs.push_back({vaddr, memsz});
    }
  }
  if (minLoadVaddr == UINT64_MAX)
    minLoadVaddr = 0;

  const uint8_t *shstrHdr =
      &elf[e_shoff + static_cast<size_t>(e_shstrndx) * e_shentsize];
  uint64_t shstrOff = readU64(shstrHdr + 24);
  uint64_t shstrSize = readU64(shstrHdr + 32);
  if (shstrOff + shstrSize > elf.size()) {
    std::cerr << "dinoforge-sched-finalize: invalid .shstrtab\n";
    return 1;
  }

  auto secName = [&](uint32_t nameOff) -> std::string {
    if (nameOff >= shstrSize)
      return "";
    const char *s = reinterpret_cast<const char *>(&elf[shstrOff + nameOff]);
    size_t maxLen = static_cast<size_t>(shstrSize - nameOff);
    size_t len = strnlen(s, maxLen);
    return std::string(s, len);
  };

  std::vector<CritRange> crits;
  std::vector<SafePoint> sps;
  uint32_t workloadClass = 0;
  uint32_t graceHintNs = 25000;
  uint32_t metaFlags = 0;
  bool foundAnyInput = false;
  int existingSchedIdx = -1;
  std::vector<int> stripIndices;

  for (uint16_t i = 0; i < e_shnum; ++i) {
    const uint8_t *sh = &elf[e_shoff + static_cast<size_t>(i) * e_shentsize];
    uint32_t nameOff = readU32(sh);
    uint32_t shType = readU32(sh + 4);
    uint64_t off = readU64(sh + 24);
    uint64_t sz = readU64(sh + 32);
    std::string name = secName(nameOff);
    if (name == ".dinoforge.sched") {
      existingSchedIdx = i;
      continue;
    }
    if (shType == DF_SHT_NULL || off + sz > elf.size())
      continue;

    if (name == ".dinoforge.sched.crit") {
      foundAnyInput = true;
      stripIndices.push_back(i);
      for (uint64_t p = 0; p + 24 <= sz; p += 24) {
        const uint8_t *rec = &elf[off + p];
        uint64_t startPc = readU64(rec);
        uint64_t endPc = readU64(rec + 8);
        uint32_t cflags = readU32(rec + 16) & DF_CRIT_VALID_MASK;
        uint32_t maxCyc = readU32(rec + 20);
        if (startPc == 0 || endPc <= startPc || (endPc - startPc) > 0x100000ull)
          continue;
        if (!inExecSegments(startPc, execSegs))
          continue;
        crits.push_back({startPc, endPc, cflags, maxCyc});
      }
    } else if (name == ".dinoforge.sched.sp") {
      foundAnyInput = true;
      stripIndices.push_back(i);
      for (uint64_t p = 0; p + 16 <= sz; p += 16) {
        const uint8_t *rec = &elf[off + p];
        uint64_t pc = readU64(rec);
        uint32_t cost = readU32(rec + 8);
        uint32_t sflags = readU32(rec + 12) & DF_SP_VALID_MASK;
        if (pc == 0 || !inExecSegments(pc, execSegs))
          continue;
        sps.push_back({pc, cost, sflags});
      }
    } else if (name == ".dinoforge.sched.meta") {
      foundAnyInput = true;
      stripIndices.push_back(i);
      for (uint64_t p = 0; p + 12 <= sz; p += 12) {
        const uint8_t *rec = &elf[off + p];
        uint32_t wc = readU32(rec);
        uint32_t gh = readU32(rec + 4);
        uint32_t fl = readU32(rec + 8) & DF_FLAG_VALID_MASK;
        if (wc <= 5 && wc != 0 && workloadClass == 0)
          workloadClass = wc;
        if (gh > graceHintNs)
          graceHintNs = gh;
        metaFlags |= fl;
      }
    }
  }

  if (!foundAnyInput) {
    if (verbose)
      std::cerr << "dinoforge-sched-finalize: no .dinoforge.sched.* sections\n";
    return 0;
  }

  // Sort & merge overlapping or adjacent critical ranges.
  std::sort(crits.begin(), crits.end(), [](const CritRange &a, const CritRange &b) {
    if (a.start_pc != b.start_pc)
      return a.start_pc < b.start_pc;
    return a.end_pc < b.end_pc;
  });
  std::vector<CritRange> mergedCrits;
  for (const auto &r : crits) {
    if (mergedCrits.empty() || r.start_pc > mergedCrits.back().end_pc) {
      mergedCrits.push_back(r);
    } else {
      mergedCrits.back().end_pc = std::max(mergedCrits.back().end_pc, r.end_pc);
      mergedCrits.back().flags |= r.flags;
      mergedCrits.back().max_cycles_hint =
          std::max(mergedCrits.back().max_cycles_hint, r.max_cycles_hint);
    }
  }

  // Sort, deduplicate, and exclude safe points inside any [start_pc, end_pc).
  std::sort(sps.begin(), sps.end(), [](const SafePoint &a, const SafePoint &b) {
    return a.pc < b.pc;
  });
  std::vector<SafePoint> validSps;
  size_t ri = 0;
  for (const auto &sp : sps) {
    if (!validSps.empty() && validSps.back().pc == sp.pc) {
      validSps.back().flags |= sp.flags;
      validSps.back().cost_hint = std::min(validSps.back().cost_hint, sp.cost_hint);
      continue;
    }
    while (ri < mergedCrits.size() && mergedCrits[ri].end_pc <= sp.pc)
      ++ri;
    if (ri < mergedCrits.size() && sp.pc >= mergedCrits[ri].start_pc &&
        sp.pc < mergedCrits[ri].end_pc) {
      continue;
    }
    validSps.push_back(sp);
  }

  uint32_t critOff = mergedCrits.empty() ? 0u : DF_SCHED_HEADER_SIZE;
  uint32_t critBytes = static_cast<uint32_t>(mergedCrits.size() * 24u);
  uint32_t spOff = validSps.empty() ? 0u : (DF_SCHED_HEADER_SIZE + critBytes);
  uint32_t spBytes = static_cast<uint32_t>(validSps.size() * 16u);
  uint32_t totalSize = DF_SCHED_HEADER_SIZE + critBytes + spBytes;

  uint32_t hdrFlags = (metaFlags & DF_FLAG_VALID_MASK) | DF_FLAG_COOP_YIELD;
  if (!mergedCrits.empty())
    hdrFlags |= DF_FLAG_CRITICAL_SECTIONS;
  else
    hdrFlags &= ~DF_FLAG_CRITICAL_SECTIONS;
  if (!validSps.empty())
    hdrFlags |= DF_FLAG_HAS_SAFE_POINTS;
  else
    hdrFlags &= ~DF_FLAG_HAS_SAFE_POINTS;
  bool isPie = (e_type == DF_ET_DYN);
  if (isPie)
    hdrFlags |= DF_FLAG_PIE_RELATIVE;
  uint64_t baseVaddr = isPie ? 0ull : minLoadVaddr;
  if (workloadClass > 5)
    workloadClass = 0;

  std::vector<uint8_t> schedBuf(totalSize, 0);
  writeU32(&schedBuf[0], DF_SCHED_MAGIC);
  writeU16(&schedBuf[4], DF_SCHED_VERSION);
  writeU16(&schedBuf[6], DF_SCHED_HEADER_SIZE);
  writeU32(&schedBuf[8], hdrFlags);
  writeU32(&schedBuf[12], workloadClass);
  writeU32(&schedBuf[16], critOff);
  writeU32(&schedBuf[20], static_cast<uint32_t>(mergedCrits.size()));
  writeU32(&schedBuf[24], spOff);
  writeU32(&schedBuf[28], static_cast<uint32_t>(validSps.size()));
  writeU32(&schedBuf[32], totalSize);
  writeU32(&schedBuf[36], 0);
  writeU64(&schedBuf[40], baseVaddr);
  writeU32(&schedBuf[48], graceHintNs);
  writeU32(&schedBuf[52], 0);
  writeU64(&schedBuf[56], 0);

  for (size_t i = 0; i < mergedCrits.size(); ++i) {
    uint8_t *dst = &schedBuf[critOff + i * 24];
    writeU64(dst, mergedCrits[i].start_pc);
    writeU64(dst + 8, mergedCrits[i].end_pc);
    writeU32(dst + 16, mergedCrits[i].flags);
    writeU32(dst + 20, mergedCrits[i].max_cycles_hint);
  }
  for (size_t i = 0; i < validSps.size(); ++i) {
    uint8_t *dst = &schedBuf[spOff + i * 16];
    writeU64(dst, validSps[i].pc);
    writeU32(dst + 8, validSps[i].cost_hint);
    writeU32(dst + 12, validSps[i].flags);
  }

  uint32_t csum = crc32cSchedSection(schedBuf);
  writeU32(&schedBuf[DF_SCHED_CHECKSUM_OFF], csum);

  // Append `.dinoforge.sched` + updated `.shstrtab` + updated section headers
  // cleanly at the tail of the ELF64 file (never disturbing PT_LOAD offsets).
  auto align8 = [&](size_t v) { return (v + 7u) & ~size_t(7u); };

  // Build updated section header table (stripping temporary .dinoforge.sched.*).
  std::vector<std::array<uint8_t, 64>> newShdrs;
  std::vector<uint8_t> newShstrtab;
  std::vector<std::pair<uint16_t, std::string>> keepSections;
  uint16_t newShstrIdx = 0;

  for (uint16_t i = 0; i < e_shnum; ++i) {
    if (std::find(stripIndices.begin(), stripIndices.end(), static_cast<int>(i)) !=
        stripIndices.end()) {
      continue;
    }
    const uint8_t *sh = &elf[e_shoff + static_cast<size_t>(i) * e_shentsize];
    std::array<uint8_t, 64> entry{};
    std::memcpy(entry.data(), sh, 64);
    std::string name = secName(readU32(sh));
    if (i == e_shstrndx)
      newShstrIdx = static_cast<uint16_t>(newShdrs.size());
    keepSections.push_back({static_cast<uint16_t>(newShdrs.size()), name});
    newShdrs.push_back(entry);
  }

  // Remap sh_link / sh_info indices cleanly if sections were stripped.
  std::vector<uint16_t> oldToNew(e_shnum, 0);
  uint16_t nextIdx = 0;
  for (uint16_t i = 0; i < e_shnum; ++i) {
    if (std::find(stripIndices.begin(), stripIndices.end(), static_cast<int>(i)) !=
        stripIndices.end()) {
      oldToNew[i] = 0;
    } else {
      oldToNew[i] = nextIdx++;
    }
  }
  for (size_t ni = 0; ni < newShdrs.size(); ++ni) {
    uint32_t shType = readU32(newShdrs[ni].data() + 4);
    uint32_t shLink = readU32(newShdrs[ni].data() + 40);
    if (shLink < e_shnum)
      writeU32(newShdrs[ni].data() + 40, oldToNew[shLink]);
    if (shType == 4 /* SHT_RELA */ || shType == 9 /* SHT_REL */) {
      uint32_t shInfo = readU32(newShdrs[ni].data() + 44);
      if (shInfo < e_shnum)
        writeU32(newShdrs[ni].data() + 44, oldToNew[shInfo]);
    }
  }

  // Append sched payload at aligned end of file.
  elf.resize(align8(elf.size()), 0);
  uint64_t newSchedOff = elf.size();
  elf.insert(elf.end(), schedBuf.begin(), schedBuf.end());

  uint32_t schedNameOff = 0;
  if (existingSchedIdx >= 0) {
    uint16_t mapped = oldToNew[existingSchedIdx];
    writeU32(newShdrs[mapped].data() + 4, DF_SHT_PROGBITS);
    writeU64(newShdrs[mapped].data() + 8, DF_SHF_ALLOC);
    writeU64(newShdrs[mapped].data() + 24, newSchedOff);
    writeU64(newShdrs[mapped].data() + 32, schedBuf.size());
    writeU64(newShdrs[mapped].data() + 48, 8);
  } else {
    // Copy original .shstrtab bytes, append ".dinoforge.sched\0".
    newShstrtab.assign(elf.begin() + shstrOff, elf.begin() + shstrOff + shstrSize);
    schedNameOff = static_cast<uint32_t>(newShstrtab.size());
    const char *sname = ".dinoforge.sched";
    newShstrtab.insert(newShstrtab.end(), sname, sname + std::strlen(sname) + 1);

    elf.resize(align8(elf.size()), 0);
    uint64_t newShstrOff = elf.size();
    elf.insert(elf.end(), newShstrtab.begin(), newShstrtab.end());
    writeU32(newShdrs[newShstrIdx].data() + 4, DF_SHT_STRTAB);
    writeU64(newShdrs[newShstrIdx].data() + 24, newShstrOff);
    writeU64(newShdrs[newShstrIdx].data() + 32, newShstrtab.size());

    std::array<uint8_t, 64> schedShdr{};
    writeU32(schedShdr.data(), schedNameOff);
    writeU32(schedShdr.data() + 4, DF_SHT_PROGBITS);
    writeU64(schedShdr.data() + 8, DF_SHF_ALLOC);
    writeU64(schedShdr.data() + 16, 0);
    writeU64(schedShdr.data() + 24, newSchedOff);
    writeU64(schedShdr.data() + 32, schedBuf.size());
    writeU64(schedShdr.data() + 48, 8);
    newShdrs.push_back(schedShdr);
  }

  elf.resize(align8(elf.size()), 0);
  uint64_t newShoff = elf.size();
  for (const auto &sh : newShdrs)
    elf.insert(elf.end(), sh.begin(), sh.end());

  writeU64(&elf[40], newShoff);
  writeU16(&elf[58], 64);
  writeU16(&elf[60], static_cast<uint16_t>(newShdrs.size()));
  writeU16(&elf[62], newShstrIdx);

  std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
  if (!ofs) {
    std::cerr << "dinoforge-sched-finalize: failed to write " << path << "\n";
    return 1;
  }
  ofs.write(reinterpret_cast<const char *>(elf.data()),
            static_cast<std::streamsize>(elf.size()));
  ofs.close();

  if (verbose) {
    std::cout << "[dinoforge-sched-finalize] " << path << ": crit="
              << mergedCrits.size() << " sp=" << validSps.size()
              << " size=" << totalSize << "B crc32c=0x" << std::hex << csum
              << std::dec << "\n";
  }
  return 0;
}
