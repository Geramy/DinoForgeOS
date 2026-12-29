use alloc::vec;
use alloc::vec::Vec;

use runtime_abi::elf_sig::{
    DINO_ELF_PT_LOAD_COVERAGE_DOMAIN, DINO_SIG_END_MAGIC, DINO_SIG_FLAG_DIGEST_SHA384,
    DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE, DINO_SIG_FOOTER_LEN, DINO_SIG_HEADER_LEN,
    DINO_SIG_MAX_ENVELOPE_BYTES, DINOFORGE_SIG_SECTION_NAME, DinoSigParseError, ElfSigLocation,
    parse_envelope,
};
use sha2::{Digest, Sha384};

use super::types::{DsoAttestation, DsoSigError, DsoVerifyConfig};
use super::verify::{enforce_unsigned, verify_elf64_dso_bytes, verify_parsed_sig_and_policy};

const MAX_NON_DIGEST_STREAM_BYTES: usize = 64 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 32 * 1024;

/// Verifies a `DinoFS` ELF64 DSO via bounded-memory streaming reads (safe for large DSOs such as
/// 150 MiB `libxul.so` when signed with `DINO_SIG_FLAG_DIGEST_SHA384`).
pub fn verify_elf64_dso_stream<R>(
    file_len: u64,
    hdr_prefix: &[u8],
    mut read_at: R,
    cfg: &DsoVerifyConfig,
) -> Result<DsoAttestation, DsoSigError>
where
    R: FnMut(u64, &mut [u8]) -> Result<usize, isize>,
{
    if !cfg.enabled {
        return Ok(DsoAttestation::unsigned_dev());
    }

    if file_len <= hdr_prefix.len() as u64 {
        return verify_elf64_dso_bytes(&hdr_prefix[..file_len as usize], cfg);
    }

    if hdr_prefix.len() < 64 || hdr_prefix[0..4] != [0x7F, b'E', b'L', b'F'] || hdr_prefix[4] != 2 {
        return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::InvalidElf));
    }

    // Always inspect section table / EOF trailer BEFORE reading full `.text`/`.rodata` so
    // unsigned libraries in `UnlockedDev` bypass multi-megabyte reads and heap allocations.
    let sig_lookup = locate_sig_streaming(file_len, hdr_prefix, &mut read_at)?;
    let Some((sig_loc, env_bytes)) = sig_lookup else {
        return enforce_unsigned(cfg);
    };
    let parsed = parse_envelope(&env_bytes)?;

    if (parsed.header.flags & DINO_SIG_FLAG_DIGEST_SHA384) == 0 {
        let total = usize::try_from(file_len)
            .ok()
            .filter(|&v| v <= MAX_NON_DIGEST_STREAM_BYTES)
            .ok_or(DsoSigError::MalformedEnvelope(DinoSigParseError::TooLarge))?;
        let mut buf = vec![0u8; total];
        let copy_n = hdr_prefix.len().min(total);
        buf[..copy_n].copy_from_slice(&hdr_prefix[..copy_n]);
        let mut pos = copy_n;
        while pos < total {
            let want = (total - pos).min(STREAM_CHUNK_BYTES);
            let n = read_at(pos as u64, &mut buf[pos..pos + want]).map_err(DsoSigError::IoError)?;
            if n == 0 {
                return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::InvalidElf));
            }
            pos += n;
        }
        return verify_elf64_dso_bytes(&buf, cfg);
    }

    let mut hasher = Sha384::new();
    let covered_len = stream_covered_sha384(
        file_len,
        hdr_prefix,
        sig_loc,
        parsed.header.flags,
        &mut read_at,
        &mut hasher,
    )?;
    if covered_len != parsed.header.payload_len {
        return Err(DsoSigError::PayloadLengthMismatch {
            expected: parsed.header.payload_len,
            actual: covered_len,
        });
    }
    let digest: [u8; 48] = hasher.finalize().into();
    verify_parsed_sig_and_policy(cfg, &parsed, &digest)
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_exact_at<R>(mut read_at: R, offset: u64, out: &mut [u8]) -> Result<(), DsoSigError>
where
    R: FnMut(u64, &mut [u8]) -> Result<usize, isize>,
{
    let mut pos = 0usize;
    while pos < out.len() {
        let n = read_at(offset + pos as u64, &mut out[pos..]).map_err(DsoSigError::IoError)?;
        if n == 0 {
            return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::InvalidElf));
        }
        pos += n;
    }
    Ok(())
}

fn locate_sig_streaming<R>(
    file_len: u64,
    hdr_prefix: &[u8],
    mut read_at: R,
) -> Result<Option<(ElfSigLocation, Vec<u8>)>, DsoSigError>
where
    R: FnMut(u64, &mut [u8]) -> Result<usize, isize>,
{
    const SHT_NOBITS: u32 = 8;
    const MAX_SHDRS: usize = 512;

    let e_shoff = read_u64_le(hdr_prefix, 40).unwrap_or(0);
    let e_shentsize = read_u16_le(hdr_prefix, 58).unwrap_or(0) as usize;
    let e_shnum = read_u16_le(hdr_prefix, 60).unwrap_or(0) as usize;
    let e_shstrndx = read_u16_le(hdr_prefix, 62).unwrap_or(0) as usize;

    if e_shoff != 0 && e_shentsize >= 64 && e_shnum > 0 && e_shstrndx < e_shnum.min(MAX_SHDRS) {
        let shnum = e_shnum.min(MAX_SHDRS);
        let sh_bytes_len = shnum * e_shentsize;
        if e_shoff.saturating_add(sh_bytes_len as u64) > file_len {
            return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::InvalidElf));
        }
        let mut shdrs = vec![0u8; sh_bytes_len];
        read_exact_at(&mut read_at, e_shoff, &mut shdrs)?;

        let shstr_hdr = e_shstrndx * e_shentsize;
        let shstr_type = read_u32_le(&shdrs, shstr_hdr + 4).unwrap_or(0);
        if shstr_type != SHT_NOBITS {
            let shstr_off = read_u64_le(&shdrs, shstr_hdr + 24).unwrap_or(0);
            let shstr_size = read_u64_le(&shdrs, shstr_hdr + 32).unwrap_or(0) as usize;
            if shstr_size > 1024 * 1024 || shstr_off.saturating_add(shstr_size as u64) > file_len {
                return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::InvalidElf));
            }
            let mut shstrtab = vec![0u8; shstr_size];
            read_exact_at(&mut read_at, shstr_off, &mut shstrtab)?;

            let target = DINOFORGE_SIG_SECTION_NAME.as_bytes();
            for idx in 0..shnum {
                let sh = idx * e_shentsize;
                let sh_name = read_u32_le(&shdrs, sh).unwrap_or(u32::MAX) as usize;
                let Some(tail) = shstrtab.get(sh_name..) else {
                    continue;
                };
                if tail.len() <= target.len()
                    || tail[..target.len()] != *target
                    || tail[target.len()] != 0
                {
                    continue;
                }
                let sh_type = read_u32_le(&shdrs, sh + 4).unwrap_or(0);
                if sh_type == SHT_NOBITS {
                    return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::TooShort));
                }
                let sec_off = read_u64_le(&shdrs, sh + 24).unwrap_or(0);
                let sec_size = read_u64_le(&shdrs, sh + 32).unwrap_or(0);
                if sec_size > DINO_SIG_MAX_ENVELOPE_BYTES as u64
                    || sec_off.saturating_add(sec_size) > file_len
                {
                    return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::TooLarge));
                }
                let mut env_bytes = vec![0u8; sec_size as usize];
                read_exact_at(&mut read_at, sec_off, &mut env_bytes)?;
                return Ok(Some((
                    ElfSigLocation::Section {
                        offset: sec_off as usize,
                        size: sec_size as usize,
                    },
                    env_bytes,
                )));
            }
        }
    }

    let min_len = (DINO_SIG_HEADER_LEN + DINO_SIG_FOOTER_LEN) as u64;
    if file_len >= min_len {
        let mut footer = [0u8; DINO_SIG_FOOTER_LEN];
        read_exact_at(&mut read_at, file_len - DINO_SIG_FOOTER_LEN as u64, &mut footer)?;
        if footer[8..] == DINO_SIG_END_MAGIC {
            let total_len = u64::from_le_bytes(footer[0..8].try_into().unwrap());
            if total_len < min_len
                || total_len > file_len
                || total_len > DINO_SIG_MAX_ENVELOPE_BYTES as u64
            {
                return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::BadFooter));
            }
            let offset = (file_len - total_len) as usize;
            let mut env_bytes = vec![0u8; total_len as usize];
            read_exact_at(&mut read_at, offset as u64, &mut env_bytes)?;
            return Ok(Some((
                ElfSigLocation::AttachedTrailer {
                    offset,
                    size: total_len as usize,
                },
                env_bytes,
            )));
        }
    }

    Ok(None)
}

fn stream_range_sha384<R>(
    mut offset: u64,
    end: u64,
    read_at: &mut R,
    hasher: &mut Sha384,
) -> Result<u64, DsoSigError>
where
    R: FnMut(u64, &mut [u8]) -> Result<usize, isize>,
{
    let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    while offset < end {
        let want = ((end - offset) as usize).min(STREAM_CHUNK_BYTES);
        read_exact_at(&mut *read_at, offset, &mut chunk[..want])?;
        hasher.update(&chunk[..want]);
        offset += want as u64;
        total += want as u64;
    }
    Ok(total)
}

fn stream_covered_sha384<R>(
    file_len: u64,
    hdr_prefix: &[u8],
    sig_loc: ElfSigLocation,
    flags: u32,
    mut read_at: R,
    hasher: &mut Sha384,
) -> Result<u64, DsoSigError>
where
    R: FnMut(u64, &mut [u8]) -> Result<usize, isize>,
{
    let (sig_off, sig_size) = match sig_loc {
        ElfSigLocation::Section { offset, size }
        | ElfSigLocation::AttachedTrailer { offset, size } => (offset as u64, size as u64),
    };
    let sig_end = sig_off.saturating_add(sig_size);
    if sig_end > file_len {
        return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::InvalidElf));
    }

    if (flags & DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE) == 0 {
        let mut total = 0u64;
        total += stream_range_sha384(0, sig_off, &mut read_at, hasher)?;
        total += stream_range_sha384(sig_end, file_len, &mut read_at, hasher)?;
        return Ok(total);
    }

    let e_phoff = read_u64_le(hdr_prefix, 32).unwrap_or(0);
    let e_phentsize = read_u16_le(hdr_prefix, 54).unwrap_or(0) as usize;
    let e_phnum = read_u16_le(hdr_prefix, 56).unwrap_or(0) as usize;
    if e_phentsize < 56 {
        return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::InvalidElf));
    }
    let ph_len = e_phnum * e_phentsize;
    if e_phoff.saturating_add(ph_len as u64) > file_len {
        return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::InvalidElf));
    }
    let mut ph_table = vec![0u8; ph_len];
    read_exact_at(&mut read_at, e_phoff, &mut ph_table)?;

    let mut total = 0u64;
    hasher.update(DINO_ELF_PT_LOAD_COVERAGE_DOMAIN);
    total += DINO_ELF_PT_LOAD_COVERAGE_DOMAIN.len() as u64;
    hasher.update(&hdr_prefix[0..40]);
    total += 40;
    hasher.update(&hdr_prefix[48..58]);
    total += 10;
    if !ph_table.is_empty() {
        hasher.update(&ph_table);
        total += ph_table.len() as u64;
    }

    const PT_LOAD: u32 = 1;
    for idx in 0..e_phnum.min(64) {
        let ph = idx * e_phentsize;
        if read_u32_le(&ph_table, ph).unwrap_or(0) != PT_LOAD {
            continue;
        }
        let p_offset = read_u64_le(&ph_table, ph + 8).unwrap_or(0);
        let p_filesz = read_u64_le(&ph_table, ph + 32).unwrap_or(0);
        if p_filesz == 0 {
            continue;
        }
        let seg_end = p_offset.saturating_add(p_filesz);
        if seg_end > file_len {
            return Err(DsoSigError::MalformedEnvelope(DinoSigParseError::InvalidElf));
        }
        if seg_end <= sig_off || p_offset >= sig_end {
            total += stream_range_sha384(p_offset, seg_end, &mut read_at, hasher)?;
        } else {
            if p_offset < sig_off {
                total += stream_range_sha384(p_offset, sig_off, &mut read_at, hasher)?;
            }
            if seg_end > sig_end {
                total += stream_range_sha384(sig_end, seg_end, &mut read_at, hasher)?;
            }
        }
    }

    Ok(total)
}
