use crate::delta::{DELTA_FORMAT_VERSION, DELTA_MAGIC, DeltaOp, DeltaPatch, MAX_DELTA_OPS};
use crate::error::{DinopkgError, Result};

pub(crate) fn encode_delta_bytes(patch: &DeltaPatch) -> Result<Vec<u8>> {
    let op_count = u32::try_from(patch.ops.len())
        .map_err(|_| DinopkgError::Delta("too many delta ops".to_owned()))?;
    let mut buf = Vec::new();
    buf.extend_from_slice(&DELTA_MAGIC);
    buf.extend_from_slice(&patch.format_version.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&patch.base_blake3);
    buf.extend_from_slice(&patch.target_blake3);
    buf.extend_from_slice(&patch.target_size.to_le_bytes());
    buf.extend_from_slice(&op_count.to_le_bytes());

    for op in &patch.ops {
        match op {
            DeltaOp::CopyFromBase {
                base_offset,
                len,
                chunk_blake3,
            } => {
                buf.push(0x01);
                buf.extend_from_slice(&base_offset.to_le_bytes());
                buf.extend_from_slice(&len.to_le_bytes());
                buf.extend_from_slice(chunk_blake3);
            }
            DeltaOp::ZstdLiteral {
                raw_len,
                chunk_blake3,
                zstd_data,
            } => {
                let comp_len = u32::try_from(zstd_data.len()).map_err(|_| {
                    DinopkgError::Delta("compressed chunk exceeds u32".to_owned())
                })?;
                buf.push(0x02);
                buf.extend_from_slice(&raw_len.to_le_bytes());
                buf.extend_from_slice(chunk_blake3);
                buf.extend_from_slice(&comp_len.to_le_bytes());
                buf.extend_from_slice(zstd_data);
            }
        }
    }
    Ok(buf)
}

pub(crate) fn decode_delta_bytes(bytes: &[u8]) -> Result<DeltaPatch> {
    if bytes.len() < 84 {
        return Err(DinopkgError::Delta("truncated delta header".to_owned()));
    }
    if bytes[0..4] != DELTA_MAGIC {
        return Err(DinopkgError::Delta(
            "invalid delta magic (expected DPKD)".to_owned(),
        ));
    }
    let format_version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if format_version != DELTA_FORMAT_VERSION {
        return Err(DinopkgError::Delta(format!(
            "unsupported delta version {format_version}"
        )));
    }
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    if flags != 0 {
        return Err(DinopkgError::Delta(format!(
            "unsupported non-zero delta flags {flags:#x}"
        )));
    }
    let base_blake3: [u8; 32] = bytes[8..40].try_into().unwrap();
    let target_blake3: [u8; 32] = bytes[40..72].try_into().unwrap();
    let target_size = u64::from_le_bytes(bytes[72..80].try_into().unwrap());
    let op_count = u32::from_le_bytes(bytes[80..84].try_into().unwrap()) as usize;
    if op_count > MAX_DELTA_OPS {
        return Err(DinopkgError::Delta(format!(
            "op count {op_count} exceeds limit {MAX_DELTA_OPS}"
        )));
    }

    let mut pos = 84usize;
    let mut ops = Vec::with_capacity(op_count.min(4096));
    for _ in 0..op_count {
        let tag = *bytes
            .get(pos)
            .ok_or_else(|| DinopkgError::Delta("unexpected EOF reading op tag".to_owned()))?;
        pos += 1;
        match tag {
            0x01 => {
                if pos + 44 > bytes.len() {
                    return Err(DinopkgError::Delta(
                        "unexpected EOF reading CopyFromBase".to_owned(),
                    ));
                }
                let base_offset = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                let len = u32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().unwrap());
                let chunk_blake3: [u8; 32] = bytes[pos + 12..pos + 44].try_into().unwrap();
                pos += 44;
                ops.push(DeltaOp::CopyFromBase {
                    base_offset,
                    len,
                    chunk_blake3,
                });
            }
            0x02 => {
                if pos + 40 > bytes.len() {
                    return Err(DinopkgError::Delta(
                        "unexpected EOF reading ZstdLiteral header".to_owned(),
                    ));
                }
                let raw_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
                let chunk_blake3: [u8; 32] = bytes[pos + 4..pos + 36].try_into().unwrap();
                let comp_len =
                    u32::from_le_bytes(bytes[pos + 36..pos + 40].try_into().unwrap()) as usize;
                pos += 40;
                let end = pos
                    .checked_add(comp_len)
                    .ok_or_else(|| DinopkgError::Delta("literal length overflow".to_owned()))?;
                if end > bytes.len() {
                    return Err(DinopkgError::Delta(
                        "unexpected EOF reading ZstdLiteral payload".to_owned(),
                    ));
                }
                let zstd_data = bytes[pos..end].to_vec();
                pos = end;
                ops.push(DeltaOp::ZstdLiteral {
                    raw_len,
                    chunk_blake3,
                    zstd_data,
                });
            }
            other => {
                return Err(DinopkgError::Delta(format!(
                    "unknown delta op tag {other:#x}"
                )));
            }
        }
    }

    if pos != bytes.len() {
        return Err(DinopkgError::Delta(
            "trailing bytes after delta op stream".to_owned(),
        ));
    }

    Ok(DeltaPatch {
        format_version,
        base_blake3,
        target_blake3,
        target_size,
        ops,
    })
}
