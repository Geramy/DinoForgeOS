//! Low-level ASN.1 DER and PEM encoding helpers for EC keys, signatures, and PKCS#10 CSRs.

use base64::Engine as _;
use der::Encode;
use der::asn1::{ObjectIdentifier, Utf8StringRef};

use crate::error::{CliError, Result};

pub(super) fn encode_rdn(oid: &ObjectIdentifier, value: &str) -> Result<Vec<u8>> {
    let val_utf8 = Utf8StringRef::new(value).map_err(der_err)?;
    let mut atv = Vec::new();
    atv.extend_from_slice(&oid.to_der().map_err(der_err)?);
    atv.extend_from_slice(&val_utf8.to_der().map_err(der_err)?);
    let atv_seq = der_wrap_sequence(&atv);
    Ok(der_wrap_tag(0x31, &atv_seq))
}

pub(super) fn der_err(e: der::Error) -> CliError {
    CliError::InvalidArg(format!("ASN.1 DER encoding error: {e}"))
}

pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(core::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub(super) fn der_wrap_sequence(content: &[u8]) -> Vec<u8> {
    der_wrap_tag(0x30, content)
}

pub(super) fn der_wrap_explicit(tag_num: u8, content: &[u8]) -> Vec<u8> {
    der_wrap_tag(0xA0 | tag_num, content)
}

pub(super) fn der_wrap_tag(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        let b = (len as u32).to_be_bytes();
        out.extend_from_slice(&b[1..4]);
    }
    out.extend_from_slice(content);
    out
}

pub(super) fn encode_der_ecdsa_sig(r_be: &[u8], s_be: &[u8]) -> Vec<u8> {
    let r_der = encode_der_uint(r_be);
    let s_der = encode_der_uint(s_be);
    let mut body = Vec::with_capacity(r_der.len() + s_der.len());
    body.extend_from_slice(&r_der);
    body.extend_from_slice(&s_der);
    der_wrap_sequence(&body)
}

fn encode_der_uint(be: &[u8]) -> Vec<u8> {
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    let trimmed = if first_nz == be.len() {
        &[0u8][..]
    } else {
        &be[first_nz..]
    };
    let mut body = Vec::with_capacity(1 + trimmed.len());
    if (trimmed[0] & 0x80) != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    der_wrap_tag(0x02, &body)
}
