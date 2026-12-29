//! ASN.1 DER and PEM encoders for X.509 Tier-3 certificates, CRLs, and ECDSA signatures.

use std::time::Duration;

use base64::Engine as _;
use der::Encode;
use der::asn1::{
    BitStringRef, GeneralizedTime, ObjectIdentifier, OctetStringRef, UintRef, UtcTime,
    Utf8StringRef,
};
use dinopkg_core::x509_pki::{OID_DINOFORGE_TIER_3, OID_KP_CODE_SIGNING};

use crate::error::{AdminError, Result};

const OID_CN: &str = "2.5.4.3";
const OID_ORG: &str = "2.5.4.10";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_SECP384R1: &str = "1.3.132.0.34";
pub(super) const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";

const OID_EXT_KEY_USAGE: &str = "2.5.29.15";
const OID_EXT_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_EXT_CRL_NUMBER: &str = "2.5.29.20";
const OID_EXT_CERT_POLICIES: &str = "2.5.29.32";
const OID_EXT_EKU: &str = "2.5.29.37";

pub(super) fn encode_ecdsa_sig_der(r: &[u8], s: &[u8]) -> Result<Vec<u8>> {
    let r_u = UintRef::new(r).map_err(|e| AdminError::InvalidInput(e.to_string()))?;
    let s_u = UintRef::new(s).map_err(|e| AdminError::InvalidInput(e.to_string()))?;
    let mut body = r_u.to_der().map_err(|e| AdminError::InvalidInput(e.to_string()))?;
    body.extend_from_slice(&s_u.to_der().map_err(|e| AdminError::InvalidInput(e.to_string()))?);
    Ok(der_tlv(0x30, &body))
}

fn encode_oid(oid_str: &str) -> Result<Vec<u8>> {
    let oid = ObjectIdentifier::new(oid_str)
        .map_err(|e| AdminError::InvalidInput(format!("invalid OID '{oid_str}': {e}")))?;
    oid.to_der()
        .map_err(|e| AdminError::InvalidInput(e.to_string()))
}

fn encode_alg_id(alg_oid: &str, param_oid: Option<&str>) -> Result<Vec<u8>> {
    let mut inner = encode_oid(alg_oid)?;
    if let Some(p) = param_oid {
        inner.extend_from_slice(&encode_oid(p)?);
    }
    Ok(der_tlv(0x30, &inner))
}

pub(super) fn encode_ec_p384_spki(pubkey_sec1: &[u8]) -> Result<Vec<u8>> {
    let mut inner = encode_alg_id(OID_EC_PUBLIC_KEY, Some(OID_SECP384R1))?;
    let bits = BitStringRef::from_bytes(pubkey_sec1)
        .map_err(|e| AdminError::InvalidInput(e.to_string()))?;
    inner.extend_from_slice(&bits.to_der().map_err(|e| AdminError::InvalidInput(e.to_string()))?);
    Ok(der_tlv(0x30, &inner))
}

fn encode_asn1_time(unix_secs: u64) -> Result<Vec<u8>> {
    let dur = Duration::from_secs(unix_secs);
    // RFC 5280: UtcTime for dates through 2049-12-31T23:59:59Z (unix <= 2524607999)
    if unix_secs <= 2_524_607_999 {
        let utc = UtcTime::from_unix_duration(dur)
            .map_err(|e| AdminError::InvalidInput(format!("invalid UtcTime: {e}")))?;
        utc.to_der()
            .map_err(|e| AdminError::InvalidInput(e.to_string()))
    } else {
        let gt = GeneralizedTime::from_unix_duration(dur)
            .map_err(|e| AdminError::InvalidInput(format!("invalid GeneralizedTime: {e}")))?;
        gt.to_der()
            .map_err(|e| AdminError::InvalidInput(e.to_string()))
    }
}

fn encode_name_o_cn(org: &str, cn: &str) -> Result<Vec<u8>> {
    let mut rdn_o = encode_oid(OID_ORG)?;
    rdn_o.extend_from_slice(
        &Utf8StringRef::new(org)
            .map_err(|e| AdminError::InvalidInput(e.to_string()))?
            .to_der()
            .map_err(|e| AdminError::InvalidInput(e.to_string()))?,
    );
    let set_o = der_tlv(0x31, &der_tlv(0x30, &rdn_o));

    let mut rdn_cn = encode_oid(OID_CN)?;
    rdn_cn.extend_from_slice(
        &Utf8StringRef::new(cn)
            .map_err(|e| AdminError::InvalidInput(e.to_string()))?
            .to_der()
            .map_err(|e| AdminError::InvalidInput(e.to_string()))?,
    );
    let set_cn = der_tlv(0x31, &der_tlv(0x30, &rdn_cn));

    let mut name = set_o;
    name.extend_from_slice(&set_cn);
    Ok(der_tlv(0x30, &name))
}

fn encode_extension(oid: &str, critical: bool, value_der: &[u8]) -> Result<Vec<u8>> {
    let mut body = encode_oid(oid)?;
    if critical {
        // DER BOOLEAN TRUE = 01 01 FF
        body.extend_from_slice(&[0x01, 0x01, 0xFF]);
    }
    let oct = OctetStringRef::new(value_der)
        .map_err(|e| AdminError::InvalidInput(e.to_string()))?
        .to_der()
        .map_err(|e| AdminError::InvalidInput(e.to_string()))?;
    body.extend_from_slice(&oct);
    Ok(der_tlv(0x30, &body))
}

pub(super) fn encode_tier3_tbs_certificate(
    serial_bytes: &[u8],
    issuer_raw: &[u8],
    not_before: u64,
    not_after: u64,
    subject_cn: &str,
    spki_der: &[u8],
) -> Result<Vec<u8>> {
    let mut tbs = Vec::new();
    // [0] EXPLICIT Version v3 (2)
    tbs.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02]));
    // serialNumber INTEGER
    let serial_uint =
        UintRef::new(serial_bytes).map_err(|e| AdminError::InvalidInput(e.to_string()))?;
    tbs.extend_from_slice(
        &serial_uint
            .to_der()
            .map_err(|e| AdminError::InvalidInput(e.to_string()))?,
    );
    // signature AlgorithmIdentifier (ecdsa-with-SHA384)
    tbs.extend_from_slice(&encode_alg_id(OID_ECDSA_WITH_SHA384, None)?);
    // issuer Name (exact DER from Tier-3 CA subject)
    tbs.extend_from_slice(issuer_raw);
    // validity
    let mut validity = encode_asn1_time(not_before)?;
    validity.extend_from_slice(&encode_asn1_time(not_after)?);
    tbs.extend_from_slice(&der_tlv(0x30, &validity));
    // subject Name
    tbs.extend_from_slice(&encode_name_o_cn("DinoForgeOS", subject_cn)?);
    // subjectPublicKeyInfo
    tbs.extend_from_slice(spki_der);

    // Extensions [3] EXPLICIT SEQUENCE OF Extension
    let mut exts = Vec::new();
    exts.extend_from_slice(&encode_extension(OID_EXT_BASIC_CONSTRAINTS, true, &[0x30, 0x00])?);
    exts.extend_from_slice(&encode_extension(
        OID_EXT_KEY_USAGE,
        true,
        &[0x03, 0x02, 0x07, 0x80],
    )?);
    let eku_seq = der_tlv(0x30, &encode_oid(OID_KP_CODE_SIGNING)?);
    exts.extend_from_slice(&encode_extension(OID_EXT_EKU, true, &eku_seq)?);
    let policy_info = der_tlv(0x30, &encode_oid(OID_DINOFORGE_TIER_3)?);
    let policies_seq = der_tlv(0x30, &policy_info);
    exts.extend_from_slice(&encode_extension(OID_EXT_CERT_POLICIES, false, &policies_seq)?);

    tbs.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x30, &exts)));
    Ok(der_tlv(0x30, &tbs))
}

pub(super) fn encode_tbs_cert_list(
    issuer_raw: &[u8],
    this_update: u64,
    next_update: u64,
    crl_number: u64,
    revoked_entries: &[(String, u64)],
) -> Result<Vec<u8>> {
    let mut tbs = Vec::new();
    // version v2 (INTEGER 1)
    tbs.extend_from_slice(&[0x02, 0x01, 0x01]);
    // signature AlgorithmIdentifier
    tbs.extend_from_slice(&encode_alg_id(OID_ECDSA_WITH_SHA384, None)?);
    // issuer Name
    tbs.extend_from_slice(issuer_raw);
    // thisUpdate & nextUpdate
    tbs.extend_from_slice(&encode_asn1_time(this_update)?);
    tbs.extend_from_slice(&encode_asn1_time(next_update)?);

    // revokedCertificates (omitted when empty per RFC 5280)
    if !revoked_entries.is_empty() {
        let mut rev_seq = Vec::new();
        for (serial_hex, rev_unix) in revoked_entries {
            let serial_raw = hex::decode(serial_hex.trim()).map_err(|e| {
                AdminError::InvalidInput(format!("invalid revoked serial hex '{serial_hex}': {e}"))
            })?;
            let serial_uint = UintRef::new(&serial_raw)
                .map_err(|e| AdminError::InvalidInput(e.to_string()))?;
            let mut entry = serial_uint
                .to_der()
                .map_err(|e| AdminError::InvalidInput(e.to_string()))?;
            entry.extend_from_slice(&encode_asn1_time(*rev_unix)?);
            rev_seq.extend_from_slice(&der_tlv(0x30, &entry));
        }
        tbs.extend_from_slice(&der_tlv(0x30, &rev_seq));
    }

    // crlExtensions [0] EXPLICIT SEQUENCE OF Extension { cRLNumber }
    let crl_num_bytes = crl_number.to_be_bytes();
    let crl_num_uint =
        UintRef::new(&crl_num_bytes).map_err(|e| AdminError::InvalidInput(e.to_string()))?;
    let crl_num_der = crl_num_uint
        .to_der()
        .map_err(|e| AdminError::InvalidInput(e.to_string()))?;
    let exts = encode_extension(OID_EXT_CRL_NUMBER, false, &crl_num_der)?;
    tbs.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x30, &exts)));

    Ok(der_tlv(0x30, &tbs))
}

pub(super) fn encode_signed_container(
    tbs_der: &[u8],
    sig_alg_oid: &str,
    sig_der: &[u8],
) -> Result<Vec<u8>> {
    let mut body = tbs_der.to_vec();
    body.extend_from_slice(&encode_alg_id(sig_alg_oid, None)?);
    let sig_bits = BitStringRef::from_bytes(sig_der)
        .map_err(|e| AdminError::InvalidInput(e.to_string()))?;
    body.extend_from_slice(
        &sig_bits
            .to_der()
            .map_err(|e| AdminError::InvalidInput(e.to_string()))?,
    );
    Ok(der_tlv(0x30, &body))
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(1 + 5 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

pub fn encode_pem(label: &str, der_bytes: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der_bytes);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = core::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}
