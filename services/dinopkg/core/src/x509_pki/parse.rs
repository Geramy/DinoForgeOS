use der::asn1::{
    BitStringRef, GeneralizedTime, Ia5StringRef, ObjectIdentifier, OctetStringRef,
    PrintableStringRef, UintRef, UtcTime, Utf8StringRef,
};
use der::{AnyRef, Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged};

use super::cert::{BasicConstraints, KeyUsageBits, X509Certificate};
use super::crl::X509Crl;
use super::{
    OID_CN, OID_EXT_BASIC_CONSTRAINTS, OID_EXT_CERT_POLICIES, OID_EXT_EKU, OID_EXT_KEY_USAGE,
};

pub(super) fn parse_tbs_certificate(
    tbs_raw: &[u8],
    raw_der: Vec<u8>,
    outer_sig_alg_oid: String,
    signature_bytes: Vec<u8>,
) -> der::Result<X509Certificate> {
    let mut r = SliceReader::new(tbs_raw)?;
    r.sequence(|tbs| {
        let version = if matches!(tbs.peek_tag()?, Tag::ContextSpecific { number, .. } if number == TagNumber::new(0)) {
            let ctx = der::asn1::ContextSpecific::<u8>::decode_explicit(
                tbs,
                TagNumber::new(0),
            )?;
            ctx.map(|c| c.value).unwrap_or(0)
        } else {
            0
        };

        let serial = UintRef::decode(tbs)?.as_bytes().to_vec();
        let inner_sig_alg = parse_algorithm_identifier(tbs)?.0;
        if inner_sig_alg != outer_sig_alg_oid {
            return Err(der::ErrorKind::Value { tag: Tag::ObjectIdentifier }.into());
        }

        let issuer_any = AnyRef::decode(tbs)?;
        let issuer_raw = issuer_any.to_der()?;

        let (not_before, not_after) = tbs.sequence(|val| {
            let nb = decode_asn1_time(val)?;
            let na = decode_asn1_time(val)?;
            Ok((nb, na))
        })?;

        let subject_any = AnyRef::decode(tbs)?;
        let subject_raw = subject_any.to_der()?;
        let subject_cn = extract_cn_from_name(&subject_raw);

        let (spki_alg_oid, spki_curve_oid, public_key_bytes) = tbs.sequence(|spki| {
            let (alg_oid, param_oid) = parse_algorithm_identifier(spki)?;
            let pk_bits = BitStringRef::decode(spki)?;
            Ok((alg_oid, param_oid, pk_bits.raw_bytes().to_vec()))
        })?;

        let mut basic_constraints = None;
        let mut key_usage = None;
        let mut ext_key_usage = Vec::new();
        let mut certificate_policies = Vec::new();

        while !tbs.is_finished() {
            let hdr = tbs.peek_header()?;
            if let Tag::ContextSpecific { number, .. } = hdr.tag {
                let any = AnyRef::decode(tbs)?;
                if number == TagNumber::new(3) {
                    let mut ext_reader = SliceReader::new(any.value())?;
                    ext_reader.sequence(|exts| {
                        while !exts.is_finished() {
                            exts.sequence(|ext| {
                                let ext_oid = ObjectIdentifier::decode(ext)?.to_string();
                                if ext.peek_tag()? == Tag::Boolean {
                                    let _critical = bool::decode(ext)?;
                                }
                                let val_octets = OctetStringRef::decode(ext)?;
                                parse_cert_extension(
                                    &ext_oid,
                                    val_octets.as_bytes(),
                                    &mut basic_constraints,
                                    &mut key_usage,
                                    &mut ext_key_usage,
                                    &mut certificate_policies,
                                )?;
                                Ok(())
                            })?;
                        }
                        Ok(())
                    })?;
                }
            } else {
                let _ = AnyRef::decode(tbs)?;
            }
        }

        Ok(X509Certificate {
            raw_der,
            tbs_raw: tbs_raw.to_vec(),
            version,
            serial_number: serial,
            signature_alg_oid: outer_sig_alg_oid,
            issuer_raw,
            subject_raw,
            subject_cn,
            not_before,
            not_after,
            spki_alg_oid,
            spki_curve_oid,
            public_key_bytes,
            basic_constraints,
            key_usage,
            ext_key_usage,
            certificate_policies,
            signature_bytes,
        })
    })
}

pub(super) fn parse_tbs_cert_list(
    tbs_raw: &[u8],
    outer_sig_alg_oid: String,
    signature_bytes: Vec<u8>,
) -> der::Result<X509Crl> {
    let mut r = SliceReader::new(tbs_raw)?;
    r.sequence(|tbs| {
        if tbs.peek_tag()? == Tag::Integer {
            let _version = UintRef::decode(tbs)?;
        }
        let inner_alg = parse_algorithm_identifier(tbs)?.0;
        if inner_alg != outer_sig_alg_oid {
            return Err(der::ErrorKind::Value { tag: Tag::ObjectIdentifier }.into());
        }
        let issuer_raw = AnyRef::decode(tbs)?.to_der()?;
        let this_update = decode_asn1_time(tbs)?;

        let mut next_update = None;
        if !tbs.is_finished()
            && matches!(tbs.peek_tag()?, Tag::UtcTime | Tag::GeneralizedTime)
        {
            next_update = Some(decode_asn1_time(tbs)?);
        }

        let mut revoked_serials = Vec::new();
        if !tbs.is_finished() && tbs.peek_tag()? == Tag::Sequence {
            tbs.sequence(|rev_seq| {
                while !rev_seq.is_finished() {
                    rev_seq.sequence(|entry| {
                        let serial = UintRef::decode(entry)?.as_bytes().to_vec();
                        let _rev_date = decode_asn1_time(entry)?;
                        if !entry.is_finished() {
                            let _ext = AnyRef::decode(entry)?;
                        }
                        revoked_serials.push(serial);
                        Ok(())
                    })?;
                }
                Ok(())
            })?;
        }

        while !tbs.is_finished() {
            let _ = AnyRef::decode(tbs)?;
        }

        Ok(X509Crl {
            tbs_raw: tbs_raw.to_vec(),
            signature_alg_oid: outer_sig_alg_oid,
            issuer_raw,
            this_update,
            next_update,
            revoked_serials,
            signature_bytes,
        })
    })
}

pub(super) fn parse_algorithm_identifier<'a, R: Reader<'a>>(
    r: &mut R,
) -> der::Result<(String, Option<String>)> {
    r.sequence(|alg| {
        let oid = ObjectIdentifier::decode(alg)?.to_string();
        let param = if !alg.is_finished() {
            let tag = alg.peek_tag()?;
            if tag == Tag::ObjectIdentifier {
                Some(ObjectIdentifier::decode(alg)?.to_string())
            } else {
                let _ = AnyRef::decode(alg)?;
                None
            }
        } else {
            None
        };
        Ok((oid, param))
    })
}

fn decode_asn1_time<'a, R: Reader<'a>>(r: &mut R) -> der::Result<u64> {
    match r.peek_tag()? {
        Tag::UtcTime => Ok(UtcTime::decode(r)?.to_unix_duration().as_secs()),
        Tag::GeneralizedTime => Ok(GeneralizedTime::decode(r)?.to_unix_duration().as_secs()),
        tag => Err(der::ErrorKind::TagUnexpected {
            expected: Some(Tag::UtcTime),
            actual: tag,
        }
        .into()),
    }
}

fn extract_cn_from_name(name_der: &[u8]) -> Option<String> {
    let mut r = SliceReader::new(name_der).ok()?;
    r.sequence(|rdns| {
        while !rdns.is_finished() {
            let set_any = AnyRef::decode(rdns)?;
            let mut set_r = SliceReader::new(set_any.value())?;
            while !set_r.is_finished() {
                if let Ok(Some(cn)) = set_r.sequence(|atv| {
                    let oid = ObjectIdentifier::decode(atv)?.to_string();
                    let val_any = AnyRef::decode(atv)?;
                    if oid == OID_CN {
                        let raw_val = val_any.to_der()?;
                        let mut vr = SliceReader::new(&raw_val)?;
                        let text = match val_any.tag() {
                            Tag::Utf8String => Utf8StringRef::decode(&mut vr)?.as_str().to_owned(),
                            Tag::PrintableString => {
                                PrintableStringRef::decode(&mut vr)?.as_str().to_owned()
                            }
                            Tag::Ia5String => Ia5StringRef::decode(&mut vr)?.as_str().to_owned(),
                            _ => String::from_utf8_lossy(val_any.value()).into_owned(),
                        };
                        return Ok(Some(text));
                    }
                    Ok(None)
                }) {
                    return Ok(Some(cn));
                }
            }
        }
        Ok(None)
    })
    .ok()
    .flatten()
}

fn parse_cert_extension(
    oid: &str,
    val: &[u8],
    basic_constraints: &mut Option<BasicConstraints>,
    key_usage: &mut Option<KeyUsageBits>,
    ext_key_usage: &mut Vec<String>,
    certificate_policies: &mut Vec<String>,
) -> der::Result<()> {
    match oid {
        OID_EXT_BASIC_CONSTRAINTS => {
            let mut r = SliceReader::new(val)?;
            let bc = r.sequence(|seq| {
                let is_ca = if !seq.is_finished() && seq.peek_tag()? == Tag::Boolean {
                    bool::decode(seq)?
                } else {
                    false
                };
                let path_len_constraint = if !seq.is_finished() && seq.peek_tag()? == Tag::Integer {
                    Some(u32::decode(seq)?)
                } else {
                    None
                };
                Ok(BasicConstraints {
                    is_ca,
                    path_len_constraint,
                })
            })?;
            *basic_constraints = Some(bc);
        }
        OID_EXT_KEY_USAGE => {
            let mut r = SliceReader::new(val)?;
            let bs = BitStringRef::decode(&mut r)?;
            let bytes = bs.raw_bytes();
            let bit = |idx: usize| -> bool {
                let byte_idx = idx / 8;
                let bit_in_byte = 7 - (idx % 8);
                bytes
                    .get(byte_idx)
                    .is_some_and(|b| ((b >> bit_in_byte) & 1) != 0)
            };
            *key_usage = Some(KeyUsageBits {
                digital_signature: bit(0),
                non_repudiation: bit(1),
                key_encipherment: bit(2),
                key_cert_sign: bit(5),
                crl_sign: bit(6),
            });
        }
        OID_EXT_EKU => {
            let mut r = SliceReader::new(val)?;
            r.sequence(|seq| {
                while !seq.is_finished() {
                    let kp = ObjectIdentifier::decode(seq)?.to_string();
                    ext_key_usage.push(kp);
                }
                Ok(())
            })?;
        }
        OID_EXT_CERT_POLICIES => {
            let mut r = SliceReader::new(val)?;
            r.sequence(|seq| {
                while !seq.is_finished() {
                    seq.sequence(|pi| {
                        let policy_oid = ObjectIdentifier::decode(pi)?.to_string();
                        certificate_policies.push(policy_oid);
                        while !pi.is_finished() {
                            let _ = AnyRef::decode(pi)?;
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            })?;
        }
        _ => {}
    }
    Ok(())
}
