use dinopkg_core::{parse_verifying_key, verify_ed25519_strict};

use crate::db::{PublisherRecord, RegistryDb};
use crate::error::{HubError, Result};
use crate::pki::{HubPki, KeyInput, normalize_serial_hex};
use super::intake::{
    check_timestamp_fresh, decode_hex_fixed, load_active_publisher, validate_nonce,
    validate_safe_ident,
};
use super::types::{
    ChallengeStore, IssueCertRequest, IssueCertResponse, RegisterPublisherRequest,
    RevokeCertRequest, RevokeCertResponse, cert_issue_transcript, cert_revoke_transcript,
    publisher_registration_transcript,
};

pub fn verify_and_issue_cert(
    db: &RegistryDb,
    pki: &HubPki,
    req: &IssueCertRequest,
) -> Result<IssueCertResponse> {
    validate_safe_ident("publisher_id", &req.publisher_id)?;
    validate_nonce(&req.nonce)?;
    check_timestamp_fresh(req.timestamp_ms)?;

    let (key_material, key_input) = match (&req.csr_pem, &req.public_key_pem) {
        (Some(csr), None) => (csr.as_str(), KeyInput::CsrPem(csr.as_str())),
        (None, Some(pk)) => (pk.as_str(), KeyInput::PublicKeyPem(pk.as_str())),
        (Some(_), Some(_)) => {
            return Err(HubError::BadRequest(
                "provide either csr_pem or public_key_pem, not both".to_owned(),
            ));
        }
        (None, None) => {
            return Err(HubError::BadRequest(
                "missing csr_pem or public_key_pem".to_owned(),
            ));
        }
    };
    let validity_days = req.validity_days.unwrap_or(365);

    let publisher = load_active_publisher(db, &req.publisher_id)?;
    let publisher_pubkey =
        decode_hex_fixed::<32>("publisher.ed25519_pubkey", &publisher.ed25519_pubkey)?;
    let sig = decode_hex_fixed::<64>("signature", &req.signature)?;
    let transcript = cert_issue_transcript(
        &req.publisher_id,
        &req.common_name,
        key_material,
        validity_days,
        &req.nonce,
        req.timestamp_ms,
    );
    verify_ed25519_strict(&publisher_pubkey, &transcript, &sig)
        .map_err(|e| HubError::Unauthorized(format!("cert issue signature invalid: {e}")))?;

    db.consume_nonce(&format!("cert-issue:{}", req.publisher_id), &req.nonce, req.timestamp_ms)?;

    let cert_rec = pki.issue_tier3_cert(
        &req.publisher_id,
        &req.common_name,
        key_input,
        validity_days,
        Some("publisher-self-service"),
    )?;
    db.insert_x509_cert(&cert_rec)?;
    let _ = pki.ensure_initial_crl(db)?;

    Ok(IssueCertResponse {
        serial_hex: cert_rec.serial_hex,
        publisher_id: cert_rec.publisher_id,
        subject_cn: cert_rec.subject_cn,
        tier: cert_rec.tier,
        policy_oid: cert_rec.policy_oid,
        spki_sha256: cert_rec.spki_sha256,
        cert_pem: cert_rec.cert_pem,
        chain_pem: cert_rec.chain_pem,
        crl_url: "/v1/pki/crl.pem".to_owned(),
        issued_at_ms: cert_rec.issued_at_ms,
        expires_at_ms: cert_rec.expires_at_ms,
    })
}

pub fn verify_and_revoke_cert(
    db: &RegistryDb,
    pki: &HubPki,
    req: &RevokeCertRequest,
) -> Result<RevokeCertResponse> {
    validate_safe_ident("publisher_id", &req.publisher_id)?;
    validate_nonce(&req.nonce)?;
    check_timestamp_fresh(req.timestamp_ms)?;

    let norm_serial = normalize_serial_hex(&req.serial_hex)?;
    let reason_raw = req.reason.as_deref().unwrap_or("");
    let reason_stored = if reason_raw.trim().is_empty() {
        "unspecified"
    } else {
        reason_raw.trim()
    };

    let publisher = load_active_publisher(db, &req.publisher_id)?;
    let publisher_pubkey =
        decode_hex_fixed::<32>("publisher.ed25519_pubkey", &publisher.ed25519_pubkey)?;
    let sig = decode_hex_fixed::<64>("signature", &req.signature)?;
    let transcript = cert_revoke_transcript(
        &req.publisher_id,
        &req.serial_hex,
        reason_raw,
        &req.nonce,
        req.timestamp_ms,
    );
    verify_ed25519_strict(&publisher_pubkey, &transcript, &sig)
        .map_err(|e| HubError::Unauthorized(format!("cert revoke signature invalid: {e}")))?;

    db.consume_nonce(&format!("cert-revoke:{}", req.publisher_id), &req.nonce, req.timestamp_ms)?;

    let rev_rec = db.revoke_x509_cert(&norm_serial, Some(&req.publisher_id), reason_stored)?;
    let crl_state = pki.regenerate_crl(db)?;

    Ok(RevokeCertResponse {
        serial_hex: rev_rec.serial_hex,
        publisher_id: rev_rec.publisher_id,
        revoked_at_ms: rev_rec.revoked_at_ms.unwrap_or(0),
        revoke_reason: rev_rec.revoke_reason.unwrap_or_else(|| reason_stored.to_owned()),
        crl_number: crl_state.crl_number,
        crl_url: "/v1/pki/crl.pem".to_owned(),
    })
}

pub fn verify_and_register_publisher(
    db: &RegistryDb,
    challenges: &ChallengeStore,
    req: &RegisterPublisherRequest,
) -> Result<(PublisherRecord, bool)> {
    validate_safe_ident("publisher_id", &req.publisher_id)?;
    if req.challenge.trim().is_empty() || req.challenge.len() > 256 {
        return Err(HubError::BadRequest(
            "challenge must be 1..=256 bytes".to_owned(),
        ));
    }
    check_timestamp_fresh(req.timestamp_ms)?;

    let pubkey = decode_hex_fixed::<32>("ed25519_pubkey", &req.ed25519_pubkey)?;
    parse_verifying_key(&pubkey)
        .map_err(|e| HubError::BadRequest(format!("invalid publisher Ed25519 key: {e}")))?;
    let sig = decode_hex_fixed::<64>("signature", &req.signature)?;

    let transcript = publisher_registration_transcript(
        &req.publisher_id,
        &pubkey,
        &req.challenge,
        req.timestamp_ms,
    );
    verify_ed25519_strict(&pubkey, &transcript, &sig)
        .map_err(|e| HubError::Unauthorized(format!("publisher signature invalid: {e}")))?;

    challenges.consume(&req.challenge, &req.publisher_id)?;
    db.register_publisher(&req.publisher_id, &pubkey)
}

