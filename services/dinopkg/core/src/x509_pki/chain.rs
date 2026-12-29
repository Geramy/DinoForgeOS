use super::DINOFORGE_ROOT_CA_CN;
use super::cert::{PkiTier, X509Certificate};
use super::policy::PkiTrustStore;
use crate::error::{DinopkgError, Result};

pub(super) fn verify_chain_common(
    store: &PkiTrustStore,
    leaf: &X509Certificate,
    supplied_intermediates: &[X509Certificate],
    expected_tier: Option<PkiTier>,
    now_unix: u64,
) -> Result<Vec<X509Certificate>> {
    store.root_ca.check_validity(now_unix)?;
    if store.is_serial_revoked(&store.root_ca.serial_number) {
        return Err(DinopkgError::CertificateRevoked(store.root_ca.serial_hex()));
    }

    leaf.check_validity(now_unix)?;
    if store.is_serial_revoked(&leaf.serial_number) {
        return Err(DinopkgError::CertificateRevoked(leaf.serial_hex()));
    }

    if let Some(bc) = leaf.basic_constraints
        && bc.is_ca
    {
        return Err(DinopkgError::PkiPolicyViolation(
            "end-entity leaf certificate must have BasicConstraints CA:FALSE".to_owned(),
        ));
    }
    if let Some(ku) = leaf.key_usage
        && !ku.digital_signature
    {
        return Err(DinopkgError::PkiPolicyViolation(
            "leaf certificate KeyUsage missing digitalSignature".to_owned(),
        ));
    }

    let mut pool: Vec<&X509Certificate> = supplied_intermediates.iter().collect();
    for ca in store.tier_cas.values() {
        if !pool.iter().any(|c| c.raw_der == ca.raw_der) {
            pool.push(ca);
        }
    }

    if leaf.issuer_raw == store.root_ca.subject_raw {
        leaf.verify_signature_by(&store.root_ca)?;
        return Ok(Vec::new());
    }

    let mut verified_ints = Vec::new();
    let mut current: &X509Certificate = leaf;

    for depth in 0..4usize {
        let issuer = pool
            .iter()
            .copied()
            .find(|ca| ca.subject_raw == current.issuer_raw)
            .ok_or_else(|| {
                DinopkgError::X509(format!(
                    "unable to locate intermediate CA for '{}'",
                    current.subject_cn.as_deref().unwrap_or("<leaf>")
                ))
            })?;

        if store.is_serial_revoked(&issuer.serial_number) {
            return Err(DinopkgError::CertificateRevoked(issuer.serial_hex()));
        }
        if verified_ints.iter().any(|c: &X509Certificate| c.raw_der == issuer.raw_der) {
            return Err(DinopkgError::X509("cycle in certificate chain".to_owned()));
        }

        issuer.check_validity(now_unix)?;
        let bc = issuer.basic_constraints.ok_or_else(|| {
            DinopkgError::PkiPolicyViolation(
                "intermediate CA missing BasicConstraints".to_owned(),
            )
        })?;
        if !bc.is_ca {
            return Err(DinopkgError::PkiPolicyViolation(
                "intermediate certificate has BasicConstraints CA:FALSE".to_owned(),
            ));
        }
        if let Some(max_sub_cas) = bc.path_len_constraint
            && (depth as u32) > max_sub_cas
        {
            return Err(DinopkgError::PkiPolicyViolation(format!(
                "BasicConstraints pathlen={} exceeded at depth {}",
                max_sub_cas, depth
            )));
        }
        if let Some(ku) = issuer.key_usage
            && !ku.key_cert_sign
        {
            return Err(DinopkgError::PkiPolicyViolation(
                "intermediate CA missing keyCertSign KeyUsage".to_owned(),
            ));
        }
        if let Some(exp_tier) = expected_tier {
            let int_tiers = issuer.pki_tiers();
            if !int_tiers.is_empty() && !int_tiers.contains(&exp_tier) {
                return Err(DinopkgError::PkiPolicyViolation(format!(
                    "intermediate CA '{}' tier {:?} does not match required tier {:?}",
                    issuer.subject_cn.as_deref().unwrap_or("<ca>"),
                    int_tiers,
                    exp_tier
                )));
            }
        }

        current.verify_signature_by(issuer)?;
        verified_ints.push(issuer.clone());

        if issuer.issuer_raw == store.root_ca.subject_raw {
            if let Some(root_bc) = store.root_ca.basic_constraints
                && let Some(root_pl) = root_bc.path_len_constraint
                && (verified_ints.len() as u32) - 1 > root_pl
            {
                return Err(DinopkgError::PkiPolicyViolation(
                    "Root CA pathlen constraint exceeded".to_owned(),
                ));
            }
            issuer.verify_signature_by(&store.root_ca)?;
            return Ok(verified_ints);
        }
        current = issuer;
    }

    Err(DinopkgError::X509(
        "certificate chain exceeded maximum depth without reaching Root CA".to_owned(),
    ))
}

pub(super) fn validate_root_ca(root: &X509Certificate, now_unix: u64) -> Result<()> {
    root.check_validity(now_unix)?;
    let bc = root.basic_constraints.ok_or_else(|| {
        DinopkgError::PkiPolicyViolation("Root CA missing BasicConstraints".to_owned())
    })?;
    if !bc.is_ca {
        return Err(DinopkgError::PkiPolicyViolation(
            "Root CA must have BasicConstraints CA:TRUE".to_owned(),
        ));
    }
    if let Some(ku) = root.key_usage
        && !ku.key_cert_sign
    {
        return Err(DinopkgError::PkiPolicyViolation(
            "Root CA missing keyCertSign KeyUsage".to_owned(),
        ));
    }
    if root.subject_cn.as_deref() != Some(DINOFORGE_ROOT_CA_CN) {
        return Err(DinopkgError::PkiPolicyViolation(format!(
            "Root CA CN must be '{DINOFORGE_ROOT_CA_CN}', found {:?}",
            root.subject_cn
        )));
    }
    if root.issuer_raw != root.subject_raw {
        return Err(DinopkgError::X509("Root CA must be self-issued".to_owned()));
    }
    root.verify_signature_by(root)?;
    Ok(())
}

pub(super) fn validate_intermediate_ca(
    ca: &X509Certificate,
    root: &X509Certificate,
    expected_tier: Option<PkiTier>,
    depth: u32,
    now_unix: u64,
) -> Result<()> {
    ca.check_validity(now_unix)?;
    let bc = ca.basic_constraints.ok_or_else(|| {
        DinopkgError::PkiPolicyViolation("intermediate CA missing BasicConstraints".to_owned())
    })?;
    if !bc.is_ca {
        return Err(DinopkgError::PkiPolicyViolation(
            "intermediate CA must have BasicConstraints CA:TRUE".to_owned(),
        ));
    }
    if let Some(pl) = bc.path_len_constraint
        && depth > pl
    {
        return Err(DinopkgError::PkiPolicyViolation(
            "intermediate CA pathlen constraint violated".to_owned(),
        ));
    }
    if let Some(ku) = ca.key_usage
        && !ku.key_cert_sign
    {
        return Err(DinopkgError::PkiPolicyViolation(
            "intermediate CA missing keyCertSign".to_owned(),
        ));
    }
    if let Some(tier) = expected_tier {
        let tiers = ca.pki_tiers();
        if !tiers.contains(&tier) {
            return Err(DinopkgError::PkiPolicyViolation(format!(
                "intermediate CA missing required tier OID {}",
                tier.oid_str()
            )));
        }
    }
    if ca.issuer_raw != root.subject_raw {
        return Err(DinopkgError::X509(
            "tier CA issuer does not match Root CA subject".to_owned(),
        ));
    }
    ca.verify_signature_by(root)
}

pub(super) fn resolve_single_tier(cert: &X509Certificate, role: &str) -> Result<PkiTier> {
    let tiers = cert.pki_tiers();
    match tiers.as_slice() {
        [t] => Ok(*t),
        [] => Err(DinopkgError::PkiPolicyViolation(format!(
            "{role} certificate missing DinoForgeOS tier policy OID (1.3.6.1.4.1.61337.1.<tier>)"
        ))),
        _ => Err(DinopkgError::PkiPolicyViolation(format!(
            "{role} certificate declares ambiguous multiple tier OIDs: {tiers:?}"
        ))),
    }
}
