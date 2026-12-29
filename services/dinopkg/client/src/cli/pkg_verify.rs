use std::fs;
use std::path::{Path, PathBuf};

use dinopkg_core::{
    ArtifactClass, Checkpoint, InclusionProof, PackageSignatureEnvelope, VerifiedChain, X509Crl,
};

use super::{parse_artifact_tier, req_val};
use crate::error::{ClientError, IoContextExt, Result};
use crate::verify::{
    TrustStore, ca_certificates_bundle_path, classify_package_artifact, load_system_pki,
    load_x509_certs, verify_dpk_full, verify_x509_artifact,
};

pub(super) fn run_pkg_verify(root: &Path, trust: &TrustStore, args: &[String]) -> Result<i32> {
    let dpk_path = args.first().ok_or_else(|| {
        ClientError::InvalidArg("dino pkg verify requires <artifact-path>".to_owned())
    })?;
    let mut env_path: Option<PathBuf> = None;
    let mut proof_path: Option<PathBuf> = None;
    let mut cp_path: Option<PathBuf> = None;
    let mut x509_cert_path: Option<PathBuf> = None;
    let mut x509_sig_path: Option<PathBuf> = None;
    let mut x509_chain_path: Option<PathBuf> = None;
    let mut crl_path: Option<PathBuf> = None;
    let mut explicit_tier: Option<ArtifactClass> = None;
    let mut i = 1usize;

    while i < args.len() {
        match args[i].as_str() {
            "--envelope" => {
                env_path = Some(PathBuf::from(req_val(args, i, "--envelope")?));
                i += 2;
            }
            "--proof" => {
                proof_path = Some(PathBuf::from(req_val(args, i, "--proof")?));
                i += 2;
            }
            "--checkpoint" => {
                cp_path = Some(PathBuf::from(req_val(args, i, "--checkpoint")?));
                i += 2;
            }
            "--x509-cert" => {
                x509_cert_path = Some(PathBuf::from(req_val(args, i, "--x509-cert")?));
                i += 2;
            }
            "--x509-sig" => {
                x509_sig_path = Some(PathBuf::from(req_val(args, i, "--x509-sig")?));
                i += 2;
            }
            "--x509-chain" => {
                x509_chain_path = Some(PathBuf::from(req_val(args, i, "--x509-chain")?));
                i += 2;
            }
            "--crl" => {
                crl_path = Some(PathBuf::from(req_val(args, i, "--crl")?));
                i += 2;
            }
            "--tier" => {
                explicit_tier = Some(parse_artifact_tier(req_val(args, i, "--tier")?)?);
                i += 2;
            }
            other => {
                return Err(ClientError::InvalidArg(format!(
                    "unexpected arg '{other}' in dino pkg verify"
                )));
            }
        }
    }

    let payload_bytes = fs::read(dpk_path).io_ctx(|| format!("read '{dpk_path}'"))?;
    let mut inferred_tier = explicit_tier;

    if env_path.is_some() || proof_path.is_some() || cp_path.is_some() {
        let ep = env_path.ok_or_else(|| ClientError::InvalidArg("--envelope required".to_owned()))?;
        let pp = proof_path.ok_or_else(|| ClientError::InvalidArg("--proof required".to_owned()))?;
        let cp_p =
            cp_path.ok_or_else(|| ClientError::InvalidArg("--checkpoint required".to_owned()))?;
        let envelope: PackageSignatureEnvelope =
            serde_json::from_slice(&fs::read(&ep).io_ctx(|| format!("read '{}'", ep.display()))?)?;
        let proof: InclusionProof =
            serde_json::from_slice(&fs::read(&pp).io_ctx(|| format!("read '{}'", pp.display()))?)?;
        let cp: Checkpoint = serde_json::from_slice(
            &fs::read(&cp_p).io_ctx(|| format!("read '{}'", cp_p.display()))?,
        )?;
        let verified = verify_dpk_full(&payload_bytes, &envelope, &proof, &cp, None, trust)?;
        if inferred_tier.is_none() {
            inferred_tier = Some(classify_package_artifact(&verified.archive.manifest));
        }
        println!(
            "verified {} {} (archive_blake3={})",
            verified.archive.manifest.name,
            verified.archive.manifest.version,
            hex::encode(verified.archive.archive_blake3)
        );
    } else if x509_cert_path.is_none() {
        return Err(ClientError::InvalidArg(
            "dino pkg verify requires either --envelope/--proof/--checkpoint or --x509-cert/--x509-sig"
                .to_owned(),
        ));
    }

    if let Some(cert_p) = x509_cert_path {
        let artifact_class = inferred_tier.unwrap_or(ArtifactClass::Tier3App);
        let chain = verify_x509_from_args(
            root,
            &cert_p,
            x509_sig_path.as_deref(),
            x509_chain_path.as_deref(),
            crl_path.as_deref(),
            artifact_class,
            &payload_bytes,
        )?;
        println!(
            "verified x509 5-tier chain (tier={:?}, serial={})",
            chain.tier,
            chain.leaf.serial_hex()
        );
    }
    Ok(0)
}

pub(super) fn verify_x509_from_args(
    root: &Path,
    cert_path: &Path,
    sig_path: Option<&Path>,
    chain_path: Option<&Path>,
    crl_path: Option<&Path>,
    artifact_class: ArtifactClass,
    payload: &[u8],
) -> Result<VerifiedChain> {
    let pki = load_system_pki(root, None)?.ok_or_else(|| {
        ClientError::Verification(
            "X.509 verification requested but /etc/dinoforge/pki/root-ca.crt is missing".to_owned(),
        )
    })?;
    let sig_p = sig_path.ok_or_else(|| {
        ClientError::InvalidArg("--x509-cert requires --x509-sig <sig>".to_owned())
    })?;
    let certs = load_x509_certs(cert_path)?;
    let leaf = certs.first().ok_or_else(|| {
        ClientError::Verification("empty X.509 certificate file".to_owned())
    })?;
    let mut intermediates = certs[1..].to_vec();
    if let Some(cp) = chain_path {
        intermediates.extend(load_x509_certs(cp)?);
    }
    let mut extra_crls = Vec::new();
    if let Some(crl_p) = crl_path {
        let crl_bytes = fs::read(crl_p).io_ctx(|| format!("read CRL '{}'", crl_p.display()))?;
        extra_crls.push(X509Crl::from_pem_or_der(&crl_bytes)?);
    }
    let sig_bytes = fs::read(sig_p).io_ctx(|| format!("read signature '{}'", sig_p.display()))?;
    verify_x509_artifact(
        &pki,
        leaf,
        &intermediates,
        &extra_crls,
        artifact_class,
        payload,
        &sig_bytes,
        None,
    )
}

pub(super) fn run_pkg_pki(root: &Path, args: &[String]) -> Result<i32> {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    if sub != "status" {
        return Err(ClientError::InvalidArg(format!(
            "unknown dino pkg pki subcommand '{sub}'"
        )));
    }
    let pki = load_system_pki(root, None)?
        .ok_or_else(|| ClientError::NotFound("/etc/dinoforge/pki/root-ca.crt".to_owned()))?;
    let ca_bundle = ca_certificates_bundle_path(root)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "<none>".to_owned());
    println!(
        "root_ca={} tiers={} crls={} ca_certificates={}",
        pki.root_ca.subject_cn.as_deref().unwrap_or("<unknown>"),
        pki.tier_cas.len(),
        pki.crls.len(),
        ca_bundle
    );
    Ok(0)
}
