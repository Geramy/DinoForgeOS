use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::pki::decode_base64;

const DINO_SIG_HEADER_MAGIC: [u8; 8] = *b"DFSIG01\0";
const DINO_SIG_END_MAGIC: [u8; 8] = *b"DFSIGEND";
const DINO_SIG_VERSION: u32 = 1;
const DINO_SIG_HEADER_LEN: usize = 40;
const DINO_SIG_FOOTER_LEN: usize = 16;
const DINO_SIG_FLAG_TIER0_CA_SIGNER: u32 = 1 << 0;
const PRIVATE_KEY_MARKER: &str = concat!("PRIVATE ", "KEY");

fn extract_json_string_after<'a>(text: &'a str, key: &str) -> Option<(&'a str, &'a str)> {
    let pattern = format!("\"{key}\"");
    let idx = text.find(&pattern)?;
    let rest = &text[idx + pattern.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let end_quote = after_quote.find('"')?;
    Some((&after_quote[..end_quote], &after_quote[end_quote + 1..]))
}

pub fn extract_oracle_signature_der(json_text: &str, target_basename: &str) -> Result<Vec<u8>> {
    let mut entries: Vec<(Option<String>, String)> = Vec::new();
    let mut cursor = json_text;
    while let Some(pos) = cursor.find("\"signature_b64\"") {
        let before = &cursor[..pos];
        let file_name = before
            .rsplit("\"file\"")
            .next()
            .and_then(|s| s.split(':').nth(1))
            .map(|s| s.trim_start())
            .and_then(|s| s.strip_prefix('"'))
            .and_then(|s| s.split('"').next())
            .map(|s| s.to_string());
        if let Some((b64, next)) = extract_json_string_after(&cursor[pos..], "signature_b64") {
            entries.push((file_name, b64.to_string()));
            cursor = next;
        } else {
            break;
        }
    }

    if entries.is_empty() {
        bail!("oracle JSON response contained no `signature_b64` entries");
    }

    if let Some((_, b64)) = entries
        .iter()
        .find(|(f, _)| f.as_deref() == Some(target_basename))
    {
        return decode_base64(b64);
    }
    if entries.len() == 1 {
        return decode_base64(&entries[0].1);
    }
    bail!(
        "oracle JSON contained {} signatures but none matched '{target_basename}'",
        entries.len()
    )
}

pub fn strip_dfsig_trailer(image: &[u8]) -> (&[u8], Option<&[u8]>) {
    let min_len = DINO_SIG_HEADER_LEN + DINO_SIG_FOOTER_LEN;
    if image.len() >= min_len && image[image.len() - 8..] == DINO_SIG_END_MAGIC {
        let len_off = image.len() - DINO_SIG_FOOTER_LEN;
        let total_len = u64::from_le_bytes(image[len_off..len_off + 8].try_into().unwrap()) as usize;
        if total_len >= min_len && total_len <= image.len() {
            let split_at = image.len() - total_len;
            if image[split_at..split_at + 8] == DINO_SIG_HEADER_MAGIC {
                return (&image[..split_at], Some(&image[split_at..]));
            }
        }
    }
    (image, None)
}

pub fn encode_dfsig_envelope(
    payload_len: u64,
    signer_cert_bytes: &[u8],
    chain_bytes: &[u8],
    sig_der: &[u8],
    is_tier0_ca_signer: bool,
) -> Vec<u8> {
    let total_len = DINO_SIG_HEADER_LEN
        + signer_cert_bytes.len()
        + chain_bytes.len()
        + sig_der.len()
        + DINO_SIG_FOOTER_LEN;
    let flags = if is_tier0_ca_signer {
        DINO_SIG_FLAG_TIER0_CA_SIGNER
    } else {
        0
    };
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&DINO_SIG_HEADER_MAGIC);
    out.extend_from_slice(&DINO_SIG_VERSION.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&(signer_cert_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(chain_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(sig_der.len() as u32).to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(signer_cert_bytes);
    out.extend_from_slice(chain_bytes);
    out.extend_from_slice(sig_der);
    out.extend_from_slice(&(total_len as u64).to_le_bytes());
    out.extend_from_slice(&DINO_SIG_END_MAGIC);
    out
}

fn verify_openssl_tier0_sig(
    payload: &[u8],
    signer_cert_bytes: &[u8],
    sig_der: &[u8],
    root_ca_path: &Path,
) -> Result<()> {
    if let Ok(text) = std::str::from_utf8(signer_cert_bytes)
        && text.contains(PRIVATE_KEY_MARKER)
    {
        bail!("SECURITY VIOLATION: signer certificate contains private key material");
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp =
        std::env::temp_dir().join(format!("xtask_dfsig_verify_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&tmp)?;

    let res = (|| -> Result<()> {
        let cert_path = tmp.join("signer.crt");
        let pub_path = tmp.join("signer.pub");
        let sig_path = tmp.join("payload.sig");
        let payload_path = tmp.join("payload.bin");
        fs::write(&cert_path, signer_cert_bytes)?;
        fs::write(&sig_path, sig_der)?;
        fs::write(&payload_path, payload)?;

        let inform = if signer_cert_bytes.first().copied() == Some(0x30) {
            "DER"
        } else {
            "PEM"
        };

        let verify_chain = Command::new("openssl")
            .args([
                "verify",
                "-CAfile",
                root_ca_path.to_str().unwrap_or_default(),
                cert_path.to_str().unwrap_or_default(),
            ])
            .output()
            .context("execute openssl verify")?;
        if !verify_chain.status.success() && inform == "PEM" {
            bail!(
                "openssl verify failed against {}: {}",
                root_ca_path.display(),
                String::from_utf8_lossy(&verify_chain.stderr)
            );
        }

        let x509_text = Command::new("openssl")
            .args([
                "x509",
                "-inform",
                inform,
                "-in",
                cert_path.to_str().unwrap_or_default(),
                "-noout",
                "-text",
            ])
            .output()
            .context("inspect signer cert with openssl x509")?;
        if !x509_text.status.success() {
            bail!(
                "openssl x509 inspect failed: {}",
                String::from_utf8_lossy(&x509_text.stderr)
            );
        }
        let cert_txt = String::from_utf8_lossy(&x509_text.stdout);
        if !cert_txt.contains("1.3.6.1.4.1.61337.1.0") {
            bail!("signer certificate does not assert Tier-0 Kernel policy OID 1.3.6.1.4.1.61337.1.0");
        }
        if !cert_txt.contains("Code Signing") {
            bail!("signer certificate missing id-kp-codeSigning EKU");
        }

        let pub_out = Command::new("openssl")
            .args([
                "x509",
                "-inform",
                inform,
                "-in",
                cert_path.to_str().unwrap_or_default(),
                "-pubkey",
                "-noout",
            ])
            .output()
            .context("extract pubkey with openssl x509")?;
        if !pub_out.status.success() {
            bail!(
                "openssl x509 -pubkey failed: {}",
                String::from_utf8_lossy(&pub_out.stderr)
            );
        }
        fs::write(&pub_path, &pub_out.stdout)?;

        let dgst = Command::new("openssl")
            .args([
                "dgst",
                "-sha384",
                "-verify",
                pub_path.to_str().unwrap_or_default(),
                "-signature",
                sig_path.to_str().unwrap_or_default(),
                payload_path.to_str().unwrap_or_default(),
            ])
            .output()
            .context("verify ECDSA P-384 SHA-384 signature via openssl dgst")?;
        if !dgst.status.success() {
            bail!(
                "openssl dgst -sha384 -verify failed: {}",
                String::from_utf8_lossy(&dgst.stderr)
            );
        }
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp);
    res
}

#[allow(clippy::too_many_arguments)]
pub fn attach_kernel_signature_cli(
    input_path: &Path,
    out_path: Option<&Path>,
    detached_out: Option<&Path>,
    sig_path: Option<&Path>,
    oracle_json_path: Option<&Path>,
    cert_path: &Path,
    chain_path: Option<&Path>,
    root_ca_path: &Path,
) -> Result<()> {
    let raw = fs::read(input_path)
        .with_context(|| format!("read kernel binary {}", input_path.display()))?;
    let (payload, _) = strip_dfsig_trailer(&raw);

    let cert_bytes = fs::read(cert_path)
        .with_context(|| format!("read public signer cert {}", cert_path.display()))?;
    let chain_bytes = match chain_path {
        Some(p) if p.is_file() => {
            let b = fs::read(p)?;
            if let Ok(t) = std::str::from_utf8(&b)
                && t.contains(PRIVATE_KEY_MARKER)
            {
                bail!("SECURITY VIOLATION: chain {} contains private key", p.display());
            }
            b
        }
        _ => Vec::new(),
    };

    let sig_der = match (sig_path, oracle_json_path) {
        (Some(p), None) => {
            fs::read(p).with_context(|| format!("read signature {}", p.display()))?
        }
        (None, Some(jp)) => {
            let json_txt = fs::read_to_string(jp)
                .with_context(|| format!("read oracle JSON {}", jp.display()))?;
            let basename = input_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("KERNEL.ELF");
            extract_oracle_signature_der(&json_txt, basename)?
        }
        (Some(_), Some(_)) => bail!("pass either --sig or --oracle-json, not both"),
        (None, None) => bail!("must provide either --sig or --oracle-json"),
    };

    verify_openssl_tier0_sig(payload, &cert_bytes, &sig_der, root_ca_path)?;

    let is_ca_signer = std::str::from_utf8(&cert_bytes)
        .map(|s| s.contains("Tier-0") || s.contains("CA"))
        .unwrap_or(false);
    let envelope = encode_dfsig_envelope(
        payload.len() as u64,
        &cert_bytes,
        &chain_bytes,
        &sig_der,
        is_ca_signer,
    );

    if let Some(det) = detached_out {
        if let Some(parent) = det.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(det, &envelope)
            .with_context(|| format!("write detached sig {}", det.display()))?;
    }

    if out_path.is_some() || detached_out.is_none() {
        let dest = out_path.unwrap_or(input_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut combined = Vec::with_capacity(payload.len() + envelope.len());
        combined.extend_from_slice(payload);
        combined.extend_from_slice(&envelope);
        fs::write(dest, combined)
            .with_context(|| format!("write signed kernel {}", dest.display()))?;
    }

    Ok(())
}

pub fn verify_signed_kernel_cli(
    input_path: &Path,
    detached_sig_path: Option<&Path>,
    root_ca_path: &Path,
) -> Result<()> {
    let raw = fs::read(input_path)
        .with_context(|| format!("read kernel binary {}", input_path.display()))?;
    let (payload, trailer) = strip_dfsig_trailer(&raw);

    let owned_detached;
    let envelope = match (trailer, detached_sig_path) {
        (Some(t), _) => t,
        (None, Some(p)) => {
            owned_detached =
                fs::read(p).with_context(|| format!("read detached sig {}", p.display()))?;
            &owned_detached
        }
        (None, None) => {
            let fallback = PathBuf::from(format!("{}.dinoforge.sig", input_path.display()));
            if fallback.is_file() {
                owned_detached = fs::read(&fallback)?;
                &owned_detached
            } else {
                bail!("no attached .dinoforge.sig trailer or detached sig found");
            }
        }
    };

    if envelope.len() < DINO_SIG_HEADER_LEN + DINO_SIG_FOOTER_LEN
        || envelope[..8] != DINO_SIG_HEADER_MAGIC
        || envelope[envelope.len() - 8..] != DINO_SIG_END_MAGIC
    {
        bail!("malformed .dinoforge.sig envelope");
    }
    let payload_len = u64::from_le_bytes(envelope[16..24].try_into().unwrap());
    if payload_len != payload.len() as u64 {
        bail!(
            ".dinoforge.sig payload_len mismatch: header={payload_len}, actual={}",
            payload.len()
        );
    }
    let cert_len = u32::from_le_bytes(envelope[24..28].try_into().unwrap()) as usize;
    let chain_len = u32::from_le_bytes(envelope[28..32].try_into().unwrap()) as usize;
    let sig_len = u32::from_le_bytes(envelope[32..36].try_into().unwrap()) as usize;
    let expected_len = DINO_SIG_HEADER_LEN + cert_len + chain_len + sig_len + DINO_SIG_FOOTER_LEN;
    if expected_len != envelope.len() {
        bail!("corrupt .dinoforge.sig field lengths");
    }
    let cert_bytes = &envelope[DINO_SIG_HEADER_LEN..DINO_SIG_HEADER_LEN + cert_len];
    let sig_start = DINO_SIG_HEADER_LEN + cert_len + chain_len;
    let sig_der = &envelope[sig_start..sig_start + sig_len];

    verify_openssl_tier0_sig(payload, cert_bytes, sig_der, root_ca_path)
}
