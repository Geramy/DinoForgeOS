use anyhow::{Context, Result, bail};
use forge_manifest::MachineManifest;
use std::fs;
use std::path::Path;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PkiStageReport {
    pub ca_bundles_staged: usize,
    pub pki_certs_staged: usize,
    pub policies_staged: bool,
}

pub const PKI_CERT_MAPPINGS: [(&str, &str); 6] = [
    ("dinoforge-root-ca.crt", "etc/dinoforge/pki/root-ca.crt"),
    ("dinoforge-tier0-kernel-ca.crt", "etc/dinoforge/pki/tier0.crt"),
    ("dinoforge-tier1-driver-ca.crt", "etc/dinoforge/pki/tier1.crt"),
    ("dinoforge-tier2-system-ca.crt", "etc/dinoforge/pki/tier2.crt"),
    ("dinoforge-tier3-pkg-ca.crt", "etc/dinoforge/pki/tier3.crt"),
    ("dinoforge-tier4-tls-ca.crt", "etc/dinoforge/pki/tier4.crt"),
];

/// UEFI `EFI_CERT_X509_GUID` (`a5c059a1-94e4-4aa7-87b5-ab155c2bf072` LE mixed-endian).
pub const EFI_CERT_X509_GUID: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];

/// Deterministic `SignatureOwner` GUID for DinoForgeOS PK/KEK/db entries.
const DINOFORGE_SECUREBOOT_OWNER_GUID: [u8; 16] = [
    0x00, 0x6e, 0xf0, 0xd1, 0x4b, 0x50, 0x45, 0x4b, 0x4b, 0x00, 0x64, 0x69, 0x6e, 0x6f, 0x6f, 0x73,
];

const PRIVATE_KEY_MARKER: &str = concat!("PRIVATE ", "KEY");

pub fn is_strict_pki_profile(manifest: &MachineManifest) -> bool {
    manifest.machine.id.starts_with("qemu-")
        || std::env::var("DINOFORGE_REQUIRE_PKI").as_deref() == Ok("1")
}

pub fn validate_public_cert_pem(bytes: &[u8], src: &Path) -> Result<()> {
    if bytes.is_empty() {
        bail!("public certificate {} is empty", src.display());
    }
    let text = String::from_utf8_lossy(bytes);
    if text.contains(PRIVATE_KEY_MARKER) {
        bail!(
            "refusing to stage {}: private key material detected in public certificate",
            src.display()
        );
    }
    if !text.contains("-----BEGIN CERTIFICATE-----") {
        bail!(
            "refusing to stage {}: missing PEM CERTIFICATE block",
            src.display()
        );
    }
    Ok(())
}

/// Stages the combined Mozilla + DinoForgeOS CA bundle and public 5-tier PKI `.crt` files
/// into `<rootfs>/etc/ssl/` and `<rootfs>/etc/dinoforge/pki/`. Never copies private keys.
pub fn stage_pki_and_ca_bundle(
    repo_root: &Path,
    rootfs_dir: &Path,
    strict: bool,
) -> Result<PkiStageReport> {
    let mut report = PkiStageReport::default();

    let ca_src = repo_root.join("runtime/sdk/sysroot/etc/ssl/certs/ca-certificates.crt");
    if ca_src.is_file() {
        let ca_bytes = fs::read(&ca_src)
            .with_context(|| format!("reading CA bundle {}", ca_src.display()))?;
        validate_public_cert_pem(&ca_bytes, &ca_src)?;
        for rel_dst in ["etc/ssl/certs/ca-certificates.crt", "etc/ssl/cert.pem"] {
            let dst = rootfs_dir.join(rel_dst);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dst, &ca_bytes)
                .with_context(|| format!("staging CA bundle to {}", dst.display()))?;
            report.ca_bundles_staged += 1;
        }
    } else if strict {
        bail!(
            "missing combined CA bundle at {} (run ports/firefox/nspr-nss/scripts/stage-ca-bundle.sh)",
            ca_src.display()
        );
    }

    let certs_dir = repo_root.join("config/certs");
    for (src_name, dst_rel) in PKI_CERT_MAPPINGS {
        let src = certs_dir.join(src_name);
        if src.is_file() {
            let bytes =
                fs::read(&src).with_context(|| format!("reading PKI cert {}", src.display()))?;
            validate_public_cert_pem(&bytes, &src)?;
            let dst = rootfs_dir.join(dst_rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dst, &bytes)
                .with_context(|| format!("staging PKI cert to {}", dst.display()))?;
            report.pki_certs_staged += 1;
        } else if strict {
            bail!(
                "missing public 5-tier PKI certificate at {}",
                src.display()
            );
        }
    }

    for policy_rel in [
        "ports/firefox/app/distribution/policies.json",
        "ports/firefox/distribution/policies.json",
        "config/certs/policies.json",
    ] {
        let src = repo_root.join(policy_rel);
        if src.is_file() {
            let dst = rootfs_dir.join("apps/firefox/distribution/policies.json");
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&src, &dst)
                .with_context(|| format!("staging Firefox policies.json to {}", dst.display()))?;
            report.policies_staged = true;
            break;
        }
    }

    Ok(report)
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for ch in input.bytes() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        if ch == b'=' {
            break;
        }
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => bail!("invalid base64 byte 0x{ch:02x}"),
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

pub fn pem_or_der_to_der_cert(bytes: &[u8], label: &str) -> Result<Vec<u8>> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if text.contains(PRIVATE_KEY_MARKER) {
            bail!("SECURITY VIOLATION: {label} contains private key material");
        }
        let begin = "-----BEGIN CERTIFICATE-----";
        let end = "-----END CERTIFICATE-----";
        if let Some(s) = text.find(begin) {
            let after_begin = s + begin.len();
            let e = text[after_begin..]
                .find(end)
                .with_context(|| format!("unterminated PEM certificate in {label}"))?;
            return decode_base64(&text[after_begin..after_begin + e]);
        }
    }
    if bytes.first().copied() != Some(0x30) {
        bail!("{label} is neither PEM nor ASN.1 DER X.509 certificate");
    }
    Ok(bytes.to_vec())
}

fn build_efi_x509_signature_list(owner_guid: &[u8; 16], cert_der: &[u8]) -> Vec<u8> {
    let sig_size = (16 + cert_der.len()) as u32;
    let list_size = 28u32 + sig_size;
    let mut out = Vec::with_capacity(list_size as usize);
    out.extend_from_slice(&EFI_CERT_X509_GUID);
    out.extend_from_slice(&list_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&sig_size.to_le_bytes());
    out.extend_from_slice(owner_guid);
    out.extend_from_slice(cert_der);
    out
}

pub fn generate_secure_boot_bundle(
    out_dir: &Path,
    root_ca_path: &Path,
    tier0_ca_path: &Path,
) -> Result<()> {
    let root_raw = fs::read(root_ca_path)
        .with_context(|| format!("read public Root CA {}", root_ca_path.display()))?;
    let tier0_raw = fs::read(tier0_ca_path)
        .with_context(|| format!("read public Tier-0 CA {}", tier0_ca_path.display()))?;

    let root_der = pem_or_der_to_der_cert(&root_raw, &root_ca_path.display().to_string())?;
    let tier0_der = pem_or_der_to_der_cert(&tier0_raw, &tier0_ca_path.display().to_string())?;

    fs::create_dir_all(out_dir)
        .with_context(|| format!("create Secure Boot bundle dir {}", out_dir.display()))?;

    let pk_esl = build_efi_x509_signature_list(&DINOFORGE_SECUREBOOT_OWNER_GUID, &root_der);
    let kek_esl = build_efi_x509_signature_list(&DINOFORGE_SECUREBOOT_OWNER_GUID, &root_der);
    let mut db_esl = build_efi_x509_signature_list(&DINOFORGE_SECUREBOOT_OWNER_GUID, &root_der);
    db_esl.extend_from_slice(&build_efi_x509_signature_list(
        &DINOFORGE_SECUREBOOT_OWNER_GUID,
        &tier0_der,
    ));

    fs::write(out_dir.join("PK.esl"), &pk_esl)?;
    fs::write(out_dir.join("KEK.esl"), &kek_esl)?;
    fs::write(out_dir.join("db.esl"), &db_esl)?;
    fs::write(out_dir.join("dinoforge-root-ca.cer"), &root_der)?;
    fs::write(out_dir.join("dinoforge-tier0-kernel-ca.cer"), &tier0_der)?;
    fs::write(
        out_dir.join("README-SECUREBOOT.txt"),
        "\
DinoForgeOS UEFI Secure Boot Public Enrollment Bundle
====================================================

These files contain ONLY PUBLIC X.509 certificates (never private keys):
- PK.esl                     : Platform Key (DinoForgeOS Root CA)
- KEK.esl                    : Key Exchange Key (DinoForgeOS Root CA)
- db.esl                     : Authorized Signature Database (Root CA + Tier-0 Kernel CA)
- dinoforge-root-ca.cer      : DER X.509 public Root CA
- dinoforge-tier0-kernel-ca.cer : DER X.509 public Tier-0 Kernel CA

Enrollment on UEFI Firmware Setup / OVMF / KeyTool:
1. Reboot into UEFI Setup -> Security -> Secure Boot -> Reset to Setup Mode.
2. Append or enroll `db.esl`, `KEK.esl`, and finally `PK.esl` (or sign EFI binaries
   via the CI SSH signing oracle when deploying with hardware Vendor KEK).
3. Enable Secure Boot and set `\\EFI\\DINOFORGE\\BOOT.POLICY` to `enforcing`.
",
    )?;
    Ok(())
}
