use std::fs;
use std::process::Command;

use xtask::kernel_sig::{attach_kernel_signature_cli, verify_signed_kernel_cli};
use xtask::pki::{
    EFI_CERT_X509_GUID, PKI_CERT_MAPPINGS, generate_secure_boot_bundle, stage_pki_and_ca_bundle,
};

const FAKE_CERT: &[u8] =
    b"-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";

fn encode_base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(ALPHABET[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

#[test]
fn stage_pki_and_ca_bundle_copies_public_certs_and_excludes_private_keys() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp = std::env::temp_dir().join(format!("xtask_pki_test_{nanos}"));
    let certs_dir = tmp.join("config/certs");
    let ssl_dir = tmp.join("runtime/sdk/sysroot/etc/ssl/certs");
    let rootfs = tmp.join("rootfs");
    fs::create_dir_all(&certs_dir).unwrap();
    fs::create_dir_all(&ssl_dir).unwrap();
    fs::create_dir_all(&rootfs).unwrap();

    fs::write(ssl_dir.join("ca-certificates.crt"), FAKE_CERT).unwrap();
    for (name, _) in PKI_CERT_MAPPINGS {
        fs::write(certs_dir.join(name), FAKE_CERT).unwrap();
    }
    fs::write(
        certs_dir.join("dinoforge-root-ca.key"),
        concat!("-----BEGIN ", "PRIVATE ", "KEY-----\nSECRET\n-----END ", "PRIVATE ", "KEY-----\n"),
    )
    .unwrap();

    let report = stage_pki_and_ca_bundle(&tmp, &rootfs, true).unwrap();
    assert_eq!(report.ca_bundles_staged, 2);
    assert_eq!(report.pki_certs_staged, 6);
    assert!(rootfs.join("etc/ssl/certs/ca-certificates.crt").is_file());
    assert!(rootfs.join("etc/ssl/cert.pem").is_file());
    for (_, dst_rel) in PKI_CERT_MAPPINGS {
        assert!(rootfs.join(dst_rel).is_file(), "missing {dst_rel}");
    }
    assert!(!rootfs.join("etc/dinoforge/pki/dinoforge-root-ca.key").exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn stage_pki_strict_fails_when_missing_or_private_key_injected() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp = std::env::temp_dir().join(format!("xtask_pki_err_{nanos}"));
    let rootfs = tmp.join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();

    let non_strict = stage_pki_and_ca_bundle(&tmp, &rootfs, false).unwrap();
    assert_eq!(non_strict.ca_bundles_staged, 0);
    assert_eq!(non_strict.pki_certs_staged, 0);
    assert!(stage_pki_and_ca_bundle(&tmp, &rootfs, true).is_err());

    let ssl_dir = tmp.join("runtime/sdk/sysroot/etc/ssl/certs");
    fs::create_dir_all(&ssl_dir).unwrap();
    fs::write(
        ssl_dir.join("ca-certificates.crt"),
        concat!("-----BEGIN ", "PRIVATE ", "KEY-----\nLEAK\n-----END ", "PRIVATE ", "KEY-----\n"),
    )
    .unwrap();
    assert!(stage_pki_and_ca_bundle(&tmp, &rootfs, true).is_err());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn sign_kernel_and_secure_boot_bundle_roundtrip() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp = std::env::temp_dir().join(format!("xtask_vboot_test_{nanos}"));
    fs::create_dir_all(&tmp).unwrap();

    let run_ssl = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .current_dir(&tmp)
            .output()
            .expect("openssl required");
        assert!(
            out.status.success(),
            "openssl {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    fs::write(
        tmp.join("root.ext"),
        "basicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n",
    )
    .unwrap();
    fs::write(
        tmp.join("tier0.ext"),
        "basicConstraints = critical,CA:TRUE,pathlen:0\nkeyUsage = critical,digitalSignature,keyCertSign,cRLSign\nextendedKeyUsage = codeSigning\ncertificatePolicies = 1.3.6.1.4.1.61337.1.0\n",
    )
    .unwrap();
    run_ssl(&["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "root.key"]);
    run_ssl(&["req", "-new", "-sha384", "-key", "root.key", "-subj", "/O=DinoForgeOS/CN=DinoForgeOS Root CA", "-out", "root.csr"]);
    run_ssl(&["x509", "-req", "-sha384", "-in", "root.csr", "-signkey", "root.key", "-days", "30", "-extfile", "root.ext", "-out", "root.crt"]);

    run_ssl(&["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "tier0.key"]);
    run_ssl(&["req", "-new", "-sha384", "-key", "tier0.key", "-subj", "/O=DinoForgeOS/CN=DinoForgeOS Tier-0 Kernel CA", "-out", "tier0.csr"]);
    run_ssl(&["x509", "-req", "-sha384", "-in", "tier0.csr", "-CA", "root.crt", "-CAkey", "root.key", "-CAcreateserial", "-days", "30", "-extfile", "tier0.ext", "-out", "tier0.crt"]);

    let kernel_path = tmp.join("KERNEL.ELF");
    fs::write(&kernel_path, b"\x7fELF_XTASK_SIGN_KERNEL_PAYLOAD").unwrap();
    run_ssl(&["dgst", "-sha384", "-sign", "tier0.key", "-out", "kernel.sig", "KERNEL.ELF"]);
    let sig_der = fs::read(tmp.join("kernel.sig")).unwrap();
    let sig_b64 = encode_base64(&sig_der);
    let oracle_json_path = tmp.join("oracle.json");
    fs::write(
        &oracle_json_path,
        format!(r#"{{"tier":0,"signatures":[{{"file":"KERNEL.ELF","signature_b64":"{sig_b64}"}}]}}"#),
    )
    .unwrap();

    let signed_path = tmp.join("KERNEL.SIGNED.ELF");
    let detached_path = tmp.join("KERNEL.SIG");
    attach_kernel_signature_cli(
        &kernel_path,
        Some(&signed_path),
        Some(&detached_path),
        None,
        Some(&oracle_json_path),
        &tmp.join("tier0.crt"),
        Some(&tmp.join("root.crt")),
        &tmp.join("root.crt"),
    )
    .expect("attach_kernel_signature_cli should succeed");

    verify_signed_kernel_cli(&signed_path, None, &tmp.join("root.crt")).unwrap();
    verify_signed_kernel_cli(&kernel_path, Some(&detached_path), &tmp.join("root.crt")).unwrap();

    let mut tampered = fs::read(&signed_path).unwrap();
    tampered[5] ^= 0x01;
    let tampered_path = tmp.join("KERNEL.TAMPERED.ELF");
    fs::write(&tampered_path, &tampered).unwrap();
    assert!(verify_signed_kernel_cli(&tampered_path, None, &tmp.join("root.crt")).is_err());

    let sb_dir = tmp.join("secureboot");
    generate_secure_boot_bundle(&sb_dir, &tmp.join("root.crt"), &tmp.join("tier0.crt")).unwrap();
    let pk_esl = fs::read(sb_dir.join("PK.esl")).unwrap();
    let kek_esl = fs::read(sb_dir.join("KEK.esl")).unwrap();
    let db_esl = fs::read(sb_dir.join("db.esl")).unwrap();
    assert_eq!(&pk_esl[..16], &EFI_CERT_X509_GUID);
    assert_eq!(pk_esl, kek_esl);
    assert_eq!(&db_esl[..16], &EFI_CERT_X509_GUID);
    let first_list_size = u32::from_le_bytes(db_esl[16..20].try_into().unwrap()) as usize;
    assert_eq!(&db_esl[first_list_size..first_list_size + 16], &EFI_CERT_X509_GUID);
    assert!(sb_dir.join("dinoforge-root-ca.cer").is_file());
    assert!(sb_dir.join("dinoforge-tier0-kernel-ca.cer").is_file());
    assert!(sb_dir.join("README-SECUREBOOT.txt").is_file());

    let _ = fs::remove_dir_all(&tmp);
}
