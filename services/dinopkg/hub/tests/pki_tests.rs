mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use dinopkg_core::{
    OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3,
    OID_DINOFORGE_TIER_4, X509Certificate, X509Crl, generate_keypair,
};
use dinopkg_hub::{
    AcceptedSubmissionResponse, HubPki, IssueCertRequest, IssueCertResponse, RegistryDb,
    RevokeCertRequest, RevokeCertResponse, X509CertRecord, cert_issue_transcript,
    cert_revoke_transcript,
};

use common::{
    TempTestDir, TestServer, build_signed_dpk, connect_sse_and_collect, http_request,
    make_dpk_submit_request, make_pipeline_dispatcher, now_ms, register_publisher_http,
};

fn run_openssl(args: &[&str], cwd: &Path) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("openssl CLI must be installed");
    assert!(
        out.status.success(),
        "openssl {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn gen_p384_key(dir: &Path, name: &str) {
    run_openssl(
        &[
            "ecparam",
            "-name",
            "secp384r1",
            "-genkey",
            "-noout",
            "-out",
            &format!("{name}.key"),
        ],
        dir,
    );
}

fn issue_fixture_cert(
    dir: &Path,
    name: &str,
    cn: &str,
    ext_cfg: &str,
    ca_cert: Option<&str>,
    ca_key: Option<&str>,
    serial_hex: &str,
    days: &str,
) {
    gen_p384_key(dir, name);
    let csr_path = format!("{name}.csr");
    let key_path = format!("{name}.key");
    let crt_path = format!("{name}.crt");
    let ext_path = format!("{name}.ext");
    fs::write(dir.join(&ext_path), ext_cfg).unwrap();

    run_openssl(
        &[
            "req",
            "-new",
            "-sha384",
            "-key",
            &key_path,
            "-subj",
            &format!("/O=DinoForgeOS/CN={cn}"),
            "-out",
            &csr_path,
        ],
        dir,
    );

    match (ca_cert, ca_key) {
        (None, None) => {
            run_openssl(
                &[
                    "x509",
                    "-req",
                    "-sha384",
                    "-in",
                    &csr_path,
                    "-signkey",
                    &key_path,
                    "-set_serial",
                    serial_hex,
                    "-days",
                    days,
                    "-extfile",
                    &ext_path,
                    "-out",
                    &crt_path,
                ],
                dir,
            );
        }
        (Some(cc), Some(ck)) => {
            run_openssl(
                &[
                    "x509",
                    "-req",
                    "-sha384",
                    "-in",
                    &csr_path,
                    "-CA",
                    cc,
                    "-CAkey",
                    ck,
                    "-set_serial",
                    serial_hex,
                    "-days",
                    days,
                    "-extfile",
                    &ext_path,
                    "-out",
                    &crt_path,
                ],
                dir,
            );
        }
        _ => unreachable!(),
    }
}

fn setup_five_tier_pki_dir(pki_dir: &Path) {
    // Root CA
    issue_fixture_cert(
        pki_dir,
        "dinoforge-root-ca",
        "DinoForgeOS Root CA",
        "basicConstraints = critical, CA:TRUE, pathlen:1\n\
         keyUsage = critical, keyCertSign, cRLSign\n",
        None,
        None,
        "0x01",
        "3650",
    );

    // Tier 0..4 CAs (using dinoforge-tier*-*.crt naming)
    for (tier, filename, oid, cn) in [
        (0, "dinoforge-tier0-kernel-ca", OID_DINOFORGE_TIER_0, "DinoForgeOS Tier 0 Kernel CA"),
        (1, "dinoforge-tier1-driver-ca", OID_DINOFORGE_TIER_1, "DinoForgeOS Tier 1 Driver CA"),
        (2, "dinoforge-tier2-system-ca", OID_DINOFORGE_TIER_2, "DinoForgeOS Tier 2 System CA"),
        (3, "dinoforge-tier3-pkg-ca", OID_DINOFORGE_TIER_3, "DinoForgeOS Tier 3 App CA"),
        (4, "dinoforge-tier4-tls-ca", OID_DINOFORGE_TIER_4, "DinoForgeOS Tier 4 TLS CA"),
    ] {
        let ext = format!(
            "basicConstraints = critical, CA:TRUE, pathlen:0\n\
             keyUsage = critical, keyCertSign, cRLSign\n\
             certificatePolicies = {oid}\n"
        );
        issue_fixture_cert(
            pki_dir,
            filename,
            cn,
            &ext,
            Some("dinoforge-root-ca.crt"),
            Some("dinoforge-root-ca.key"),
            &format!("0x1{tier}"),
            "1825",
        );
    }

    // Tier-4 TLS leaf certificate (for policy rejection testing against code signing)
    issue_fixture_cert(
        pki_dir,
        "tls-leaf",
        "tls.dinoforge.local",
        &format!(
            "basicConstraints = critical, CA:FALSE\n\
             keyUsage = critical, digitalSignature, keyEncipherment\n\
             extendedKeyUsage = critical, serverAuth, clientAuth\n\
             certificatePolicies = {OID_DINOFORGE_TIER_4}\n"
        ),
        Some("dinoforge-tier4-tls-ca.crt"),
        Some("dinoforge-tier4-tls-ca.key"),
        "0x4401",
        "365",
    );
}

fn sign_payload_ecdsa_sha384(dir: &Path, key_file: &str, payload: &[u8]) -> Vec<u8> {
    let payload_path = dir.join("payload.bin");
    let sig_path = dir.join("payload.sig");
    fs::write(&payload_path, payload).unwrap();
    run_openssl(
        &[
            "dgst",
            "-sha384",
            "-sign",
            key_file,
            "-out",
            sig_path.to_str().unwrap(),
            payload_path.to_str().unwrap(),
        ],
        dir,
    );
    fs::read(&sig_path).unwrap()
}

#[tokio::test]
async fn tier3_cert_issuance_signed_submission_revocation_crl_and_five_tier_policy_isolation() {
    let data_dir = TempTestDir::new("hub-pki-data");
    let pki_dir = TempTestDir::new("hub-pki-ca");
    let client_dir = TempTestDir::new("hub-pki-client");
    setup_five_tier_pki_dir(pki_dir.path());

    let pki = HubPki::load_from_dir(pki_dir.path()).expect("load HubPki");
    assert!(pki.has_tier3_issuer());

    let (reg_sk, _) = generate_keypair().unwrap();
    let db = RegistryDb::open(data_dir.path(), "hub.dinoforgeos.test/log/v1", reg_sk.clone()).unwrap();
    let dispatcher = make_pipeline_dispatcher(&db, reg_sk);
    let srv = TestServer::start_with_pki(db.clone(), dispatcher, pki, 32 * 1024 * 1024).await;

    // 1. Initial CRL #1 is available immediately via GET /v1/pki/crl.pem
    let crl1_resp = http_request(&srv, "GET", "/v1/pki/crl.pem", &[]).await;
    assert_eq!(crl1_resp.status, 200);
    assert_eq!(crl1_resp.header("content-type"), Some("application/x-pem-file"));
    assert_eq!(crl1_resp.header("x-dinopkg-crl-number"), Some("1"));
    let crl1 = X509Crl::from_pem_or_der(&crl1_resp.body).expect("parse initial CRL");
    assert!(crl1.revoked_serials.is_empty());

    // 2. Register publisher and issue Tier-3 cert via CSR PEM
    let (pub_sk, _) = generate_keypair().unwrap();
    assert_eq!(register_publisher_http(&srv, "pki-dev", &pub_sk).await, 201);

    gen_p384_key(client_dir.path(), "publisher");
    run_openssl(
        &[
            "req",
            "-new",
            "-sha384",
            "-key",
            "publisher.key",
            "-subj",
            "/O=DinoForgeOS/CN=pki-dev-app-signer",
            "-out",
            "publisher.csr",
        ],
        client_dir.path(),
    );
    let csr_pem = fs::read_to_string(client_dir.path().join("publisher.csr")).unwrap();

    let ts_issue = now_ms();
    let issue_nonce = "cert-issue-nonce-1";
    let issue_sig = pub_sk
        .sign(&cert_issue_transcript(
            "pki-dev",
            "pki-dev-app-signer",
            &csr_pem,
            365,
            issue_nonce,
            ts_issue,
        ))
        .to_bytes();
    let issue_req = IssueCertRequest {
        publisher_id: "pki-dev".to_owned(),
        common_name: "pki-dev-app-signer".to_owned(),
        csr_pem: Some(csr_pem),
        public_key_pem: None,
        validity_days: Some(365),
        nonce: issue_nonce.to_owned(),
        timestamp_ms: ts_issue,
        signature: hex::encode(issue_sig),
    };
    let issue_resp = http_request(
        &srv,
        "POST",
        "/v1/certs/issue",
        &serde_json::to_vec(&issue_req).unwrap(),
    )
    .await;
    assert_eq!(issue_resp.status, 201);
    let issued: IssueCertResponse = serde_json::from_slice(&issue_resp.body).unwrap();
    assert_eq!(issued.tier, 3);
    assert_eq!(issued.policy_oid, OID_DINOFORGE_TIER_3);
    assert_eq!(issued.crl_url, "/v1/pki/crl.pem");
    assert_eq!(issued.spki_sha256.len(), 64);

    let parsed_leaf = X509Certificate::from_pem_or_der(issued.cert_pem.as_bytes()).unwrap();
    assert_eq!(parsed_leaf.serial_hex(), issued.serial_hex);
    assert!(parsed_leaf.has_code_signing_eku());
    assert!(!parsed_leaf.basic_constraints.unwrap().is_ca);

    // Verify GET /v1/pki/certs/:serial returns active record
    let cert_lookup = http_request(
        &srv,
        "GET",
        &format!("/v1/pki/certs/{}", issued.serial_hex),
        &[],
    )
    .await;
    assert_eq!(cert_lookup.status, 200);
    let cert_rec: X509CertRecord = serde_json::from_slice(&cert_lookup.body).unwrap();
    assert_eq!(cert_rec.serial_hex, issued.serial_hex);
    assert!(cert_rec.revoked_at_ms.is_none());

    // 3. Submit signed .dpk with Tier-3 X.509 cert + ECDSA signature -> 202 Accepted -> accepted
    let (m1, dpk1, env1) = build_signed_dpk(
        "pki-app",
        "1.0.0",
        "aarch64",
        "pki-dev",
        &[("bin/pki-app", b"tier3 signed payload", true)],
        &pub_sk,
    );
    let x509_sig1 = sign_payload_ecdsa_sha384(client_dir.path(), "publisher.key", &dpk1);
    let mut sub1 = make_dpk_submit_request(&m1, &dpk1, env1, "sub-x509-1", now_ms(), &pub_sk);
    sub1.x509_cert_pem = Some(issued.cert_pem.clone());
    sub1.x509_chain_pem = Some(issued.chain_pem.clone());
    sub1.x509_signature = Some(BASE64_STD.encode(&x509_sig1));
    sub1.artifact_class = Some("tier3_app".to_owned());

    let sub1_resp = http_request(
        &srv,
        "POST",
        "/v1/submissions",
        &serde_json::to_vec(&sub1).unwrap(),
    )
    .await;
    assert_eq!(sub1_resp.status, 202);
    let acc1: AcceptedSubmissionResponse = serde_json::from_slice(&sub1_resp.body).unwrap();
    let (_, done1) = connect_sse_and_collect(&srv, &acc1.stream_url).await;
    assert_eq!(done1, "accepted");

    // 4. HARD REJECT: Tier-3 cert claiming Tier-0 kernel artifact (or Tier-1/Tier-2) -> 403 Forbidden
    for forbidden_class in ["tier0_kernel", "tier1_driver", "tier2_system"] {
        let mut sub_bad_tier = make_dpk_submit_request(
            &m1,
            &dpk1,
            build_signed_dpk(
                "pki-app",
                "1.0.0",
                "aarch64",
                "pki-dev",
                &[("bin/pki-app", b"tier3 signed payload", true)],
                &pub_sk,
            )
            .2,
            &format!("sub-bad-{forbidden_class}"),
            now_ms(),
            &pub_sk,
        );
        sub_bad_tier.x509_cert_pem = Some(issued.cert_pem.clone());
        sub_bad_tier.x509_chain_pem = Some(issued.chain_pem.clone());
        sub_bad_tier.x509_signature = Some(hex::encode(&x509_sig1));
        sub_bad_tier.artifact_class = Some(forbidden_class.to_owned());

        let r = http_request(
            &srv,
            "POST",
            "/v1/submissions",
            &serde_json::to_vec(&sub_bad_tier).unwrap(),
        )
        .await;
        assert_eq!(
            r.status, 403,
            "Tier-3 cert claiming {forbidden_class} MUST be hard-rejected with 403"
        );
    }

    // 5. HARD REJECT: Tier-4 TLS cert attempting to sign code -> 403 Forbidden
    let tls_cert_pem = fs::read_to_string(pki_dir.path().join("tls-leaf.crt")).unwrap();
    let tls_ca_pem = fs::read_to_string(pki_dir.path().join("dinoforge-tier4-tls-ca.crt")).unwrap();
    let tls_sig = sign_payload_ecdsa_sha384(
        pki_dir.path(),
        "tls-leaf.key",
        &dpk1,
    );
    let (_, _, env_tls) = build_signed_dpk(
        "pki-app",
        "1.0.0",
        "aarch64",
        "pki-dev",
        &[("bin/pki-app", b"tier3 signed payload", true)],
        &pub_sk,
    );
    let mut sub_tls = make_dpk_submit_request(&m1, &dpk1, env_tls, "sub-tier4-tls", now_ms(), &pub_sk);
    sub_tls.x509_cert_pem = Some(tls_cert_pem);
    sub_tls.x509_chain_pem = Some(tls_ca_pem);
    sub_tls.x509_signature = Some(BASE64_STD.encode(&tls_sig));
    sub_tls.artifact_class = Some("tier3_app".to_owned());

    let tls_resp = http_request(
        &srv,
        "POST",
        "/v1/submissions",
        &serde_json::to_vec(&sub_tls).unwrap(),
    )
    .await;
    assert_eq!(
        tls_resp.status, 403,
        "Tier-4 TLS cert signing code MUST be hard-rejected with 403"
    );

    // 6. Revoke the Tier-3 cert -> CRL #2 regenerated -> subsequent submission HARD REJECTED!
    let ts_rev = now_ms();
    let rev_nonce = "cert-revoke-nonce-1";
    let rev_reason = "key_compromise";
    let rev_sig = pub_sk
        .sign(&cert_revoke_transcript(
            "pki-dev",
            &issued.serial_hex,
            rev_reason,
            rev_nonce,
            ts_rev,
        ))
        .to_bytes();
    let rev_req = RevokeCertRequest {
        publisher_id: "pki-dev".to_owned(),
        serial_hex: issued.serial_hex.clone(),
        reason: Some(rev_reason.to_owned()),
        nonce: rev_nonce.to_owned(),
        timestamp_ms: ts_rev,
        signature: hex::encode(rev_sig),
    };
    let rev_resp = http_request(
        &srv,
        "POST",
        "/v1/certs/revoke",
        &serde_json::to_vec(&rev_req).unwrap(),
    )
    .await;
    assert_eq!(rev_resp.status, 200);
    let rev_body: RevokeCertResponse = serde_json::from_slice(&rev_resp.body).unwrap();
    assert_eq!(rev_body.serial_hex, issued.serial_hex);
    assert_eq!(rev_body.crl_number, 2);
    assert_eq!(rev_body.revoke_reason, "key_compromise");

    // GET /v1/pki/crl.pem now contains revoked serial
    let crl2_resp = http_request(&srv, "GET", "/v1/pki/crl.pem", &[]).await;
    assert_eq!(crl2_resp.status, 200);
    assert_eq!(crl2_resp.header("x-dinopkg-crl-number"), Some("2"));
    let crl2 = X509Crl::from_pem_or_der(&crl2_resp.body).expect("parse CRL #2");
    assert!(crl2.is_serial_revoked(parsed_leaf.normalized_serial()));

    // GET /v1/pki/certs/:serial shows revoked_at_ms & reason
    let cert_lookup2 = http_request(
        &srv,
        "GET",
        &format!("/v1/pki/certs/{}", issued.serial_hex),
        &[],
    )
    .await;
    let cert_rec2: X509CertRecord = serde_json::from_slice(&cert_lookup2.body).unwrap();
    assert!(cert_rec2.revoked_at_ms.is_some());
    assert_eq!(cert_rec2.revoke_reason.as_deref(), Some("key_compromise"));

    // Subsequent submission using the revoked Tier-3 cert MUST be hard-rejected (403 Forbidden)!
    let (m2, dpk2, env2) = build_signed_dpk(
        "pki-app",
        "1.0.1",
        "aarch64",
        "pki-dev",
        &[("bin/pki-app", b"revoked cert attempt", true)],
        &pub_sk,
    );
    let x509_sig2 = sign_payload_ecdsa_sha384(client_dir.path(), "publisher.key", &dpk2);
    let mut sub2 = make_dpk_submit_request(&m2, &dpk2, env2, "sub-revoked-after", now_ms(), &pub_sk);
    sub2.x509_cert_pem = Some(issued.cert_pem);
    sub2.x509_chain_pem = Some(issued.chain_pem);
    sub2.x509_signature = Some(BASE64_STD.encode(&x509_sig2));
    sub2.artifact_class = Some("tier3_app".to_owned());

    let sub2_resp = http_request(
        &srv,
        "POST",
        "/v1/submissions",
        &serde_json::to_vec(&sub2).unwrap(),
    )
    .await;
    assert_eq!(
        sub2_resp.status, 403,
        "Revoked Tier-3 cert MUST be hard-rejected with 403"
    );

    // 7. Also verify issuing via public_key_pem works cleanly
    run_openssl(
        &["ec", "-in", "publisher.key", "-pubout", "-out", "publisher.pub.pem"],
        client_dir.path(),
    );
    let pub_pem = fs::read_to_string(client_dir.path().join("publisher.pub.pem")).unwrap();
    let ts_pk = now_ms();
    let pk_nonce = "cert-issue-pubkey-1";
    let pk_sig = pub_sk
        .sign(&cert_issue_transcript(
            "pki-dev",
            "pki-dev-pubkey-signer",
            &pub_pem,
            90,
            pk_nonce,
            ts_pk,
        ))
        .to_bytes();
    let pk_req = IssueCertRequest {
        publisher_id: "pki-dev".to_owned(),
        common_name: "pki-dev-pubkey-signer".to_owned(),
        csr_pem: None,
        public_key_pem: Some(pub_pem),
        validity_days: Some(90),
        nonce: pk_nonce.to_owned(),
        timestamp_ms: ts_pk,
        signature: hex::encode(pk_sig),
    };
    let pk_resp = http_request(
        &srv,
        "POST",
        "/v1/certs/issue",
        &serde_json::to_vec(&pk_req).unwrap(),
    )
    .await;
    assert_eq!(pk_resp.status, 201);

    // 8. HARD REJECT: Expired Tier-3 cert -> 401 Unauthorized
    let exp_dir = TempTestDir::new("hub-pki-expired");
    gen_p384_key(exp_dir.path(), "expired");
    run_openssl(
        &[
            "req",
            "-new",
            "-sha384",
            "-key",
            "expired.key",
            "-subj",
            "/O=DinoForgeOS/CN=Expired Signer",
            "-out",
            "expired.csr",
        ],
        exp_dir.path(),
    );
    let exp_db = exp_dir.path().join("db");
    fs::create_dir_all(&exp_db).unwrap();
    fs::write(exp_db.join("index.txt"), "").unwrap();
    fs::write(exp_db.join("serial"), "9901\n").unwrap();
    let exp_ext = format!(
        "basicConstraints = critical, CA:FALSE\n\
         keyUsage = critical, digitalSignature\n\
         extendedKeyUsage = critical, codeSigning\n\
         certificatePolicies = {OID_DINOFORGE_TIER_3}\n"
    );
    fs::write(exp_dir.path().join("expired.ext"), &exp_ext).unwrap();
    let exp_cnf = format!(
        "[ ca ]\n\
         default_ca = CA_default\n\
         [ CA_default ]\n\
         database = {db}/index.txt\n\
         serial = {db}/serial\n\
         new_certs_dir = {db}\n\
         unique_subject = no\n\
         default_md = sha384\n\
         policy = policy_anything\n\
         [ policy_anything ]\n\
         organizationName = optional\n\
         commonName = supplied\n",
        db = exp_db.display()
    );
    fs::write(exp_dir.path().join("ca.cnf"), exp_cnf).unwrap();
    run_openssl(
        &[
            "ca",
            "-batch",
            "-config",
            "ca.cnf",
            "-cert",
            pki_dir.path().join("dinoforge-tier3-pkg-ca.crt").to_str().unwrap(),
            "-keyfile",
            pki_dir.path().join("dinoforge-tier3-pkg-ca.key").to_str().unwrap(),
            "-in",
            "expired.csr",
            "-extfile",
            "expired.ext",
            "-startdate",
            "20200101000000Z",
            "-enddate",
            "20200102000000Z",
            "-out",
            "expired.crt",
        ],
        exp_dir.path(),
    );
    let exp_cert_pem = fs::read_to_string(exp_dir.path().join("expired.crt")).unwrap();
    let exp_sig = sign_payload_ecdsa_sha384(exp_dir.path(), "expired.key", &dpk2);
    let (_, _, env_exp) = build_signed_dpk(
        "pki-app",
        "1.0.2",
        "aarch64",
        "pki-dev",
        &[("bin/pki-app", b"revoked cert attempt", true)],
        &pub_sk,
    );
    let mut sub_exp = make_dpk_submit_request(&m2, &dpk2, env_exp, "sub-expired", now_ms(), &pub_sk);
    sub_exp.x509_cert_pem = Some(exp_cert_pem);
    sub_exp.x509_chain_pem = None;
    sub_exp.x509_signature = Some(BASE64_STD.encode(&exp_sig));
    sub_exp.artifact_class = Some("tier3_app".to_owned());

    let exp_resp = http_request(
        &srv,
        "POST",
        "/v1/submissions",
        &serde_json::to_vec(&sub_exp).unwrap(),
    )
    .await;
    assert_eq!(exp_resp.status, 401, "Expired Tier-3 cert MUST be rejected with 401");
}
