//! Dependency checksum & CVE advisory validation over `Package.toml` and lockfiles.

use std::collections::BTreeMap;

use dinopkg_core::PackageManifest;
use semver::{Version, VersionReq};

use super::GATE_NUM;
use crate::events::GateDiagnostic;
use crate::types::VerifierConfig;

pub(super) fn check_dependencies_and_advisories(
    manifest: &PackageManifest,
    files: &BTreeMap<String, &[u8]>,
    config: &VerifierConfig,
    diagnostics: &mut Vec<GateDiagnostic>,
) {
    // Check declared dependencies in Package.toml against advisories.
    for (dep_name, dep_req) in &manifest.dependencies {
        for adv in &config.advisories {
            if &adv.package == dep_name
                && let Ok(affected) = VersionReq::parse(&adv.affected_req)
            {
                let probe_versions = [
                    Version::new(0, 1, 0),
                    Version::new(0, 4, 0),
                    Version::new(1, 0, 0),
                    Version::new(1, 1, 0),
                ];
                if probe_versions
                    .iter()
                    .any(|v| dep_req.matches(v) && affected.matches(v))
                {
                    diagnostics.push(GateDiagnostic::error(
                        GATE_NUM,
                        "Package.toml",
                        1,
                        "G2_CVE_ADVISORY",
                        format!(
                            "dependency '{dep_name}' ({dep_req}) permits vulnerable versions matching {} ({}): {}",
                            adv.advisory_id, adv.affected_req, adv.summary
                        ),
                    ));
                }
            }
        }
    }

    // Check Cargo.lock or dinopkg.lock if present.
    for lock_name in ["Cargo.lock", "dinopkg.lock"] {
        if let Some(lock_bytes) = files.get(lock_name) {
            if let Ok(lock_str) = core::str::from_utf8(lock_bytes) {
                validate_lockfile(lock_name, lock_str, config, diagnostics);
            } else {
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    lock_name,
                    1,
                    "G2_LOCKFILE_UTF8",
                    format!("{lock_name} is not valid UTF-8"),
                ));
            }
        }
    }
}

fn validate_lockfile(
    lock_name: &str,
    lock_str: &str,
    config: &VerifierConfig,
    diagnostics: &mut Vec<GateDiagnostic>,
) {
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<Version> = None;
    let mut cur_line: u32 = 1;

    for (idx, line) in lock_str.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            cur_name = None;
            cur_ver = None;
            cur_line = line_no;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("name = ") {
            cur_name = Some(rest.trim_matches('"').to_owned());
            cur_line = line_no;
        } else if let Some(rest) = trimmed.strip_prefix("version = ") {
            if let Ok(v) = Version::parse(rest.trim_matches('"')) {
                cur_ver = Some(v);
            }
            if let (Some(pkg), Some(ver)) = (&cur_name, &cur_ver) {
                for adv in &config.advisories {
                    if &adv.package == pkg
                        && let Ok(affected) = VersionReq::parse(&adv.affected_req)
                        && affected.matches(ver)
                    {
                        diagnostics.push(GateDiagnostic::error(
                            GATE_NUM,
                            lock_name,
                            cur_line,
                            "G2_CVE_ADVISORY",
                            format!(
                                "locked dependency '{pkg} {ver}' is affected by {} ({}): {}",
                                adv.advisory_id, adv.affected_req, adv.summary
                            ),
                        ));
                    }
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("source = ") {
            let src = rest.trim_matches('"');
            if src.starts_with("http://") || src.starts_with("git+http://") {
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    lock_name,
                    line_no,
                    "G2_INSECURE_DEP_SOURCE",
                    format!("unencrypted dependency source '{src}' is forbidden"),
                ));
            }
        } else if let Some(rest) = trimmed.strip_prefix("checksum = ") {
            let csum = rest.trim_matches('"');
            if csum.len() != 64 || !csum.bytes().all(|b| b.is_ascii_hexdigit()) {
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    lock_name,
                    line_no,
                    "G2_BAD_LOCKFILE_CHECKSUM",
                    format!("invalid dependency checksum '{csum}' (expected 64-char hex digest)"),
                ));
            }
        }
    }
}
