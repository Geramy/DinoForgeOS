use std::fs;
use std::path::Path;

use dinopkg_core::PackageSignatureEnvelope;

use super::build_bundle::{build_dpk_from_dir, parse_build_args};
use super::pkg_install::{run_pkg_install, run_pkg_update};
use super::pkg_verify::{run_pkg_pki, run_pkg_verify};
use super::print_help;
use super::publish_cmd::load_signing_key;
use crate::consent::ConsentManager;
use crate::error::{ClientError, IoContextExt, Result};
use crate::store::PackageStore;
use crate::verify::TrustStore;

pub(super) fn run_pkg(root: &Path, args: &[String]) -> Result<i32> {
    if args.is_empty() {
        print_help();
        return Ok(0);
    }
    let store = PackageStore::new(root);
    let trust = TrustStore::load_or_default(root)?;
    let consent = ConsentManager::new(root);

    match args[0].as_str() {
        "install" => run_pkg_install(root, &store, trust, &consent, &args[1..]),
        "update" => run_pkg_update(root, &store, trust, &consent, &args[1..]),
        "remove" => {
            let name = args.get(1).ok_or_else(|| {
                ClientError::InvalidArg("dino pkg remove requires <name>".to_owned())
            })?;
            let cascade = args.iter().skip(2).any(|a| a == "--cascade");
            let report = store.remove(name, cascade)?;
            println!(
                "removed '{name}' (gen-{} -> gen-{}, {}us)",
                report.from_generation, report.to_generation, report.elapsed_us
            );
            Ok(0)
        }
        "rollback" => {
            let target_gen = match args.get(1) {
                Some(s) => Some(
                    s.trim_start_matches("gen-")
                        .parse::<u64>()
                        .map_err(|_| ClientError::InvalidArg(format!("invalid generation '{s}'")))?,
                ),
                None => None,
            };
            let report = store.rollback(target_gen)?;
            println!(
                "rolled back gen-{} -> gen-{} in {}us",
                report.from_generation, report.to_generation, report.elapsed_us
            );
            Ok(0)
        }
        "list" => {
            let cur = store.current_generation()?;
            println!("generation: gen-{}", cur.generation);
            for rec in cur.packages.values() {
                println!(
                    "{} {} ({}) [{}]",
                    rec.name,
                    rec.version,
                    rec.arch.as_str(),
                    rec.store_id
                );
            }
            Ok(0)
        }
        "info" => {
            let name = args.get(1).ok_or_else(|| {
                ClientError::InvalidArg("dino pkg info requires <name>".to_owned())
            })?;
            let cur = store.current_generation()?;
            let rec = cur
                .packages
                .get(name)
                .ok_or_else(|| ClientError::NotFound(name.clone()))?;
            println!("{}", serde_json::to_string_pretty(rec)?);
            Ok(0)
        }
        "verify" => run_pkg_verify(root, &trust, &args[1..]),
        "pki" => run_pkg_pki(root, &args[1..]),
        "gc" => {
            let mut keep = 1usize;
            if args.len() >= 3 && args[1] == "--keep" {
                keep = args[2]
                    .parse::<usize>()
                    .map_err(|_| ClientError::InvalidArg("invalid --keep value".to_owned()))?;
            }
            let report = store.gc(keep)?;
            println!(
                "gc removed {} generation(s) and {} store package(s); retained {}",
                report.removed_generations.len(),
                report.removed_store_ids.len(),
                report.retained_store_ids
            );
            Ok(0)
        }
        "build" => {
            let (pkg_dir, out_path, key_path) = parse_build_args(&args[1..])?;
            let (archive, dpk_bytes) = build_dpk_from_dir(&pkg_dir)?;
            let target_out = out_path.unwrap_or_else(|| {
                pkg_dir.join(format!(
                    "{}-{}-{}.dpk",
                    archive.manifest.name,
                    archive.manifest.version,
                    archive.manifest.arch.as_str()
                ))
            });
            fs::write(&target_out, &dpk_bytes)
                .io_ctx(|| format!("write '{}'", target_out.display()))?;
            if let Some(kp) = key_path {
                let (sk, key_id) = load_signing_key(&kp)?;
                let env = PackageSignatureEnvelope::sign_publisher(
                    &archive.manifest,
                    archive.archive_blake3,
                    key_id,
                    &sk,
                )?;
                let sig_path = target_out.with_extension("envelope.json");
                fs::write(&sig_path, serde_json::to_vec_pretty(&env)?)
                    .io_ctx(|| format!("write '{}'", sig_path.display()))?;
            }
            println!(
                "built {} (archive_blake3={})",
                target_out.display(),
                hex::encode(archive.archive_blake3)
            );
            Ok(0)
        }
        "consent" => run_consent(&consent, &args[1..]),
        other => Err(ClientError::InvalidArg(format!(
            "unknown dino pkg subcommand '{other}'"
        ))),
    }
}

fn run_consent(consent: &ConsentManager, args: &[String]) -> Result<i32> {
    if args.is_empty() || args[0] == "list" {
        let q = consent.load_queue()?;
        println!("{}", serde_json::to_string_pretty(&q)?);
        return Ok(0);
    }
    match args[0].as_str() {
        "approve" => {
            let id = args.get(1).ok_or_else(|| {
                ClientError::InvalidArg("dino pkg consent approve requires <request_id>".to_owned())
            })?;
            let req = consent.resolve_request(id, true)?;
            println!("approved {} for {} {}", req.request_id, req.package, req.version);
            Ok(0)
        }
        "deny" => {
            let id = args.get(1).ok_or_else(|| {
                ClientError::InvalidArg("dino pkg consent deny requires <request_id>".to_owned())
            })?;
            let req = consent.resolve_request(id, false)?;
            println!("denied {} for {} {}", req.request_id, req.package, req.version);
            Ok(0)
        }
        other => Err(ClientError::InvalidArg(format!(
            "unknown consent action '{other}'"
        ))),
    }
}
