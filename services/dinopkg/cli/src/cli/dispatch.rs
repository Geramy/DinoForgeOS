//! Subcommand dispatch handlers for `dinopkg`.

use super::{CertCommands, Cli, Commands};
use crate::cert::{CertIssueOptions, CertRevokeOptions, run_cert_issue, run_cert_revoke};
use crate::check::{CheckOptions, run_check};
use crate::error::Result;
use crate::init::{InitOptions, ProjectTemplate, run_init};
use crate::keys::{KeygenOptions, run_keygen};
use crate::pack::{PackOptions, run_pack};
use crate::status::{StatusOptions, print_status_summary, run_status};
use crate::submit::{SubmitOptions, run_submit};

pub fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Keygen {
            out,
            publisher_id,
            register,
            hub,
            force,
            json,
        } => {
            let res = run_keygen(KeygenOptions {
                out_dir: out,
                publisher_id,
                register,
                hub_url: hub,
                force,
                json,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("Generated Ed25519 publisher keypair:");
                println!("  key_id:      {}", res.key_id);
                println!("  publisher:   {}", res.publisher_id);
                println!("  private key: {}", res.private_key_path.display());
                println!("  public key:  {}", res.public_key_path.display());
                if let Some(cp) = &res.cert_path {
                    println!("  registered:  {} (cert={})", res.registered, cp.display());
                }
            }
        }
        Commands::Init {
            template,
            name,
            dir,
            publisher,
            force,
            json,
        } => {
            let tpl = ProjectTemplate::parse(&template)?;
            let res = run_init(InitOptions {
                template: tpl,
                name,
                parent_dir: dir,
                publisher_id: publisher,
                force,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "Initialized {} project '{}' in {}",
                    res.template,
                    res.name,
                    res.project_dir.display()
                );
                for f in &res.files {
                    println!("  + {f}");
                }
            }
        }
        Commands::Check {
            root,
            manifest,
            isas,
            cert,
            pki_dir,
            hub,
            tier,
            json,
        } => {
            let report = run_check(&CheckOptions {
                root_dir: root,
                manifest_path: manifest,
                target_isas: isas,
                cert_path: cert,
                pki_dir,
                hub_url: hub,
                tier,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "PASS check: {} {} ({}) manifest_b3={} binaries={} shaders={}",
                    report.package_name,
                    report.version,
                    report.arch,
                    &report.manifest_blake3[..16],
                    report.binaries.len(),
                    report.shaders.len()
                );
                if let Some(p) = &report.pki {
                    println!(
                        "  pki: cn={} serial={} tier={}",
                        p.subject_cn.as_deref().unwrap_or("<unknown>"),
                        p.serial_hex,
                        p.tier_oid
                    );
                }
            }
        }
        Commands::Cert { action } => match action {
            CertCommands::Issue {
                publisher,
                cn,
                key,
                ed25519_key,
                out,
                pki_dir,
                validity_days,
                hub,
                json,
            } => {
                let res = run_cert_issue(CertIssueOptions {
                    publisher_id: publisher,
                    cn,
                    key_path: key,
                    ed25519_key_path: ed25519_key,
                    out_path: out,
                    pki_dir,
                    validity_days,
                    hub_url: hub,
                })?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!("Issued Tier-3 X.509 certificate:");
                    println!("  publisher: {}", res.publisher_id);
                    println!("  cn:        {}", res.common_name);
                    println!("  tier_oid:  {}", res.tier_oid);
                    println!("  serial:    {}", res.serial_hex);
                    println!("  key:       {}", res.key_path.display());
                    println!("  cert:      {}", res.cert_path.display());
                    println!("  chain:     {}", res.chain_path.display());
                }
            }
            CertCommands::Revoke {
                serial,
                reason,
                publisher,
                ed25519_key,
                hub,
                json,
            } => {
                let res = run_cert_revoke(CertRevokeOptions {
                    serial,
                    reason,
                    publisher_id: publisher,
                    ed25519_key_path: ed25519_key,
                    hub_url: hub,
                })?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!(
                        "Certificate serial={} status=revoked (reason={})",
                        res.serial_hex, res.revoke_reason
                    );
                }
            }
        },
        Commands::Pack {
            root,
            manifest,
            out,
            key,
            delta_from,
            delta_out,
            json,
        } => {
            let res = run_pack(PackOptions {
                root_dir: root,
                manifest_path: manifest,
                out_path: out,
                key_path: key,
                delta_from,
                delta_out,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "Packed {} ({} bytes) -> {}",
                    res.package_name,
                    res.size_bytes,
                    res.out_path.display()
                );
                println!("  archive_blake3: {}", res.archive_blake3);
                if let Some(sp) = &res.sig_path {
                    println!("  signature:      {}", sp.display());
                }
                if let (Some(dp), Some(db)) = (&res.delta_path, res.delta_bytes) {
                    println!("  delta:          {} ({db} bytes)", dp.display());
                }
            }
        }
        Commands::Submit {
            input,
            cert,
            key,
            ed25519_key,
            manifest,
            pki_dir,
            tier,
            hub,
            watch,
            json,
        } => {
            let res = run_submit(SubmitOptions {
                input_path: input,
                cert_path: cert,
                key_path: key,
                ed25519_key_path: ed25519_key,
                manifest_path: manifest,
                pki_dir,
                tier,
                hub_url: hub,
                watch,
                json,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "Submitted {} {} ({}) -> id={} status={}",
                    res.package_name, res.version, res.arch, res.submission_id, res.status
                );
            }
        }
        Commands::Status {
            submission_id,
            hub,
            watch,
            json,
        } => {
            let st = run_status(StatusOptions {
                submission_id,
                hub_url: hub,
                watch,
                json,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else if !watch {
                print_status_summary(&st);
            }
        }
    }
    Ok(())
}
