use std::path::Path;

use super::print_help;
use crate::env::EnvManager;
use crate::error::{ClientError, Result};

pub(super) fn run_env(root: &Path, args: &[String]) -> Result<i32> {
    if args.is_empty() {
        print_help();
        return Ok(0);
    }
    let mgr = EnvManager::new(root);
    match args[0].as_str() {
        "create" => {
            let name = args.get(1).ok_or_else(|| {
                ClientError::InvalidArg("dino env create requires <name> <pkg...>".to_owned())
            })?;
            let pkgs = &args[2..];
            let m = mgr.create(name, pkgs)?;
            println!(
                "created env '{}' (linked_files={}, bytes_copied={})",
                m.name, m.linked_files, m.bytes_copied
            );
            Ok(0)
        }
        "run" => {
            let name = args.get(1).ok_or_else(|| {
                ClientError::InvalidArg("dino env run requires <name> -- <cmd>".to_owned())
            })?;
            let sep = args.iter().position(|a| a == "--").unwrap_or(1);
            let cmd_args = &args[sep + 1..];
            let prog = cmd_args.first().ok_or_else(|| {
                ClientError::InvalidArg("dino env run requires command after '--'".to_owned())
            })?;
            let status = mgr.run(name, prog, &cmd_args[1..])?;
            Ok(status.code().unwrap_or(1))
        }
        "shell" | "export" => {
            let name = args.get(1).ok_or_else(|| {
                ClientError::InvalidArg("dino env export/shell requires <name>".to_owned())
            })?;
            print!("{}", mgr.export_shell(name)?);
            Ok(0)
        }
        "list" => {
            for env in mgr.list()? {
                println!(
                    "{} ({} pkgs, {} linked files)",
                    env.name,
                    env.packages.len(),
                    env.linked_files
                );
            }
            Ok(0)
        }
        "gc" => {
            let removed = mgr.gc()?;
            println!("removed {} stale env(s)", removed.len());
            Ok(0)
        }
        other => Err(ClientError::InvalidArg(format!(
            "unknown dino env subcommand '{other}'"
        ))),
    }
}
