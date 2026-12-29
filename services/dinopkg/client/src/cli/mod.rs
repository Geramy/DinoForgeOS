mod build_bundle;
mod env_cmd;
mod pkg_cmd;
mod pkg_install;
mod pkg_verify;
mod publish_cmd;

use std::path::PathBuf;

use dinopkg_core::{ArtifactClass, PackageArch};

pub use build_bundle::build_dpk_from_dir;
use env_cmd::run_env;
use pkg_cmd::run_pkg;
use publish_cmd::{run_keygen, run_publish};

use crate::error::{ClientError, Result};

/// Executes the `dino` CLI entrypoint with explicit argument slice (`args[0]` = binary name).
pub fn run_cli(args: &[String]) -> Result<i32> {
    let mut idx = 1usize;
    let mut root = std::env::var("DINO_PKG_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/"));

    if idx + 1 < args.len() && args[idx] == "--root" {
        root = PathBuf::from(&args[idx + 1]);
        idx += 2;
    }

    if idx >= args.len() || matches!(args[idx].as_str(), "-h" | "--help" | "help") {
        print_help();
        return Ok(0);
    }

    match args[idx].as_str() {
        "pkg" => run_pkg(&root, &args[idx + 1..]),
        "keygen" => run_keygen(&root, &args[idx + 1..]),
        "publish" => run_publish(&root, &args[idx + 1..]),
        "env" => run_env(&root, &args[idx + 1..]),
        other => Err(ClientError::InvalidArg(format!(
            "unknown subcommand '{other}' (expected pkg, keygen, publish, env)"
        ))),
    }
}

pub(super) fn req_val<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str> {
    args.get(idx + 1)
        .map(String::as_str)
        .ok_or_else(|| ClientError::InvalidArg(format!("flag '{flag}' requires a value")))
}

pub(super) fn parse_artifact_tier(s: &str) -> Result<ArtifactClass> {
    match s.trim().to_ascii_lowercase().as_str() {
        "0" | "tier0" | "kernel" => Ok(ArtifactClass::Tier0Kernel),
        "1" | "tier1" | "driver" => Ok(ArtifactClass::Tier1Driver),
        "2" | "tier2" | "system" => Ok(ArtifactClass::Tier2System),
        "3" | "tier3" | "app" => Ok(ArtifactClass::Tier3App),
        other => Err(ClientError::InvalidArg(format!(
            "invalid artifact tier '{other}' (expected 0|1|2|3)"
        ))),
    }
}

pub(super) fn parse_arch(s: &str) -> Result<PackageArch> {
    match s.trim().to_ascii_lowercase().as_str() {
        "aarch64" => Ok(PackageArch::Aarch64),
        "x86_64" => Ok(PackageArch::X86_64),
        "any" => Ok(PackageArch::Any),
        _ => Err(ClientError::InvalidArg(format!("unknown arch '{s}'"))),
    }
}

pub(super) fn default_host_arch() -> PackageArch {
    match std::env::consts::ARCH {
        "aarch64" => PackageArch::Aarch64,
        "x86_64" => PackageArch::X86_64,
        _ => PackageArch::Any,
    }
}

pub(super) fn current_user() -> String {
    std::env::var("USER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "admin".to_owned())
}

pub(super) fn print_help() {
    use std::io::Write;
    let _ = writeln!(
        std::io::stdout(),
        "dino — DinoForgeOS on-device package manager\n\
         USAGE:\n  dino [--root <path>] <pkg|keygen|publish|env> ...\n\
         SUBCOMMANDS:\n  \
           pkg install | update | remove | rollback | list | info | verify | gc | build | consent\n  \
           keygen [--publisher <id>] [--out <dir>] [--register] [--hub <url>]\n  \
           publish [<dir-or-dpk>] [--follow] [--hub <url>] | status <id>\n  \
           env create | run | shell | export | list | gc"
    );
}
