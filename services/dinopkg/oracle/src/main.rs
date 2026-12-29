use std::io::{self, Read, Write};
use std::path::PathBuf;

use dinopkg_oracle::{
    DEFAULT_DB_PATH, DEFAULT_PKI_DIR, MAX_STDIN_BYTES, OracleConfig, OracleError, Result,
    handle_sign_request, smoke_check,
};

struct CliArgs {
    db_path: PathBuf,
    pki_dir: PathBuf,
    ssh_fp: Option<String>,
    smoke: bool,
}

fn parse_args() -> Result<CliArgs> {
    let mut db_path = PathBuf::from(DEFAULT_DB_PATH);
    let mut pki_dir = PathBuf::from(DEFAULT_PKI_DIR);
    let mut ssh_fp: Option<String> = None;
    let mut smoke = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--db" => {
                let val = args
                    .next()
                    .ok_or_else(|| OracleError::Validation("--db requires a path".to_owned()))?;
                db_path = PathBuf::from(val);
            }
            "--pki-dir" => {
                let val = args.next().ok_or_else(|| {
                    OracleError::Validation("--pki-dir requires a path".to_owned())
                })?;
                pki_dir = PathBuf::from(val);
            }
            "--ssh-fp" => {
                let val = args.next().ok_or_else(|| {
                    OracleError::Validation("--ssh-fp requires a fingerprint".to_owned())
                })?;
                ssh_fp = Some(val);
            }
            "--smoke" => {
                smoke = true;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: dinopkg-sign-oracle [--db <PATH>] [--pki-dir <PATH>] [--ssh-fp <FP>] [--smoke]"
                );
                std::process::exit(0);
            }
            other => {
                return Err(OracleError::Validation(format!(
                    "unknown argument '{other}'"
                )));
            }
        }
    }

    Ok(CliArgs {
        db_path,
        pki_dir,
        ssh_fp,
        smoke,
    })
}

fn run() -> Result<()> {
    let cli = parse_args()?;
    let cfg = OracleConfig {
        db_path: cli.db_path,
        pki_dir: cli.pki_dir,
        ssh_fp: OracleConfig::resolve_ssh_fp(cli.ssh_fp.as_deref()),
    };

    if cli.smoke {
        let out = smoke_check(&cfg)?;
        let mut stdout = io::stdout().lock();
        stdout.write_all(&out)?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
        return Ok(());
    }

    // Read at most MAX_STDIN_BYTES + 1 so oversized payloads are rejected cleanly without OOM.
    let mut stdin_buf = Vec::new();
    io::stdin()
        .take((MAX_STDIN_BYTES as u64) + 1)
        .read_to_end(&mut stdin_buf)?;
    if stdin_buf.len() > MAX_STDIN_BYTES {
        return Err(OracleError::Validation(format!(
            "stdin payload exceeds maximum {} bytes",
            MAX_STDIN_BYTES
        )));
    }

    let response = handle_sign_request(&stdin_buf, &cfg)?;
    let json = serde_json::to_vec(&response)?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(&json)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        let _ = writeln!(io::stderr(), "dinopkg-sign-oracle error: {err}");
        std::process::exit(1);
    }
}
