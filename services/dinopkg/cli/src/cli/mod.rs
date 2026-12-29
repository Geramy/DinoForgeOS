//! Clap CLI schema definitions for `dinopkg`.

mod dispatch;

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::error::Result;
use crate::http::DEFAULT_HUB_URL;

pub use dispatch::dispatch;

#[derive(Debug, Parser)]
#[command(
    name = "dinopkg",
    version,
    about = "DinoForgeOS package developer CLI (keygen, init, check, pack, submit, status)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Generate an RFC 8032 Ed25519 publisher keypair and optionally register with dinopkg-hub
    Keygen {
        /// Output directory for publisher.{key,pub} (defaults to ~/.config/dinopkg)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Publisher identifier stored alongside the key
        #[arg(long, default_value = "org.dinoforge.dev")]
        publisher_id: String,
        /// Register the generated public key with dinopkg-hub (POST /v1/keys)
        #[arg(long)]
        register: bool,
        /// DinoPkg Hub base URL
        #[arg(long, env = "DINOPKG_HUB", default_value = DEFAULT_HUB_URL)]
        hub: String,
        /// Overwrite existing key files
        #[arg(long)]
        force: bool,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Scaffold a new DinoForgeOS project from a starter template (cpp-cmake, rust, go, python)
    Init {
        /// Template name: cpp-cmake, rust, go, or python
        template: String,
        /// Package/project name
        name: String,
        /// Parent directory where <name>/ will be created (defaults to current directory)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Override publisher_id in generated Package.toml
        #[arg(long)]
        publisher: Option<String>,
        /// Overwrite existing non-empty target directory
        #[arg(long)]
        force: bool,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Run local pre-flight checks: Package.toml policy, ELF64 elf_audit + W^X, 5-Tier PKI, and multi-ISA loomc
    Check {
        /// Package root directory
        #[arg(long, default_value = ".")]
        root: PathBuf,
        /// Explicit path to Package.toml
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Comma-separated Loom GPU/NPU ISAs to validate against
        #[arg(long, value_delimiter = ',')]
        isas: Option<Vec<String>>,
        /// Optional X.509 signing certificate (.crt/.pem) to verify against the 5-Tier PKI
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Optional PKI trust directory (defaults to /etc/dinoforge/pki or config/certs)
        #[arg(long, env = "DINOFORGE_PKI_DIR")]
        pki_dir: Option<PathBuf>,
        /// Optional DinoPkg Hub URL for fetching live CRL (/v1/pki/crl.pem)
        #[arg(long, env = "DINOPKG_HUB")]
        hub: Option<String>,
        /// Expected artifact tier (tier0, tier1, tier2, or tier3)
        #[arg(long)]
        tier: Option<String>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage Tier-3 X.509 publisher code-signing certificates (issue / revoke)
    Cert {
        #[command(subcommand)]
        action: CertCommands,
    },
    /// Build a deterministic BLAKE3 + zstd .dpk archive (and optional binary delta)
    Pack {
        /// Package root directory
        #[arg(long, default_value = ".")]
        root: PathBuf,
        /// Explicit path to Package.toml
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Output .dpk path
        #[arg(long)]
        out: Option<PathBuf>,
        /// Publisher private key file for signing (<out>.sig.json)
        #[arg(long, env = "DINOPKG_KEY")]
        key: Option<PathBuf>,
        /// Prior .dpk archive to generate a chunked zstd delta (.dpkd) against
        #[arg(long)]
        delta_from: Option<PathBuf>,
        /// Output path for generated .dpkd binary delta
        #[arg(long)]
        delta_out: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Wrap/sign a binary, directory, or .dpk and submit it to dinopkg-hub
    Submit {
        /// Path to ELF64 binary, project directory, or .dpk archive
        input: PathBuf,
        /// Publisher certificate file (X.509 .crt/.pem or JSON cert)
        #[arg(long, env = "DINOPKG_CERT")]
        cert: PathBuf,
        /// Publisher private key file (ECDSA PEM or Ed25519 key)
        #[arg(long, env = "DINOPKG_KEY")]
        key: Option<PathBuf>,
        /// Optional Ed25519 publisher key (when --key is an ECDSA PEM)
        #[arg(long)]
        ed25519_key: Option<PathBuf>,
        /// Explicit Package.toml path when wrapping a raw binary
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Optional PKI trust directory (defaults to /etc/dinoforge/pki or config/certs)
        #[arg(long, env = "DINOFORGE_PKI_DIR")]
        pki_dir: Option<PathBuf>,
        /// Expected artifact tier (tier0, tier1, tier2, or tier3)
        #[arg(long)]
        tier: Option<String>,
        /// DinoPkg Hub base URL
        #[arg(long, env = "DINOPKG_HUB", default_value = DEFAULT_HUB_URL)]
        hub: String,
        /// Stream live verification gates via SSE/WS (falling back to polling)
        #[arg(long)]
        watch: bool,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect or tail verification gates and diagnostics for a submission
    Status {
        /// Submission identifier returned by `dinopkg submit`
        submission_id: String,
        /// DinoPkg Hub base URL
        #[arg(long, env = "DINOPKG_HUB", default_value = DEFAULT_HUB_URL)]
        hub: String,
        /// Tail live gate events until terminal status
        #[arg(long)]
        watch: bool,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum CertCommands {
    /// Generate/load ECDSA P-384 keypair and request a signed Tier-3 certificate (POST /v1/certs/issue)
    Issue {
        /// Publisher identifier
        #[arg(long, default_value = "org.dinoforge.dev")]
        publisher: String,
        /// Certificate Common Name (defaults to --publisher)
        #[arg(long)]
        cn: Option<String>,
        /// ECDSA P-384 private key PEM path (created with 0600 if absent)
        #[arg(long)]
        key: Option<PathBuf>,
        /// Ed25519 publisher key used to sign DINOPKG-CERT-ISSUE-V1
        #[arg(long, env = "DINOPKG_KEY")]
        ed25519_key: Option<PathBuf>,
        /// Output certificate PEM path (chain.pem written alongside)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional PKI trust directory (defaults to /etc/dinoforge/pki or config/certs)
        #[arg(long, env = "DINOFORGE_PKI_DIR")]
        pki_dir: Option<PathBuf>,
        /// Certificate validity duration in days
        #[arg(long)]
        validity_days: Option<u32>,
        /// DinoPkg Hub base URL
        #[arg(long, env = "DINOPKG_HUB", default_value = DEFAULT_HUB_URL)]
        hub: String,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Revoke a certificate serial via DinoPkg Hub (POST /v1/certs/revoke)
    Revoke {
        /// Certificate serial number (hex)
        serial: String,
        /// Revocation reason
        #[arg(long, default_value = "unspecified")]
        reason: String,
        /// Publisher identifier (defaults to Ed25519 key's publisher_id)
        #[arg(long)]
        publisher: Option<String>,
        /// Ed25519 publisher key used to sign DINOPKG-CERT-REVOKE-V1
        #[arg(long, env = "DINOPKG_KEY")]
        ed25519_key: Option<PathBuf>,
        /// DinoPkg Hub base URL
        #[arg(long, env = "DINOPKG_HUB", default_value = DEFAULT_HUB_URL)]
        hub: String,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

pub fn run_from_env() -> Result<()> {
    run_with_args(std::env::args_os())
}

pub fn run_with_args<I, T>(args: I) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = Cli::parse_from(args);
    dispatch(cli)
}
