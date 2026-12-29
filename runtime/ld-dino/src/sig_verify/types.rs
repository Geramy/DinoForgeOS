use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use kernel_crypto_pki::{PkiError, PkiTier, PkiVerifier, ValidityClock, X509Certificate, X509Crl, parse_pem_blocks};
pub use runtime_abi::elf_sig::{ElfVerifyPolicy, TrustTier};
use runtime_abi::elf_sig::DinoSigParseError;

/// Monotonic floor timestamp (2025-01-01T00:00:00Z) used when RTC wall clock is untrusted.
pub const DEFAULT_VALIDITY_FLOOR_UNIX: u64 = 1_735_689_600;

/// Public PEM of the pinned `DinoForgeOS Tier-0 Kernel CA`.
pub const PINNED_TIER0_CA_PEM: &str =
    include_str!("../../../../config/certs/dinoforge-tier0-kernel-ca.crt");
/// Public PEM of the pinned `DinoForgeOS Tier-1 Driver CA`.
pub const PINNED_TIER1_CA_PEM: &str =
    include_str!("../../../../config/certs/dinoforge-tier1-driver-ca.crt");
/// Public PEM of the pinned `DinoForgeOS Tier-2 System CA`.
pub const PINNED_TIER2_CA_PEM: &str =
    include_str!("../../../../config/certs/dinoforge-tier2-system-ca.crt");
/// Public PEM of the pinned `DinoForgeOS Tier-3 Pkg CA`.
pub const PINNED_TIER3_CA_PEM: &str =
    include_str!("../../../../config/certs/dinoforge-tier3-pkg-ca.crt");
/// Public PEM of the pinned `DinoForgeOS Tier-4 TLS CA`.
pub const PINNED_TIER4_CA_PEM: &str =
    include_str!("../../../../config/certs/dinoforge-tier4-tls-ca.crt");

/// Verified attestation record stored on each loaded ELF64 module (`LoadedDso` / `LiveDso`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsoAttestation {
    pub trust_tier: TrustTier,
    pub verified: bool,
    pub publisher_cn: Option<String>,
    pub publisher_subject_der: Vec<u8>,
}

impl DsoAttestation {
    pub const fn unsigned_dev() -> Self {
        Self {
            trust_tier: TrustTier::UnlockedDevSandbox,
            verified: false,
            publisher_cn: None,
            publisher_subject_der: Vec::new(),
        }
    }
}

/// Runtime `.dinoforge.sig` + `TrustTier` enforcement configuration for `ld-dino`.
#[derive(Debug, Clone)]
pub struct DsoVerifyConfig {
    pub enabled: bool,
    pub policy: ElfVerifyPolicy,
    pub process_tier: TrustTier,
    pub process_publisher_der: Option<Vec<u8>>,
    pub process_publisher_cn: Option<String>,
    pub clock: ValidityClock,
    pub custom_verifier: Option<PkiVerifier>,
    pub crl_blobs: Vec<Vec<u8>>,
}

impl Default for DsoVerifyConfig {
    fn default() -> Self {
        Self::disabled()
    }
}

impl DsoVerifyConfig {
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            policy: ElfVerifyPolicy::UnlockedDev,
            process_tier: TrustTier::UnlockedDevSandbox,
            process_publisher_der: None,
            process_publisher_cn: None,
            clock: ValidityClock::MonotonicFloor(DEFAULT_VALIDITY_FLOOR_UNIX),
            custom_verifier: None,
            crl_blobs: Vec::new(),
        }
    }

    pub fn enforcing(process_tier: TrustTier) -> Self {
        Self {
            enabled: true,
            policy: ElfVerifyPolicy::Enforcing,
            process_tier,
            process_publisher_der: None,
            process_publisher_cn: None,
            clock: ValidityClock::MonotonicFloor(DEFAULT_VALIDITY_FLOOR_UNIX),
            custom_verifier: None,
            crl_blobs: Vec::new(),
        }
    }

    pub fn unlocked_dev(process_tier: TrustTier) -> Self {
        Self {
            enabled: true,
            policy: ElfVerifyPolicy::UnlockedDev,
            process_tier,
            process_publisher_der: None,
            process_publisher_cn: None,
            clock: ValidityClock::MonotonicFloor(DEFAULT_VALIDITY_FLOOR_UNIX),
            custom_verifier: None,
            crl_blobs: Vec::new(),
        }
    }

    pub fn with_publisher(mut self, subject_der: Vec<u8>, subject_cn: Option<String>) -> Self {
        self.process_publisher_der = Some(subject_der);
        self.process_publisher_cn = subject_cn;
        self
    }

    pub fn with_custom_verifier(mut self, verifier: PkiVerifier) -> Self {
        self.custom_verifier = Some(verifier);
        self
    }

    pub fn with_clock(mut self, clock: ValidityClock) -> Self {
        self.clock = clock;
        self
    }

    pub fn add_crl_blob(&mut self, crl_pem_or_der: Vec<u8>) {
        self.crl_blobs.push(crl_pem_or_der);
    }
}

/// Errors produced by ELF64 `.dinoforge.sig` parsing, ECDSA P-384 verification,
/// CRL revocation, or 5-Tier isolation checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsoSigError {
    MissingSignature,
    MalformedEnvelope(DinoSigParseError),
    PayloadLengthMismatch { expected: u64, actual: u64 },
    Tier4TlsForbidden,
    TierViolation {
        process_tier: TrustTier,
        dso_tier: TrustTier,
    },
    CrossPublisherViolation {
        expected_cn: Option<String>,
        found_cn: Option<String>,
    },
    Pki(PkiError),
    IoError(isize),
}

impl From<DinoSigParseError> for DsoSigError {
    fn from(err: DinoSigParseError) -> Self {
        Self::MalformedEnvelope(err)
    }
}

impl From<PkiError> for DsoSigError {
    fn from(err: PkiError) -> Self {
        Self::Pki(err)
    }
}

impl fmt::Display for DsoSigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSignature => {
                write!(f, "ld-dino: unsigned DSO rejected by signature policy")
            }
            Self::MalformedEnvelope(e) => {
                write!(f, "ld-dino: malformed .dinoforge.sig envelope ({e:?})")
            }
            Self::PayloadLengthMismatch { expected, actual } => write!(
                f,
                "ld-dino: .dinoforge.sig payload length mismatch (expected={expected}, actual={actual})"
            ),
            Self::Tier4TlsForbidden => write!(
                f,
                "ld-dino: Tier-4 TLS certificate is strictly forbidden from signing code/DSOs"
            ),
            Self::TierViolation {
                process_tier,
                dso_tier,
            } => write!(
                f,
                "ld-dino: trust tier isolation violation ({process_tier:?} cannot load {dso_tier:?})"
            ),
            Self::CrossPublisherViolation {
                expected_cn,
                found_cn,
            } => write!(
                f,
                "ld-dino: Tier-3 cross-publisher DSO rejected (expected={expected_cn:?}, found={found_cn:?})"
            ),
            Self::Pki(e) => write!(f, "ld-dino: PKI verification failed: {e}"),
            Self::IoError(rc) => write!(f, "ld-dino: I/O error reading DSO for verification ({rc})"),
        }
    }
}

/// Constructs a `#![no_std]` `PkiVerifier` anchored strictly to `DinoForgeOS Root CA`,
/// pre-loaded with all 5 pinned public Tier Intermediate CAs and optional verified CRLs.
pub fn pinned_user_pki_verifier(
    clock: ValidityClock,
    crl_blobs: &[Vec<u8>],
) -> Result<PkiVerifier, DsoSigError> {
    let mut verifier = PkiVerifier::with_pinned_root(clock)?;
    for (tier, pem) in [
        (PkiTier::Tier0Kernel, PINNED_TIER0_CA_PEM),
        (PkiTier::Tier1Driver, PINNED_TIER1_CA_PEM),
        (PkiTier::Tier2System, PINNED_TIER2_CA_PEM),
        (PkiTier::Tier3App, PINNED_TIER3_CA_PEM),
        (PkiTier::Tier4Tls, PINNED_TIER4_CA_PEM),
    ] {
        let ca = X509Certificate::from_pem_or_der(pem.as_bytes())?;
        verifier.add_tier_ca(tier, ca, clock)?;
    }
    for blob in crl_blobs {
        add_crls_to_verifier(&mut verifier, blob)?;
    }
    Ok(verifier)
}

/// Parses one or more PEM (`-----BEGIN X509 CRL-----`) or DER CRLs and registers them on `verifier`.
pub fn add_crls_to_verifier(verifier: &mut PkiVerifier, raw: &[u8]) -> Result<(), DsoSigError> {
    if raw.is_empty() {
        return Ok(());
    }
    if let Ok(text) = core::str::from_utf8(raw)
        && text.contains("-----BEGIN X509 CRL-----")
    {
        let ders = parse_pem_blocks(text, "X509 CRL")?;
        for der in ders {
            let crl = X509Crl::from_der(&der)?;
            verifier.add_verified_crl(crl)?;
        }
    } else {
        let crl = X509Crl::from_der(raw)?;
        verifier.add_verified_crl(crl)?;
    }
    Ok(())
}
