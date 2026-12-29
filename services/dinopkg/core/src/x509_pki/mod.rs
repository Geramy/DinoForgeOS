mod cert;
mod chain;
mod crl;
mod parse;
mod policy;

pub use cert::{
    ArtifactClass, BasicConstraints, KeyUsageBits, PkiTier, TlsUsage, X509Certificate,
    parse_pem_blocks,
};
pub use crl::X509Crl;
pub use policy::{PkiTrustStore, VerifiedChain};

/// Expected Common Name on the DinoForgeOS Root CA certificate.
pub const DINOFORGE_ROOT_CA_CN: &str = "DinoForgeOS Root CA";

/// Enterprise OID arc for DinoForgeOS 5-Tier PKI policies (`1.3.6.1.4.1.61337.1.<tier>`).
pub const OID_DINOFORGE_TIER_0: &str = "1.3.6.1.4.1.61337.1.0";
pub const OID_DINOFORGE_TIER_1: &str = "1.3.6.1.4.1.61337.1.1";
pub const OID_DINOFORGE_TIER_2: &str = "1.3.6.1.4.1.61337.1.2";
pub const OID_DINOFORGE_TIER_3: &str = "1.3.6.1.4.1.61337.1.3";
pub const OID_DINOFORGE_TIER_4: &str = "1.3.6.1.4.1.61337.1.4";

// Standard RFC 5280 / X.509 OIDs.
pub(super) const OID_CN: &str = "2.5.4.3";
pub(super) const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub(super) const OID_SECP384R1: &str = "1.3.132.0.34";
pub(super) const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";
pub(super) const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
pub(super) const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";

pub(super) const OID_EXT_KEY_USAGE: &str = "2.5.29.15";
pub(super) const OID_EXT_BASIC_CONSTRAINTS: &str = "2.5.29.19";
pub(super) const OID_EXT_CERT_POLICIES: &str = "2.5.29.32";
pub(super) const OID_EXT_EKU: &str = "2.5.29.37";

pub const OID_KP_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
pub const OID_KP_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
pub const OID_KP_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
