//! `dinopkg-client` — On-device DinoForgeOS `dino` client: immutable `/store/`,
//! `<100ms` atomic generations & rollback, dual-sig + Merkle online/offline verification,
//! install-time Loom GPU specialization, explicit `PendingConsentQueue`, and zero-copy `dino env`.

pub mod cli;
pub mod consent;
mod consent_store;
pub mod env;
pub mod error;
pub mod hub_client;
pub mod loom_specialize;
pub mod store;
pub mod verify;
mod verify_x509;

pub use cli::{build_dpk_from_dir, run_cli};
pub use consent::{
    ConsentManager, ConsentOutcome, ConsentPrompter, ElevatedCap, PendingConsentQueue,
    PendingConsentRequest, detect_elevated_caps,
};
pub use env::{EnvManager, EnvManifest};
pub use error::{ClientError, Result};
pub use hub_client::{
    DEFAULT_HUB_URL, HttpResponse, HttpTransport, HubCheckpointResponse, HubPackageIndexResponse,
    HubPackageItem, HubProofResponse, LiveHttpTransport, SubmissionStatusResponse,
    SubmitAcceptedResponse, SubmitPackageRequest, fetch_and_verify_from_hub,
    fetch_and_verify_from_hub_with, follow_submission, follow_submission_with,
    get_submission_status, get_submission_status_with, parse_http_response_wire,
    parse_sse_stream_wire, register_publisher_with_hub, sign_hub_submission, submit_dpk_to_hub,
    submit_dpk_to_hub_with,
};
pub use loom_specialize::{
    LoomCacheReport, SpecializedShaderEntry, detect_target_isa, parse_devices_toml_gpu_isa,
    specialize_archive_shaders,
};
pub use store::{
    GcReport, GenerationManifest, GenerationSwitchReport, InstallReport, PackageStore,
    StoreEntryRecord, store_dir_name,
};
pub use verify::{
    CA_CERTIFICATES_REL, OfflineBundle, PKI_DIR_REL, TrustStore, VerifiedPackage,
    apply_delta_and_verify, ca_certificates_bundle_path, classify_package_artifact,
    load_system_pki, load_x509_certs, verify_dpk_full, verify_x509_artifact,
};
