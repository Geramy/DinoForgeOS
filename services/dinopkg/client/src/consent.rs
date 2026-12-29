use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use dinopkg_core::PackageManifest;
use serde::{Deserialize, Serialize};

use crate::consent_store::{
    GrantState, enqueue_pending, load_queue, lookup_pkg_grant, record_grants, remove_from_queue,
    save_queue,
};
pub(crate) use crate::consent_store::{atomic_write_bytes, now_ns};
use crate::error::{ClientError, IoContextExt, Result};

/// Relative path to DinoForgeOS `grants.db` under the system/test root.
pub const GRANTS_DB_REL: &str = "data/services/userd/grants.db";
/// Relative path to the persistent `PendingConsentQueue` JSON store.
pub const PENDING_CONSENT_REL: &str = "etc/dinopkg/pending_consent.json";

/// Elevated capability categories that NEVER auto-approve silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevatedCap {
    Net,
    Camera,
    Mic,
    Usb,
    RawDevice,
}

impl ElevatedCap {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Net => "net",
            Self::Camera => "camera",
            Self::Mic => "mic",
            Self::Usb => "usb",
            Self::RawDevice => "raw_device",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "net" => Some(Self::Net),
            "camera" => Some(Self::Camera),
            "mic" => Some(Self::Mic),
            "usb" => Some(Self::Usb),
            "raw_device" | "raw-device" => Some(Self::RawDevice),
            _ => None,
        }
    }
}

/// An explicit pending user-consent request queued in `PendingConsentQueue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingConsentRequest {
    pub request_id: String,
    pub package: String,
    pub version: String,
    pub publisher_id: String,
    pub user: String,
    pub requested_caps: Vec<ElevatedCap>,
    pub created_at_ns: u64,
}

/// Persistent `PendingConsentQueue` backed by `etc/dinopkg/pending_consent.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingConsentQueue {
    pub requests: Vec<PendingConsentRequest>,
}

/// Result of inspecting or prompting for elevated package capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentOutcome {
    Approved,
    Pending(PendingConsentRequest),
    Denied(Vec<ElevatedCap>),
}

/// Extracts all elevated capabilities declared in a `PackageManifest`.
pub fn detect_elevated_caps(manifest: &PackageManifest) -> Vec<ElevatedCap> {
    let mut caps = BTreeSet::new();
    let perms = &manifest.permissions;
    if perms.net.allow
        || !perms.net.outbound_ports.is_empty()
        || !perms.net.listen_ports.is_empty()
        || !perms.net.allow_hosts.is_empty()
    {
        caps.insert(ElevatedCap::Net);
    }

    for dev in &perms.device.allow_devices {
        let lower = dev.to_ascii_lowercase();
        if lower.contains("cam") || lower.contains("isp") {
            caps.insert(ElevatedCap::Camera);
        } else if lower.contains("mic") || lower.contains("audio") {
            caps.insert(ElevatedCap::Mic);
        } else if lower.contains("usb") {
            caps.insert(ElevatedCap::Usb);
        } else {
            caps.insert(ElevatedCap::RawDevice);
        }
    }

    caps.into_iter().collect()
}

/// Trait for interactive prompt handlers (CLI tty prompt or test mock).
/// Non-interactive callers pass `None` — elevated capabilities NEVER silently auto-approve.
pub trait ConsentPrompter {
    fn prompt_user(&mut self, request: &PendingConsentRequest) -> bool;
}

/// Manages `grants.db` and `PendingConsentQueue` under a configurable `root` directory.
#[derive(Debug, Clone)]
pub struct ConsentManager {
    grants_path: PathBuf,
    queue_path: PathBuf,
}

impl ConsentManager {
    pub fn new(root: &Path) -> Self {
        Self {
            grants_path: root.join(GRANTS_DB_REL),
            queue_path: root.join(PENDING_CONSENT_REL),
        }
    }

    pub fn grants_path(&self) -> &Path {
        &self.grants_path
    }

    pub fn queue_path(&self) -> &Path {
        &self.queue_path
    }

    /// Loads the current `PendingConsentQueue`.
    pub fn load_queue(&self) -> Result<PendingConsentQueue> {
        load_queue(&self.queue_path)
    }

    /// Evaluates package capability grants against `grants.db`.
    ///
    /// Security invariant: NEVER silently auto-approves elevated capabilities.
    /// If any elevated capability is ungranted:
    /// - If `prompter` is `Some(p)` and the user explicitly confirms, records the grant in `grants.db`.
    /// - Otherwise, enqueues the request in `PendingConsentQueue` and returns `ConsentOutcome::Pending`
    ///   (or `Err(ClientError::ConsentRequired)` via [`Self::require_consent`]).
    pub fn evaluate_or_prompt(
        &self,
        manifest: &PackageManifest,
        user: &str,
        mut prompter: Option<&mut dyn ConsentPrompter>,
    ) -> Result<ConsentOutcome> {
        let user = sanitize_user(user)?;
        let required = detect_elevated_caps(manifest);
        if required.is_empty() {
            return Ok(ConsentOutcome::Approved);
        }

        let db_text = if self.grants_path.exists() {
            fs::read_to_string(&self.grants_path)
                .io_ctx(|| format!("read grants db '{}'", self.grants_path.display()))?
        } else {
            String::new()
        };

        let mut denied = Vec::new();
        let mut missing = Vec::new();
        for cap in &required {
            match lookup_pkg_grant(&db_text, &manifest.name, *cap, user) {
                GrantState::Granted => {}
                GrantState::Denied => denied.push(*cap),
                GrantState::Unset => missing.push(*cap),
            }
        }

        if !denied.is_empty() {
            return Ok(ConsentOutcome::Denied(denied));
        }
        if missing.is_empty() {
            return Ok(ConsentOutcome::Approved);
        }

        let req = PendingConsentRequest {
            request_id: make_request_id(&manifest.name, &manifest.version.to_string(), user),
            package: manifest.name.clone(),
            version: manifest.version.to_string(),
            publisher_id: manifest.publisher_id.clone(),
            user: user.to_owned(),
            requested_caps: missing.clone(),
            created_at_ns: now_ns(),
        };

        if let Some(p) = prompter.as_deref_mut() {
            let approved = p.prompt_user(&req);
            if approved {
                self.record_grants(&manifest.name, &missing, user, true)?;
                remove_from_queue(&self.queue_path, &req.request_id)?;
                return Ok(ConsentOutcome::Approved);
            }
            self.record_grants(&manifest.name, &missing, user, false)?;
            remove_from_queue(&self.queue_path, &req.request_id)?;
            return Ok(ConsentOutcome::Denied(missing));
        }

        enqueue_pending(&self.queue_path, req.clone())?;
        Ok(ConsentOutcome::Pending(req))
    }

    /// Enforces consent and fails closed (`ConsentRequired` / `ConsentDenied`) unless approved.
    pub fn require_consent(
        &self,
        manifest: &PackageManifest,
        user: &str,
        prompter: Option<&mut dyn ConsentPrompter>,
    ) -> Result<()> {
        match self.evaluate_or_prompt(manifest, user, prompter)? {
            ConsentOutcome::Approved => Ok(()),
            ConsentOutcome::Pending(req) => Err(ClientError::ConsentRequired {
                request_id: req.request_id,
                caps: req
                    .requested_caps
                    .iter()
                    .map(|c| c.as_str().to_owned())
                    .collect(),
            }),
            ConsentOutcome::Denied(caps) => Err(ClientError::ConsentDenied {
                package: manifest.name.clone(),
                caps: caps.iter().map(|c| c.as_str().to_owned()).collect(),
            }),
        }
    }

    /// Explicitly resolves a queued `PendingConsentRequest` (approve or deny) in `grants.db`.
    pub fn resolve_request(&self, request_id: &str, approve: bool) -> Result<PendingConsentRequest> {
        let mut queue = self.load_queue()?;
        let pos = queue
            .requests
            .iter()
            .position(|r| r.request_id == request_id)
            .ok_or_else(|| {
                ClientError::NotFound(format!("pending consent request '{request_id}'"))
            })?;
        let req = queue.requests.remove(pos);
        self.record_grants(&req.package, &req.requested_caps, &req.user, approve)?;
        save_queue(&self.queue_path, &queue)?;
        Ok(req)
    }

    /// Writes explicit grant or `!deny:` records to `grants.db` atomically, preserving all other records.
    pub fn record_grants(
        &self,
        package: &str,
        caps: &[ElevatedCap],
        user: &str,
        granted: bool,
    ) -> Result<()> {
        record_grants(&self.grants_path, package, caps, user, granted)
    }
}

pub(crate) fn sanitize_user(user: &str) -> Result<&str> {
    let u = user.trim();
    if u.is_empty() || u.contains(':') || u.contains('\n') || u.contains('\r') {
        return Err(ClientError::InvalidArg(format!("invalid user '{user}'")));
    }
    Ok(u)
}

fn make_request_id(pkg: &str, version: &str, user: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"DINOPKG-CONSENT-V1\0");
    h.update(pkg.as_bytes());
    h.update(b":");
    h.update(version.as_bytes());
    h.update(b":");
    h.update(user.as_bytes());
    format!("consent-{}", hex::encode(&h.finalize().as_bytes()[..8]))
}
