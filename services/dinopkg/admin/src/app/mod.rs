//! Admin TUI application state, tab definitions, filtering, and drilldown projections.

mod actions;
mod input;

use std::path::PathBuf;

use crate::db::HubDb;
use crate::error::Result;
use crate::model::{
    AdminAuditEntry, HubSnapshot, MerkleLogEntry, MerkleVerificationReport, PackageInspector,
    PackageRecord, PublisherRecord, SubmissionRecord, X509CertRecord,
};
use crate::ui::Theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Dashboard = 1,
    Packages = 2,
    Signers = 3,
    Submissions = 4,
    Merkle = 5,
    Audit = 6,
}

impl ActiveTab {
    pub const ALL: [Self; 6] = [
        Self::Dashboard,
        Self::Packages,
        Self::Signers,
        Self::Submissions,
        Self::Merkle,
        Self::Audit,
    ];

    pub const fn number(self) -> u8 {
        self as u8
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Packages => "Packages",
            Self::Signers => "Signers",
            Self::Submissions => "6-Gate",
            Self::Merkle => "Merkle Log",
            Self::Audit => "Audit Log",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Dashboard => Self::Packages,
            Self::Packages => Self::Signers,
            Self::Signers => Self::Submissions,
            Self::Submissions => Self::Merkle,
            Self::Merkle => Self::Audit,
            Self::Audit => Self::Dashboard,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Dashboard => Self::Audit,
            Self::Packages => Self::Dashboard,
            Self::Signers => Self::Packages,
            Self::Submissions => Self::Signers,
            Self::Merkle => Self::Submissions,
            Self::Audit => Self::Merkle,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drilldown {
    PackageDetail(PackageInspector),
    SignerDetail {
        publisher_id: String,
        selected_app: usize,
        selected_cert: usize,
    },
    SubmissionDetail {
        submission_id: String,
        diag_scroll: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingAction {
    YankPackage {
        name: String,
        version: String,
        arch: String,
        yanked: bool,
    },
    RevokePackage {
        name: String,
        version: String,
        arch: String,
    },
    SetPublisherStatus {
        publisher_id: String,
        new_status: String,
    },
    IssueTier3Cert {
        publisher_id: String,
    },
    RevokeX509Cert {
        publisher_id: String,
        serial_hex: String,
    },
}

impl PendingAction {
    pub fn title(&self) -> &'static str {
        match self {
            Self::YankPackage { yanked: true, .. } => "CONFIRM PACKAGE YANK",
            Self::YankPackage { yanked: false, .. } => "CONFIRM PACKAGE UNYANK",
            Self::RevokePackage { .. } => "CONFIRM PACKAGE REVOCATION",
            Self::SetPublisherStatus { new_status, .. } => match new_status.as_str() {
                "suspended" => "CONFIRM SIGNER SUSPENSION",
                "revoked" => "CONFIRM SIGNER REVOCATION",
                _ => "CONFIRM SIGNER VERIFICATION",
            },
            Self::IssueTier3Cert { .. } => "CONFIRM TIER-3 X.509 CERT ISSUANCE",
            Self::RevokeX509Cert { .. } => "CONFIRM X.509 CERT REVOCATION & CRL",
        }
    }

    pub fn prompt(&self) -> String {
        match self {
            Self::YankPackage {
                name,
                version,
                arch,
                yanked: true,
            } => format!("Yank {name}@{version}:{arch}? Downloads & index visibility will stop."),
            Self::YankPackage {
                name,
                version,
                arch,
                yanked: false,
            } => format!("Unyank {name}@{version}:{arch}? Package will be restored to index."),
            Self::RevokePackage {
                name,
                version,
                arch,
            } => format!(
                "REVOKE {name}@{version}:{arch}? Marks yanked=1 and logs permanent revocation."
            ),
            Self::SetPublisherStatus {
                publisher_id,
                new_status,
            } => format!(
                "Set signer '{publisher_id}' status -> '{new_status}'? Recorded in audit log."
            ),
            Self::IssueTier3Cert { publisher_id } => format!(
                "Issue ECDSA P-384 Tier-3 (1.3.6.1.4.1.61337.1.3) cert for '{publisher_id}'?"
            ),
            Self::RevokeX509Cert {
                publisher_id,
                serial_hex,
            } => format!(
                "REVOKE cert {serial_hex} ({publisher_id}) & regenerate Tier-3 CRL?"
            ),
        }
    }
}

pub struct App {
    pub db_path: PathBuf,
    pub pki_dir: PathBuf,
    pub audit_fp: String,
    pub snapshot: HubSnapshot,
    pub tab: ActiveTab,
    pub theme: Theme,
    pub search_active: bool,
    pub search_query: String,
    pub pkg_selected: usize,
    pub pub_selected: usize,
    pub sub_selected: usize,
    pub merkle_selected: usize,
    pub audit_selected: usize,
    pub drilldown_stack: Vec<Drilldown>,
    pub modal: Option<PendingAction>,
    pub merkle_report: Option<MerkleVerificationReport>,
    pub status_banner: String,
    pub should_quit: bool,
}

impl App {
    pub fn load(db: &HubDb, db_path: PathBuf, audit_fp: String) -> Result<Self> {
        Self::load_with_pki(db, db_path, audit_fp, PathBuf::from("/etc/dinopkg-hub/pki"))
    }

    pub fn load_with_pki(
        db: &HubDb,
        db_path: PathBuf,
        audit_fp: String,
        pki_dir: PathBuf,
    ) -> Result<Self> {
        let snapshot = db.load_snapshot(&db_path)?;
        Ok(Self {
            db_path,
            pki_dir,
            audit_fp,
            snapshot,
            tab: ActiveTab::Dashboard,
            theme: Theme::Slate,
            search_active: false,
            search_query: String::new(),
            pkg_selected: 0,
            pub_selected: 0,
            sub_selected: 0,
            merkle_selected: 0,
            audit_selected: 0,
            drilldown_stack: Vec::new(),
            modal: None,
            merkle_report: None,
            status_banner: "Connected to dinopkg-hub SQLite WAL. Press 1-6 to switch tabs, / to search.".to_owned(),
            should_quit: false,
        })
    }

    pub fn refresh(&mut self, db: &HubDb) -> Result<()> {
        self.snapshot = db.load_snapshot(&self.db_path)?;
        self.clamp_selections();
        // Refresh any open PackageDetail / SignerDetail cleanly
        if let Some(top) = self.drilldown_stack.last_mut()
            && let Drilldown::PackageDetail(inspector) = top
            && let Some(updated) = self.snapshot.packages.iter().find(|p| {
                p.name == inspector.package.name
                    && p.version == inspector.package.version
                    && p.arch == inspector.package.arch
            })
            && let Ok(fresh) = db.inspect_package(updated)
        {
            *inspector = fresh;
        }
        Ok(())
    }

    pub fn filtered_packages(&self) -> Vec<&PackageRecord> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.snapshot
            .packages
            .iter()
            .filter(|p| {
                q.is_empty()
                    || p.name.to_ascii_lowercase().contains(&q)
                    || p.version.to_ascii_lowercase().contains(&q)
                    || p.arch.to_ascii_lowercase().contains(&q)
                    || p.publisher_id.to_ascii_lowercase().contains(&q)
                    || p.dpk_blake3.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn filtered_publishers(&self) -> Vec<&PublisherRecord> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.snapshot
            .publishers
            .iter()
            .filter(|p| {
                q.is_empty()
                    || p.publisher_id.to_ascii_lowercase().contains(&q)
                    || p.key_id.to_ascii_lowercase().contains(&q)
                    || p.ed25519_pubkey.to_ascii_lowercase().contains(&q)
                    || p.status.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn filtered_submissions(&self) -> Vec<&SubmissionRecord> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.snapshot
            .submissions
            .iter()
            .filter(|s| {
                q.is_empty()
                    || s.submission_id.to_ascii_lowercase().contains(&q)
                    || s.package_name.to_ascii_lowercase().contains(&q)
                    || s.publisher_id.to_ascii_lowercase().contains(&q)
                    || s.status.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn filtered_merkle(&self) -> Vec<&MerkleLogEntry> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.snapshot
            .merkle_entries
            .iter()
            .filter(|m| {
                q.is_empty()
                    || m.package_name.to_ascii_lowercase().contains(&q)
                    || m.publisher_id.to_ascii_lowercase().contains(&q)
                    || m.leaf_hash.to_ascii_lowercase().contains(&q)
                    || m.log_index.to_string().contains(&q)
            })
            .collect()
    }

    pub fn filtered_audit(&self) -> Vec<&AdminAuditEntry> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.snapshot
            .audit_log
            .iter()
            .filter(|a| {
                q.is_empty()
                    || a.actor.to_ascii_lowercase().contains(&q)
                    || a.action.to_ascii_lowercase().contains(&q)
                    || a.target_id.to_ascii_lowercase().contains(&q)
                    || a.target_type.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn signer_owned_apps(&self, publisher_id: &str) -> Vec<&PackageRecord> {
        self.snapshot
            .packages
            .iter()
            .filter(|p| p.publisher_id == publisher_id)
            .collect()
    }

    pub fn signer_submissions(&self, publisher_id: &str) -> Vec<&SubmissionRecord> {
        self.snapshot
            .submissions
            .iter()
            .filter(|s| s.publisher_id == publisher_id)
            .collect()
    }

    pub fn signer_x509_certs(&self, publisher_id: &str) -> Vec<&X509CertRecord> {
        self.snapshot
            .x509_certs
            .iter()
            .filter(|c| c.publisher_id == publisher_id)
            .collect()
    }
}
