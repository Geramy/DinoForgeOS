//! Confirmed administrative mutations, Merkle verification trigger, and selection clamping.

use super::{ActiveTab, App, Drilldown, PendingAction};
use crate::db::HubDb;
use crate::error::Result;

impl App {
    pub(super) fn switch_tab(&mut self, tab: ActiveTab) -> Result<()> {
        self.tab = tab;
        self.drilldown_stack.clear();
        self.clamp_selections();
        self.status_banner = format!("View [{}] {}", tab.number(), tab.label());
        Ok(())
    }

    pub(super) fn open_drilldown(&mut self, db: &HubDb) -> Result<()> {
        match self.tab {
            ActiveTab::Packages => {
                if let Some(pkg) = self.filtered_packages().get(self.pkg_selected).copied() {
                    let inspector = db.inspect_package(pkg)?;
                    self.drilldown_stack
                        .push(Drilldown::PackageDetail(inspector));
                    self.status_banner =
                        "Inspecting package (y=yank/unyank, x=revoke, Esc=back)".to_owned();
                }
            }
            ActiveTab::Signers => {
                if let Some(pub_row) = self.filtered_publishers().get(self.pub_selected).copied() {
                    let id = pub_row.publisher_id.clone();
                    self.drilldown_stack.push(Drilldown::SignerDetail {
                        publisher_id: id.clone(),
                        selected_app: 0,
                        selected_cert: 0,
                    });
                    self.status_banner = format!(
                        "Inspecting signer '{id}' (c=Issue Tier-3 Cert, r=Revoke Cert, s/x/v=Status, Esc=Back)"
                    );
                }
            }
            ActiveTab::Submissions => {
                if let Some(sub) = self.filtered_submissions().get(self.sub_selected).copied() {
                    self.drilldown_stack.push(Drilldown::SubmissionDetail {
                        submission_id: sub.submission_id.clone(),
                        diag_scroll: 0,
                    });
                    self.status_banner =
                        "Inspecting 6-Gate pipeline diagnostics (j/k=scroll, Esc=back)".to_owned();
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn run_merkle_verify(&mut self, db: &HubDb) -> Result<()> {
        let report = db.verify_merkle_integrity()?;
        self.status_banner = if report.chain_intact {
            format!(
                "Merkle verification PASSED: {} entries, root {}..",
                report.entry_count,
                &report.computed_root_hex[..16.min(report.computed_root_hex.len())]
            )
        } else {
            format!(
                "Merkle verification FAILED ({} errors)!",
                report.errors.len()
            )
        };
        self.merkle_report = Some(report);
        Ok(())
    }

    pub(super) fn execute_pending_action(
        &mut self,
        pending: PendingAction,
        db: &HubDb,
    ) -> Result<()> {
        match pending {
            PendingAction::YankPackage {
                name,
                version,
                arch,
                yanked,
            } => {
                let action = if yanked {
                    "yank_package"
                } else {
                    "unyank_package"
                };
                db.set_package_yanked(&name, &version, &arch, yanked, action, &self.audit_fp)?;
                self.refresh(db)?;
                self.status_banner = format!(
                    "AUDIT LOGGED [{action}]: {name}@{version}:{arch} by {}",
                    self.audit_fp
                );
            }
            PendingAction::RevokePackage {
                name,
                version,
                arch,
            } => {
                db.set_package_yanked(
                    &name,
                    &version,
                    &arch,
                    true,
                    "revoke_package",
                    &self.audit_fp,
                )?;
                self.refresh(db)?;
                self.status_banner = format!(
                    "AUDIT LOGGED [revoke_package]: {name}@{version}:{arch} by {}",
                    self.audit_fp
                );
            }
            PendingAction::SetPublisherStatus {
                publisher_id,
                new_status,
            } => {
                db.set_publisher_status(&publisher_id, &new_status, &self.audit_fp)?;
                self.refresh(db)?;
                self.status_banner = format!(
                    "AUDIT LOGGED: signer '{publisher_id}' -> '{new_status}' by {}",
                    self.audit_fp
                );
            }
            PendingAction::IssueTier3Cert { publisher_id } => {
                let cert = db.issue_tier3_x509_cert(&self.pki_dir, &publisher_id, &self.audit_fp)?;
                self.refresh(db)?;
                if let Some(Drilldown::SignerDetail { selected_cert, .. }) =
                    self.drilldown_stack.last_mut()
                {
                    *selected_cert = 0;
                }
                self.status_banner = format!(
                    "ISSUED Tier-3 X.509 cert {} for '{publisher_id}' by {}",
                    cert.serial_hex, self.audit_fp
                );
            }
            PendingAction::RevokeX509Cert {
                publisher_id,
                serial_hex,
            } => {
                let crl = db.revoke_x509_cert_and_update_crl(
                    &self.pki_dir,
                    &serial_hex,
                    "key_compromise_or_admin_revoke",
                    &self.audit_fp,
                )?;
                self.refresh(db)?;
                self.status_banner = format!(
                    "REVOKED cert {serial_hex} ({publisher_id}) -> CRL #{} updated by {}",
                    crl.crl_number, self.audit_fp
                );
            }
        }
        Ok(())
    }

    fn current_list_len(&self) -> usize {
        match self.tab {
            ActiveTab::Dashboard => 0,
            ActiveTab::Packages => self.filtered_packages().len(),
            ActiveTab::Signers => self.filtered_publishers().len(),
            ActiveTab::Submissions => self.filtered_submissions().len(),
            ActiveTab::Merkle => self.filtered_merkle().len(),
            ActiveTab::Audit => self.filtered_audit().len(),
        }
    }

    fn current_sel_mut(&mut self) -> Option<&mut usize> {
        match self.tab {
            ActiveTab::Dashboard => None,
            ActiveTab::Packages => Some(&mut self.pkg_selected),
            ActiveTab::Signers => Some(&mut self.pub_selected),
            ActiveTab::Submissions => Some(&mut self.sub_selected),
            ActiveTab::Merkle => Some(&mut self.merkle_selected),
            ActiveTab::Audit => Some(&mut self.audit_selected),
        }
    }

    pub(super) fn move_selection(&mut self, delta: isize) {
        let len = self.current_list_len();
        let Some(sel) = self.current_sel_mut() else {
            return;
        };
        if len == 0 {
            *sel = 0;
            return;
        }
        let next = (*sel as isize + delta).clamp(0, len as isize - 1) as usize;
        *sel = next;
    }

    pub(super) fn set_selection(&mut self, idx: usize) {
        let len = self.current_list_len();
        if let Some(sel) = self.current_sel_mut() {
            *sel = if len == 0 { 0 } else { idx.min(len - 1) };
        }
    }

    pub(super) fn clamp_selections(&mut self) {
        let pkg_len = self.filtered_packages().len();
        let pub_len = self.filtered_publishers().len();
        let sub_len = self.filtered_submissions().len();
        let merkle_len = self.filtered_merkle().len();
        let audit_len = self.filtered_audit().len();
        self.pkg_selected = if pkg_len == 0 { 0 } else { self.pkg_selected.min(pkg_len - 1) };
        self.pub_selected = if pub_len == 0 { 0 } else { self.pub_selected.min(pub_len - 1) };
        self.sub_selected = if sub_len == 0 { 0 } else { self.sub_selected.min(sub_len - 1) };
        self.merkle_selected = if merkle_len == 0 {
            0
        } else {
            self.merkle_selected.min(merkle_len - 1)
        };
        self.audit_selected = if audit_len == 0 {
            0
        } else {
            self.audit_selected.min(audit_len - 1)
        };
    }
}
