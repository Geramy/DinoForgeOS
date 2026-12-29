//! Keyboard event handling, modal/search capture, and drilldown key routing.

use super::{ActiveTab, App, Drilldown, PendingAction};
use crate::db::HubDb;
use crate::error::Result;
use crate::tty::KeyEvent;

impl App {
    pub fn handle_key(&mut self, key: KeyEvent, db: &HubDb) -> Result<()> {
        if key == KeyEvent::CtrlC {
            if self.modal.is_some() {
                self.modal = None;
                self.status_banner = "Action cancelled.".to_owned();
                return Ok(());
            }
            self.should_quit = true;
            return Ok(());
        }

        // 1. Confirmation modal captures input first.
        if let Some(pending) = self.modal.clone() {
            match key {
                KeyEvent::Char('y') | KeyEvent::Char('Y') | KeyEvent::Enter => {
                    self.modal = None;
                    self.execute_pending_action(pending, db)?;
                }
                KeyEvent::Char('n')
                | KeyEvent::Char('N')
                | KeyEvent::Esc
                | KeyEvent::Backspace
                | KeyEvent::Char('q') => {
                    self.modal = None;
                    self.status_banner = "Action cancelled — no DB changes written.".to_owned();
                }
                _ => {}
            }
            return Ok(());
        }

        // 2. Live incremental search mode.
        if self.search_active {
            match key {
                KeyEvent::Esc => {
                    self.search_active = false;
                    self.search_query.clear();
                    self.clamp_selections();
                    self.status_banner = "Search cleared.".to_owned();
                }
                KeyEvent::Enter => {
                    self.search_active = false;
                    self.clamp_selections();
                    self.status_banner = format!(
                        "Filter active: '{}' (press / to edit, Esc to clear)",
                        self.search_query
                    );
                }
                KeyEvent::Backspace => {
                    self.search_query.pop();
                    self.clamp_selections();
                }
                KeyEvent::Char(ch) if !ch.is_control() => {
                    self.search_query.push(ch);
                    self.clamp_selections();
                }
                _ => {}
            }
            return Ok(());
        }

        // 3. Global navigation keys.
        match key {
            KeyEvent::Char('q') => {
                self.should_quit = true;
                return Ok(());
            }
            KeyEvent::Char('t') => {
                self.theme = self.theme.next();
                self.status_banner = format!(
                    "Theme switched to {} (press t to cycle Slate / Amber CRT / Mono)",
                    self.theme.label()
                );
                return Ok(());
            }
            KeyEvent::Char('r')
                if !matches!(
                    self.drilldown_stack.last(),
                    Some(Drilldown::SignerDetail { .. })
                ) =>
            {
                self.refresh(db)?;
                self.status_banner = "Refreshed live SQLite WAL snapshot.".to_owned();
                return Ok(());
            }
            KeyEvent::Char('R') => {
                self.refresh(db)?;
                self.status_banner = "Refreshed live SQLite WAL snapshot.".to_owned();
                return Ok(());
            }
            KeyEvent::Char('/') => {
                self.search_active = true;
                return Ok(());
            }
            KeyEvent::Char('1') => return self.switch_tab(ActiveTab::Dashboard),
            KeyEvent::Char('2') => return self.switch_tab(ActiveTab::Packages),
            KeyEvent::Char('3') => return self.switch_tab(ActiveTab::Signers),
            KeyEvent::Char('4') => return self.switch_tab(ActiveTab::Submissions),
            KeyEvent::Char('5') => return self.switch_tab(ActiveTab::Merkle),
            KeyEvent::Char('6') => return self.switch_tab(ActiveTab::Audit),
            KeyEvent::Tab => return self.switch_tab(self.tab.next()),
            KeyEvent::Esc | KeyEvent::Backspace => {
                if !self.drilldown_stack.is_empty() {
                    self.drilldown_stack.pop();
                    self.status_banner = "Returned to list view.".to_owned();
                } else if !self.search_query.is_empty() {
                    self.search_query.clear();
                    self.clamp_selections();
                    self.status_banner = "Filter cleared.".to_owned();
                }
                return Ok(());
            }
            _ => {}
        }

        // 4. Drilldown-specific keys.
        if !self.drilldown_stack.is_empty() {
            return self.handle_drilldown_key(key, db);
        }

        // 5. Tab list navigation & actions.
        match key {
            KeyEvent::Left => return self.switch_tab(self.tab.prev()),
            KeyEvent::Right => return self.switch_tab(self.tab.next()),
            KeyEvent::Up | KeyEvent::Char('k') => self.move_selection(-1),
            KeyEvent::Down | KeyEvent::Char('j') => self.move_selection(1),
            KeyEvent::PageUp => self.move_selection(-10),
            KeyEvent::PageDown => self.move_selection(10),
            KeyEvent::Home => self.set_selection(0),
            KeyEvent::End => self.move_selection(100_000),
            KeyEvent::Enter => self.open_drilldown(db)?,
            KeyEvent::Char('y') if self.tab == ActiveTab::Packages => {
                if let Some(pkg) = self.filtered_packages().get(self.pkg_selected).copied() {
                    self.modal = Some(PendingAction::YankPackage {
                        name: pkg.name.clone(),
                        version: pkg.version.clone(),
                        arch: pkg.arch.clone(),
                        yanked: !pkg.yanked,
                    });
                }
            }
            KeyEvent::Char('x') if self.tab == ActiveTab::Packages => {
                if let Some(pkg) = self.filtered_packages().get(self.pkg_selected).copied() {
                    self.modal = Some(PendingAction::RevokePackage {
                        name: pkg.name.clone(),
                        version: pkg.version.clone(),
                        arch: pkg.arch.clone(),
                    });
                }
            }
            KeyEvent::Char('s') if self.tab == ActiveTab::Signers => {
                if let Some(pub_row) = self.filtered_publishers().get(self.pub_selected).copied() {
                    self.modal = Some(PendingAction::SetPublisherStatus {
                        publisher_id: pub_row.publisher_id.clone(),
                        new_status: "suspended".to_owned(),
                    });
                }
            }
            KeyEvent::Char('x') if self.tab == ActiveTab::Signers => {
                if let Some(pub_row) = self.filtered_publishers().get(self.pub_selected).copied() {
                    self.modal = Some(PendingAction::SetPublisherStatus {
                        publisher_id: pub_row.publisher_id.clone(),
                        new_status: "revoked".to_owned(),
                    });
                }
            }
            KeyEvent::Char('v') if self.tab == ActiveTab::Signers => {
                if let Some(pub_row) = self.filtered_publishers().get(self.pub_selected).copied() {
                    self.modal = Some(PendingAction::SetPublisherStatus {
                        publisher_id: pub_row.publisher_id.clone(),
                        new_status: "active".to_owned(),
                    });
                }
            }
            KeyEvent::Char('v') if self.tab == ActiveTab::Merkle => {
                self.run_merkle_verify(db)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_drilldown_key(&mut self, key: KeyEvent, db: &HubDb) -> Result<()> {
        let Some(top) = self.drilldown_stack.last().cloned() else {
            return Ok(());
        };
        match top {
            Drilldown::PackageDetail(inspector) => match key {
                KeyEvent::Left => return self.switch_tab(self.tab.prev()),
                KeyEvent::Right => return self.switch_tab(self.tab.next()),
                KeyEvent::Char('y') => {
                    self.modal = Some(PendingAction::YankPackage {
                        name: inspector.package.name,
                        version: inspector.package.version,
                        arch: inspector.package.arch,
                        yanked: !inspector.package.yanked,
                    });
                }
                KeyEvent::Char('x') => {
                    self.modal = Some(PendingAction::RevokePackage {
                        name: inspector.package.name,
                        version: inspector.package.version,
                        arch: inspector.package.arch,
                    });
                }
                _ => {}
            },
            Drilldown::SignerDetail {
                publisher_id,
                selected_app,
                selected_cert,
            } => {
                let owned_len = self.signer_owned_apps(&publisher_id).len();
                let cert_len = self.signer_x509_certs(&publisher_id).len();
                match key {
                    KeyEvent::Up | KeyEvent::Char('k') => {
                        if let Some(Drilldown::SignerDetail { selected_app, .. }) =
                            self.drilldown_stack.last_mut()
                        {
                            *selected_app = selected_app.saturating_sub(1);
                        }
                    }
                    KeyEvent::Down | KeyEvent::Char('j') => {
                        if let Some(Drilldown::SignerDetail { selected_app, .. }) =
                            self.drilldown_stack.last_mut()
                            && owned_len > 0
                        {
                            *selected_app = (*selected_app + 1).min(owned_len - 1);
                        }
                    }
                    KeyEvent::Left | KeyEvent::Char('[') => {
                        if let Some(Drilldown::SignerDetail { selected_cert, .. }) =
                            self.drilldown_stack.last_mut()
                        {
                            *selected_cert = selected_cert.saturating_sub(1);
                        }
                    }
                    KeyEvent::Right | KeyEvent::Char(']') => {
                        if let Some(Drilldown::SignerDetail { selected_cert, .. }) =
                            self.drilldown_stack.last_mut()
                            && cert_len > 0
                        {
                            *selected_cert = (*selected_cert + 1).min(cert_len - 1);
                        }
                    }
                    KeyEvent::Enter => {
                        let owned = self.signer_owned_apps(&publisher_id);
                        if let Some(pkg) = owned.get(selected_app).copied() {
                            let inspector = db.inspect_package(pkg)?;
                            self.drilldown_stack
                                .push(Drilldown::PackageDetail(inspector));
                        }
                    }
                    KeyEvent::Char('c') => {
                        self.modal = Some(PendingAction::IssueTier3Cert { publisher_id });
                    }
                    KeyEvent::Char('r') => {
                        let certs = self.signer_x509_certs(&publisher_id);
                        if let Some(cert) =
                            certs.get(selected_cert.min(certs.len().saturating_sub(1))).copied()
                        {
                            if cert.revoked_at_ms.is_some() {
                                self.status_banner = format!(
                                    "Cert {} is already revoked.",
                                    cert.serial_hex
                                );
                            } else {
                                self.modal = Some(PendingAction::RevokeX509Cert {
                                    publisher_id,
                                    serial_hex: cert.serial_hex.clone(),
                                });
                            }
                        } else {
                            self.status_banner = format!(
                                "No X.509 certificate selected for '{publisher_id}' — press [c] to issue Tier-3 cert."
                            );
                        }
                    }
                    KeyEvent::Char('s') => {
                        self.modal = Some(PendingAction::SetPublisherStatus {
                            publisher_id,
                            new_status: "suspended".to_owned(),
                        });
                    }
                    KeyEvent::Char('x') => {
                        self.modal = Some(PendingAction::SetPublisherStatus {
                            publisher_id,
                            new_status: "revoked".to_owned(),
                        });
                    }
                    KeyEvent::Char('v') => {
                        self.modal = Some(PendingAction::SetPublisherStatus {
                            publisher_id,
                            new_status: "active".to_owned(),
                        });
                    }
                    _ => {}
                }
            }
            Drilldown::SubmissionDetail { .. } => match key {
                KeyEvent::Left => return self.switch_tab(self.tab.prev()),
                KeyEvent::Right => return self.switch_tab(self.tab.next()),
                KeyEvent::Up | KeyEvent::Char('k') => {
                    if let Some(Drilldown::SubmissionDetail { diag_scroll, .. }) =
                        self.drilldown_stack.last_mut()
                    {
                        *diag_scroll = diag_scroll.saturating_sub(1);
                    }
                }
                KeyEvent::Down | KeyEvent::Char('j') => {
                    if let Some(Drilldown::SubmissionDetail { diag_scroll, .. }) =
                        self.drilldown_stack.last_mut()
                    {
                        *diag_scroll = diag_scroll.saturating_add(1);
                    }
                }
                _ => {}
            },
        }
        Ok(())
    }
}
