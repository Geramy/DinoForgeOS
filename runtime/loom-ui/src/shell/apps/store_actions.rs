//! Store actions, `dino pkg` command dispatch, `PendingConsentQueue` wiring,
//! `loomc` ISA progress tracking, and hit-test geometry for `DinoShell`.

use crate::elements::element::{contains, copy_str};
use crate::layout::Rect;
use crate::shell::apps::store_types::{
    MAX_STORE_PACKAGES, PublisherTrust, StoreCap, StorePackage, StoreStage, StoreTab,
};
use crate::shell::{DinoShell, ShellAction};

fn write_cmd_parts(parts: &[&str], dst: &mut [u8]) -> usize {
    let mut pos = 0usize;
    for part in parts {
        let bytes = part.as_bytes();
        let take = bytes.len().min(dst.len().saturating_sub(pos));
        dst[pos..pos + take].copy_from_slice(&bytes[..take]);
        pos += take;
    }
    pos
}

fn push_u32_buf(mut v: u32, dst: &mut [u8]) -> usize {
    if v == 0 {
        if !dst.is_empty() {
            dst[0] = b'0';
            return 1;
        }
        return 0;
    }
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    while v > 0 && n < tmp.len() {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    let take = n.min(dst.len());
    for i in 0..take {
        dst[i] = tmp[n - 1 - i];
    }
    take
}

impl DinoShell {
    pub fn store_select_package(&mut self, idx: usize) {
        if idx < self.store.pkg_count {
            self.store.selected_idx = idx;
        }
    }

    pub fn store_set_gpu_target(&mut self, isa: &'static str) {
        self.store.gpu_isa = isa;
        for pkg in &mut self.store.packages[..self.store.pkg_count] {
            pkg.gpu_target_len = copy_str(isa, &mut pkg.gpu_target);
        }
    }

    pub fn store_update_pipeline(
        &mut self,
        idx: usize,
        stage: StoreStage,
        download_pct: u8,
        loomc_pct: u8,
    ) {
        if idx < self.store.pkg_count {
            let pkg = &mut self.store.packages[idx];
            pkg.stage = stage;
            pkg.download_pct = download_pct.min(100);
            pkg.loomc_pct = loomc_pct.min(100);
            if stage == StoreStage::Installed {
                pkg.installed = true;
                pkg.upgrade_available = false;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_stage_offline_dpk(
        &mut self,
        pkg_id: &str,
        name: &str,
        dpk_path: &str,
        checkpoint_path: &str,
        trust: PublisherTrust,
        caps: &[StoreCap],
    ) -> usize {
        self.store.set_dpk_bundle(dpk_path, checkpoint_path);
        let target_idx = (0..self.store.pkg_count)
            .find(|&i| self.store.packages[i].id_str() == pkg_id)
            .unwrap_or_else(|| {
                if self.store.pkg_count < MAX_STORE_PACKAGES {
                    let i = self.store.pkg_count;
                    self.store.pkg_count += 1;
                    i
                } else {
                    MAX_STORE_PACKAGES - 1
                }
            });
        let gpu = self.store.gpu_isa;
        let mut pkg = StorePackage::build(
            pkg_id,
            name,
            "offline",
            if trust == PublisherTrust::UnverifiedOffline {
                "offline.dpk.local"
            } else {
                "offline.dpk.signed"
            },
            trust,
            caps,
            false,
            false,
            1,
            1,
            gpu,
        );
        pkg.is_dpk_offline = true;
        pkg.has_checkpoint = !checkpoint_path.trim().is_empty();
        self.store.packages[target_idx] = pkg;
        self.store.selected_idx = target_idx;
        target_idx
    }

    pub fn store_open_consent_for_selected(&mut self) {
        let idx = self
            .store
            .selected_idx
            .min(self.store.pkg_count.saturating_sub(1));
        let req_id = self.store.next_consent_req_id;
        self.store.next_consent_req_id = self.store.next_consent_req_id.wrapping_add(1);
        let pkg = &mut self.store.packages[idx];
        pkg.stage = StoreStage::AwaitingConsent;

        let mut app_buf = [0u8; 32];
        let app_n = copy_str(pkg.name_str(), &mut app_buf);
        let mut cap_buf = [0u8; 48];
        let mut cpos = 0usize;
        for c in 0..pkg.cap_count {
            if c > 0 {
                cpos += copy_str(" · ", &mut cap_buf[cpos..]);
            }
            cpos += copy_str(pkg.caps[c].label(), &mut cap_buf[cpos..]);
        }
        let mut det_buf = [0u8; 64];
        let det_n = write_cmd_parts(
            &[pkg.trust.label(), " · ", pkg.publisher_str()],
            &mut det_buf,
        );
        self.store.pending_consent_pkg = Some((req_id, idx));
        let app_str = core::str::from_utf8(&app_buf[..app_n]).unwrap_or("App");
        let cap_str = core::str::from_utf8(&cap_buf[..cpos]).unwrap_or("Capabilities");
        let det_str = core::str::from_utf8(&det_buf[..det_n]).unwrap_or("");
        self.show_consent_prompt(req_id, app_str, cap_str, det_str);
    }

    pub fn store_trigger_install_or_upgrade(&mut self) -> ShellAction<'_> {
        let idx = self
            .store
            .selected_idx
            .min(self.store.pkg_count.saturating_sub(1));
        if !self.store.packages[idx].consent_granted {
            self.store_open_consent_for_selected();
            return ShellAction::Redraw;
        }
        let pkg = &mut self.store.packages[idx];
        let mut id_buf = [0u8; 40];
        let id_n = copy_str(pkg.id_str(), &mut id_buf);
        let id_s = core::str::from_utf8(&id_buf[..id_n]).unwrap_or("pkg");

        if pkg.installed && pkg.upgrade_available {
            pkg.previous_gen = pkg.active_gen;
            pkg.active_gen = pkg.active_gen.saturating_add(1);
            pkg.stage = StoreStage::CompilingLoom;
            pkg.download_pct = 100;
            pkg.loomc_pct = 68;
            self.store.last_cmd_len =
                write_cmd_parts(&["dino pkg upgrade ", id_s], &mut self.store.last_cmd);
            let gen_id = pkg.active_gen;
            self.store.record_generation(gen_id, "upgraded", "Upgrading", 0);
        } else if pkg.is_dpk_offline {
            pkg.stage = StoreStage::VerifyingBlake3;
            pkg.download_pct = 100;
            pkg.loomc_pct = 35;
            let mut dpk_buf = [0u8; 64];
            let dpk_n = copy_str(self.store.dpk_path_str(), &mut dpk_buf);
            let mut ckpt_buf = [0u8; 64];
            let ckpt_n = copy_str(self.store.checkpoint_path_str(), &mut ckpt_buf);
            let dpk_s = core::str::from_utf8(&dpk_buf[..dpk_n]).unwrap_or("/tmp/bundle.dpk");
            let ckpt_s = core::str::from_utf8(&ckpt_buf[..ckpt_n]).unwrap_or("");
            self.store.last_cmd_len = if ckpt_s.is_empty() {
                write_cmd_parts(&["dino pkg install --offline ", dpk_s], &mut self.store.last_cmd)
            } else {
                write_cmd_parts(
                    &["dino pkg install --offline ", dpk_s, " --checkpoint ", ckpt_s],
                    &mut self.store.last_cmd,
                )
            };
        } else {
            pkg.previous_gen = pkg.active_gen;
            pkg.active_gen = pkg.active_gen.saturating_add(1);
            pkg.stage = StoreStage::Fetching;
            pkg.download_pct = 45;
            pkg.loomc_pct = 0;
            self.store.last_cmd_len =
                write_cmd_parts(&["dino pkg install ", id_s], &mut self.store.last_cmd);
        }
        ShellAction::SpawnCommand(self.store.last_cmd_str())
    }

    pub fn store_trigger_rollback(&mut self) -> ShellAction<'_> {
        let idx = self
            .store
            .selected_idx
            .min(self.store.pkg_count.saturating_sub(1));
        let pkg = &mut self.store.packages[idx];
        let target_gen = if pkg.previous_gen < pkg.active_gen {
            pkg.previous_gen
        } else {
            pkg.active_gen.saturating_sub(1).max(1)
        };
        pkg.active_gen = target_gen;
        pkg.installed = true;
        pkg.stage = StoreStage::RolledBack;
        pkg.download_pct = 100;
        pkg.loomc_pct = 100;

        let mut id_buf = [0u8; 40];
        let id_n = copy_str(pkg.id_str(), &mut id_buf);
        let id_s = core::str::from_utf8(&id_buf[..id_n]).unwrap_or("pkg");
        let mut gen_buf = [0u8; 10];
        let gen_n = push_u32_buf(target_gen, &mut gen_buf);
        let gen_s = core::str::from_utf8(&gen_buf[..gen_n]).unwrap_or("1");
        self.store.last_cmd_len = write_cmd_parts(
            &["dino pkg rollback ", id_s, " --gen ", gen_s],
            &mut self.store.last_cmd,
        );
        self.store.record_generation(target_gen, "rollback", "Rolled Back", 42);
        ShellAction::SpawnCommand(self.store.last_cmd_str())
    }

    pub(crate) fn handle_store_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let tabs = self.store_tab_rects(body);
        if contains(tabs[0], x, y) {
            self.store.active_tab = StoreTab::Catalog;
            return ShellAction::Redraw;
        }
        if contains(tabs[1], x, y) {
            self.store.active_tab = StoreTab::Generations;
            return ShellAction::Redraw;
        }
        if contains(tabs[2], x, y) {
            self.store.active_tab = StoreTab::OfflineDpk;
            return ShellAction::Redraw;
        }

        match self.store.active_tab {
            StoreTab::Catalog => {
                let (list_r, detail_r) = self.store_panes(body);
                for i in 0..self.store.pkg_count {
                    let row = Rect {
                        x: list_r.x,
                        y: list_r.y + (i as u32) * 56,
                        w: list_r.w,
                        h: 50,
                    };
                    if row.y + row.h <= list_r.y + list_r.h && contains(row, x, y) {
                        self.store.selected_idx = i;
                        return ShellAction::Redraw;
                    }
                }
                let (primary, rollback, consent) = self.store_action_rects(detail_r);
                if contains(consent, x, y) && !self.store.selected_pkg().consent_granted {
                    self.store_open_consent_for_selected();
                    return ShellAction::Redraw;
                }
                if contains(primary, x, y) {
                    return self.store_trigger_install_or_upgrade();
                }
                if contains(rollback, x, y) {
                    return self.store_trigger_rollback();
                }
                ShellAction::Redraw
            }
            StoreTab::Generations => {
                let btn = Rect {
                    x: body.x + 14,
                    y: body.y + body.h.saturating_sub(42),
                    w: body.w.saturating_sub(28),
                    h: 32,
                };
                if contains(btn, x, y) {
                    return self.store_trigger_rollback();
                }
                ShellAction::Redraw
            }
            StoreTab::OfflineDpk => {
                let (input_r, sideload_btn) = self.store_dpk_rects(body);
                if contains(input_r, x, y) {
                    self.store.dpk_focused = true;
                    self.request_osk_for_text_input();
                    return ShellAction::Redraw;
                }
                if contains(sideload_btn, x, y) {
                    self.store.dpk_focused = false;
                    let dpk = self.store.dpk_path_str();
                    let mut dpk_copy = [0u8; 64];
                    let dn = copy_str(dpk, &mut dpk_copy);
                    let mut ckpt_copy = [0u8; 64];
                    let cn = copy_str(self.store.checkpoint_path_str(), &mut ckpt_copy);
                    let dpk_s = core::str::from_utf8(&dpk_copy[..dn]).unwrap_or("/tmp/app.dpk");
                    let ckpt_s = core::str::from_utf8(&ckpt_copy[..cn]).unwrap_or("");
                    let idx = self.store_stage_offline_dpk(
                        "org.dinoforge.sideload",
                        "Offline Sideload App",
                        dpk_s,
                        ckpt_s,
                        PublisherTrust::UnverifiedOffline,
                        &[StoreCap::GpuLoom, StoreCap::Filesystem],
                    );
                    self.store.selected_idx = idx;
                    return self.store_trigger_install_or_upgrade();
                }
                ShellAction::Redraw
            }
        }
    }
}
