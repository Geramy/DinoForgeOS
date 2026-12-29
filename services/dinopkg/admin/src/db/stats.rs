//! Dashboard statistics aggregation for `HubDb`.

use std::collections::BTreeSet;

use dinopkg_core::MerkleTree;

use super::HubDb;
use super::pki_ops::decode_hash32;
use crate::error::Result;
use crate::model::{
    DashboardStats, MerkleCheckpointRecord, MerkleLogEntry, PackageRecord, PublisherRecord,
    SubmissionRecord,
};

impl HubDb {
    pub(super) fn compute_dashboard_stats(
        &self,
        now_ms: i64,
        packages: &[PackageRecord],
        publishers: &[PublisherRecord],
        submissions: &[SubmissionRecord],
        merkle_entries: &[MerkleLogEntry],
        latest_checkpoint: Option<&MerkleCheckpointRecord>,
    ) -> Result<DashboardStats> {
        let mut app_names = BTreeSet::new();
        let mut yanked_versions = 0u64;
        for pkg in packages {
            app_names.insert(pkg.name.as_str());
            if pkg.yanked {
                yanked_versions += 1;
            }
        }

        let active_publishers = publishers
            .iter()
            .filter(|p| p.status == "active")
            .count() as u64;

        let cut_24h = now_ms.saturating_sub(86_400_000);
        let cut_7d = now_ms.saturating_sub(7 * 86_400_000);

        let mut stmt = self.conn.prepare(
            "SELECT
                COALESCE(SUM(CASE WHEN downloaded_at >= ?1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN downloaded_at >= ?2 THEN 1 ELSE 0 END), 0),
                COUNT(*),
                COALESCE(SUM(bytes_sent), 0)
             FROM downloads",
        )?;
        stmt.bind_i64(1, cut_24h)?;
        stmt.bind_i64(2, cut_7d)?;
        let (downloads_24h, downloads_7d, downloads_all, bytes_served_all) = if stmt.step()? {
            (
                stmt.col_i64(0).max(0) as u64,
                stmt.col_i64(1).max(0) as u64,
                stmt.col_i64(2).max(0) as u64,
                stmt.col_i64(3).max(0) as u64,
            )
        } else {
            (0, 0, 0, 0)
        };

        let mut sparkline_buckets = vec![0u64; 24];
        let mut dl_stmt = self.conn.prepare(
            "SELECT downloaded_at FROM downloads WHERE downloaded_at >= ?1 ORDER BY downloaded_at ASC",
        )?;
        dl_stmt.bind_i64(1, cut_24h)?;
        while dl_stmt.step()? {
            let ts = dl_stmt.col_i64(0);
            if ts >= cut_24h && ts <= now_ms {
                let offset = (ts - cut_24h) as u64;
                let bucket = ((offset / 3_600_000) as usize).min(23);
                sparkline_buckets[bucket] += 1;
            }
        }

        let mut active_gate_queue = 0u64;
        let mut accepted = 0u64;
        let mut rejected = 0u64;
        let mut failed = 0u64;
        for s in submissions {
            match s.status.as_str() {
                "queued" | "running" => active_gate_queue += 1,
                "accepted" => accepted += 1,
                "rejected" => rejected += 1,
                "failed" => failed += 1,
                _ => {}
            }
        }

        let leaf_hashes: Vec<[u8; 32]> = merkle_entries
            .iter()
            .filter_map(|e| decode_hash32(&e.leaf_hash).ok())
            .collect();
        let tree = MerkleTree::from_leaf_hashes(leaf_hashes);
        let live_root = hex::encode(tree.root());
        let checkpoint_matches_live = latest_checkpoint
            .map(|cp| {
                let size_u64 = u64::try_from(cp.tree_size).unwrap_or(u64::MAX);
                tree.root_at(size_u64)
                    .map(|r| hex::encode(r).eq_ignore_ascii_case(&cp.root_hash))
                    .unwrap_or(false)
            })
            .unwrap_or(false);

        Ok(DashboardStats {
            total_apps: app_names.len() as u64,
            total_versions: packages.len() as u64,
            yanked_versions,
            total_publishers: publishers.len() as u64,
            active_publishers,
            downloads_24h,
            downloads_7d,
            downloads_all,
            bytes_served_all,
            sparkline_buckets,
            active_gate_queue,
            submissions_total: submissions.len() as u64,
            submissions_accepted: accepted,
            submissions_rejected: rejected,
            submissions_failed: failed,
            merkle_tree_size: merkle_entries.len() as u64,
            merkle_root_hex: live_root,
            checkpoint_tree_size: latest_checkpoint.map(|c| c.tree_size),
            checkpoint_matches_live,
        })
    }
}
