use crate::app::App;
use crate::model::{format_utc_ms, truncate_ellipsis};
use crate::ui::{Palette, double_row, single_box_bottom, single_box_row, single_box_top};

pub fn render(app: &App, cols: usize, body_rows: usize, p: &Palette) -> Vec<String> {
    let inner = cols.saturating_sub(4);
    let filtered = app.filtered_merkle();
    let mut rows = Vec::with_capacity(body_rows);
    let rst = p.rst();

    rows.push(double_row(
        cols,
        &format!(
            " {}",
            single_box_top(inner, " RFC 6962 BLAKE3 MERKLE TRANSPARENCY LOG ", p.phosphor, p)
        ),
        p,
    ));
    rows.push(double_row(
        cols,
        &format!(
            " {}",
            single_box_row(
                inner,
                &format!(
                    " Live Leaves: {}{:<6}{rst} Live Root: {}{}{rst}",
                    p.white,
                    app.snapshot.stats.merkle_tree_size,
                    p.phosphor,
                    truncate_ellipsis(&app.snapshot.stats.merkle_root_hex, inner.saturating_sub(36))
                ),
                p.phosphor,
                p
            )
        ),
        p,
    ));

    if let Some(cp) = &app.snapshot.latest_checkpoint {
        let sync_badge = if app.snapshot.stats.checkpoint_matches_live {
            format!("{}CHECKPOINT ROOT MATCH{rst}", p.green)
        } else {
            format!("{}CHECKPOINT ROOT MISMATCH{rst}", p.red)
        };
        rows.push(double_row(
            cols,
            &format!(
                " {}",
                single_box_row(
                    inner,
                    &format!(
                        " Checkpoint Size: {}{:<6}{rst} {sync_badge}   Created: {}{}{rst}",
                        p.amber,
                        cp.tree_size,
                        p.gray,
                        format_utc_ms(cp.created_at)
                    ),
                    p.phosphor,
                    p
                )
            ),
            p,
        ));
    } else {
        rows.push(double_row(
            cols,
            &format!(
                " {}",
                single_box_row(
                    inner,
                    &format!(" Checkpoint: {}(no signed checkpoint stored yet){rst}", p.gray),
                    p.phosphor,
                    p
                )
            ),
            p,
        ));
    }

    if let Some(report) = &app.merkle_report {
        let badge = if report.chain_intact {
            format!("{}{}VERIFICATION PASSED{rst}", p.green, p.bold)
        } else {
            format!(
                "{}{}VERIFICATION FAILED ({} errs){rst}",
                p.red,
                p.bold,
                report.errors.len()
            )
        };
        let sig_txt = match report.checkpoint_sig_valid {
            Some(true) => format!("{}Ed25519-OK{rst}", p.green),
            Some(false) => format!("{}Ed25519-BAD{rst}", p.red),
            None => format!("{}NO-CKPT{rst}", p.gray),
        };
        rows.push(double_row(
            cols,
            &format!(
                " {}",
                single_box_row(
                    inner,
                    &format!(
                        " Live Verify: {badge}   Contiguous: {}   Ckpt Sig: {sig_txt}   Checked: {} leaves",
                        if report.contiguous_indices { "YES" } else { "NO" },
                        report.entry_count
                    ),
                    p.phosphor,
                    p
                )
            ),
            p,
        ));
        if let Some(first_err) = report.errors.first() {
            rows.push(double_row(
                cols,
                &format!(
                    " {}",
                    single_box_row(
                        inner,
                        &format!(" {}Detail: {}{rst}", p.red, truncate_ellipsis(first_err, inner.saturating_sub(12))),
                        p.phosphor,
                        p
                    )
                ),
                p,
            ));
        }
    } else {
        rows.push(double_row(
            cols,
            &format!(
                " {}",
                single_box_row(
                    inner,
                    &format!(
                        " {}Press [v] to run live cryptographic Merkle chain & Checkpoint verification{rst}",
                        p.amber
                    ),
                    p.phosphor,
                    p
                )
            ),
            p,
        ));
    }
    rows.push(double_row(
        cols,
        &format!(" {}", single_box_bottom(inner, p.phosphor, p)),
        p,
    ));

    rows.push(double_row(
        cols,
        &format!(
            " {}{:<2} {:<8} {:<20} {:<10} {:<7} {:<15} {:<20} {:<19}{rst}",
            p.cyan, " ", "LOG_IDX", "PACKAGE", "VERSION", "ARCH", "SIGNER", "LEAF HASH", "LOGGED UTC"
        ),
        p,
    ));

    if filtered.is_empty() {
        rows.push(double_row(
            cols,
            &format!(" {}(merkle_log is empty){rst}", p.gray),
            p,
        ));
        return rows;
    }

    let list_cap = body_rows.saturating_sub(rows.len()).max(1);
    let sel = app.merkle_selected.min(filtered.len() - 1);
    let start = sel
        .saturating_sub(list_cap / 2)
        .min(filtered.len().saturating_sub(list_cap));

    for (idx, entry) in filtered.iter().enumerate().skip(start).take(list_cap) {
        let is_sel = idx == sel;
        if is_sel {
            rows.push(double_row(
                cols,
                &format!(
                    "{} > #{:<7} {:<20} {:<10} {:<7} {:<15} {:<20} {}",
                    p.bg_sel,
                    entry.log_index,
                    truncate_ellipsis(&entry.package_name, 20),
                    truncate_ellipsis(&entry.version, 10),
                    truncate_ellipsis(&entry.arch, 7),
                    truncate_ellipsis(&entry.publisher_id, 15),
                    truncate_ellipsis(&entry.leaf_hash, 20),
                    format_utc_ms(entry.created_at),
                ),
                p,
            ));
        } else {
            rows.push(double_row(
                cols,
                &format!(
                    "   #{:<7} {}{:<20}{rst} {}{:<10}{rst} {:<7} {:<15} {}{:<20}{rst} {}{}{rst}",
                    entry.log_index,
                    p.white,
                    truncate_ellipsis(&entry.package_name, 20),
                    p.cyan,
                    truncate_ellipsis(&entry.version, 10),
                    truncate_ellipsis(&entry.arch, 7),
                    truncate_ellipsis(&entry.publisher_id, 15),
                    p.phosphor,
                    truncate_ellipsis(&entry.leaf_hash, 20),
                    p.gray,
                    format_utc_ms(entry.created_at),
                ),
                p,
            ));
        }
    }

    rows
}
