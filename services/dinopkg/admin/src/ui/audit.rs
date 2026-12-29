use crate::app::App;
use crate::model::{format_utc_ms, truncate_ellipsis};
use crate::ui::{Palette, double_row};

pub fn render(app: &App, cols: usize, body_rows: usize, p: &Palette) -> Vec<String> {
    let filtered = app.filtered_audit();
    let mut rows = Vec::with_capacity(body_rows);
    let rst = p.rst();

    rows.push(double_row(
        cols,
        &format!(
            " {}{}ADMIN AUDIT LOG (SSH-FINGERPRINT ATTESTED){rst} {}({} entries, chronological newest-first){rst}",
            p.amber,
            p.bold,
            p.gray,
            filtered.len()
        ),
        p,
    ));
    rows.push(double_row(
        cols,
        &format!(
            " {}{:<2} {:<5} {:<19} {:<26} {:<18} {:<22} {:<20}{rst}",
            p.cyan, " ", "ID", "TIMESTAMP UTC", "SSH KEY FINGERPRINT", "ACTION", "TARGET", "DETAILS"
        ),
        p,
    ));

    if filtered.is_empty() {
        rows.push(double_row(
            cols,
            &format!(" {}(no admin actions recorded yet){rst}", p.gray),
            p,
        ));
        return rows;
    }

    let list_cap = body_rows.saturating_sub(2).max(1);
    let sel = app.audit_selected.min(filtered.len() - 1);
    let start = sel
        .saturating_sub(list_cap / 2)
        .min(filtered.len().saturating_sub(list_cap));

    let details_w = cols.saturating_sub(100).max(14);
    for (idx, entry) in filtered.iter().enumerate().skip(start).take(list_cap) {
        let is_sel = idx == sel;
        if is_sel {
            rows.push(double_row(
                cols,
                &format!(
                    "{} > {:<5} {:<19} {:<26} {:<18} {:<22} {}",
                    p.bg_sel,
                    entry.id,
                    format_utc_ms(entry.created_at),
                    truncate_ellipsis(&entry.actor, 26),
                    truncate_ellipsis(&entry.action, 18),
                    truncate_ellipsis(&format!("{}:{}", entry.target_type, entry.target_id), 22),
                    truncate_ellipsis(&entry.details_json, details_w),
                ),
                p,
            ));
        } else {
            let act_col = if entry.action.contains("revoke") || entry.action.contains("suspend") {
                p.red
            } else if entry.action.contains("yank") {
                p.amber
            } else {
                p.green
            };
            rows.push(double_row(
                cols,
                &format!(
                    "   {:<5} {}{:<19}{rst} {}{:<26}{rst} {act_col}{:<18}{rst} {}{:<22}{rst} {}{}{rst}",
                    entry.id,
                    p.gray,
                    format_utc_ms(entry.created_at),
                    p.phosphor,
                    truncate_ellipsis(&entry.actor, 26),
                    truncate_ellipsis(&entry.action, 18),
                    p.white,
                    truncate_ellipsis(&format!("{}:{}", entry.target_type, entry.target_id), 22),
                    p.gray,
                    truncate_ellipsis(&entry.details_json, details_w),
                ),
                p,
            ));
        }
    }

    rows
}
