use crate::app::App;
use crate::model::{format_utc_ms, truncate_ellipsis};
use crate::ui::{
    Palette, double_row, single_box_bottom, single_box_row, single_box_top, status_badge,
};

pub fn render_list(app: &App, cols: usize, body_rows: usize, p: &Palette) -> Vec<String> {
    let filtered = app.filtered_publishers();
    let mut rows = Vec::with_capacity(body_rows);
    let rst = p.rst();

    rows.push(double_row(
        cols,
        &format!(
            " {}{}ED25519 SIGNERS / PUBLISHERS{rst} {}({} matching, Enter=Owned Apps & PKI, s=Suspend, x=Revoke, v=Verify){rst}",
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
            " {}{:<2} {:<18} {:<18} {:<17} {:<6} {:<9} {:<10}{rst}",
            p.cyan, " ", "SIGNER HANDLE", "KEY FINGERPRINT", "TRUST TIER", "APPS", "DOWNLOADS", "STATUS"
        ),
        p,
    ));

    if filtered.is_empty() {
        rows.push(double_row(
            cols,
            &format!(" {}(no signers matching filter){rst}", p.gray),
            p,
        ));
        return rows;
    }

    let list_cap = body_rows.saturating_sub(2).max(1);
    let sel = app.pub_selected.min(filtered.len() - 1);
    let start = sel
        .saturating_sub(list_cap / 2)
        .min(filtered.len().saturating_sub(list_cap));

    for (idx, pub_row) in filtered.iter().enumerate().skip(start).take(list_cap) {
        let is_sel = idx == sel;
        if is_sel {
            let line = format!(
                "{} > {:<18} {:<18} {:<17} {:<6} {:<9} {:<10}",
                p.bg_sel,
                truncate_ellipsis(&pub_row.publisher_id, 18),
                truncate_ellipsis(&pub_row.key_id, 18),
                pub_row.trust_tier(),
                pub_row.app_count,
                pub_row.total_downloads,
                pub_row.status,
            );
            rows.push(double_row(cols, &line, p));
        } else {
            let line = format!(
                "   {}{:<18}{rst} {}{:<18}{rst} {:<17} {}{:<6}{rst} {}{:<9}{rst} {}",
                p.white,
                truncate_ellipsis(&pub_row.publisher_id, 18),
                p.cyan,
                truncate_ellipsis(&pub_row.key_id, 18),
                pub_row.trust_tier(),
                p.white,
                pub_row.app_count,
                p.phosphor,
                pub_row.total_downloads,
                status_badge(&pub_row.status, p),
            );
            rows.push(double_row(cols, &line, p));
        }
    }

    rows
}

pub fn render_detail(
    app: &App,
    publisher_id: &str,
    selected_app: usize,
    selected_cert: usize,
    cols: usize,
    body_rows: usize,
    p: &Palette,
) -> Vec<String> {
    let inner = cols.saturating_sub(4);
    let mut rows = Vec::with_capacity(body_rows);
    let rst = p.rst();
    let signer = app
        .snapshot
        .publishers
        .iter()
        .find(|pub_row| pub_row.publisher_id == publisher_id);

    rows.push(double_row(
        cols,
        &format!(
            " {}",
            single_box_top(
                inner,
                &format!(" SIGNER DRILLDOWN: {publisher_id} "),
                p.cyan,
                p
            )
        ),
        p,
    ));

    if let Some(pub_row) = signer {
        rows.push(double_row(
            cols,
            &format!(
                " {}",
                single_box_row(
                    inner,
                    &format!(
                        " Key ID: {}{}{rst}   Tier: {}{}{rst}   Status: {}   Registered: {}{}{rst}",
                        p.amber,
                        pub_row.key_id,
                        p.white,
                        pub_row.trust_tier(),
                        status_badge(&pub_row.status, p),
                        p.gray,
                        format_utc_ms(pub_row.registered_at)
                    ),
                    p.cyan,
                    p
                )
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
                        " Ed25519 PubKey: {}{}{rst}   Apps: {}{}{rst}   Downloads: {}{}{rst}",
                        p.phosphor,
                        truncate_ellipsis(&pub_row.ed25519_pubkey, inner.saturating_sub(46)),
                        p.white,
                        pub_row.app_count,
                        p.green,
                        pub_row.total_downloads
                    ),
                    p.cyan,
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
                single_box_row(inner, &format!(" {}Signer record not found{rst}", p.red), p.cyan, p)
            ),
            p,
        ));
    }
    rows.push(double_row(
        cols,
        &format!(" {}", single_box_bottom(inner, p.cyan, p)),
        p,
    ));

    // X.509 PKI Certificates & CRL Panel (Tier-3 Issuing CA Only)
    let certs = app.signer_x509_certs(publisher_id);
    let total_revoked = app
        .snapshot
        .x509_certs
        .iter()
        .filter(|c| c.revoked_at_ms.is_some())
        .count();
    let crl_summary = match &app.snapshot.crl_state {
        Some(crl) => format!(
            "CRL #{:<3} ({total_revoked} revoked, updated {})",
            crl.crl_number,
            format_utc_ms(crl.updated_at_ms)
        ),
        None => format!("CRL #0 (none issued, {total_revoked} revoked)"),
    };
    rows.push(double_row(
        cols,
        &format!(
            " {}{}X.509 CERTIFICATES ({} issued){rst}  {}{crl_summary}{rst}  {}([c]=Issue Tier-3, [r]=Revoke, [<-/->]=Select){rst}",
            p.phosphor,
            p.bold,
            certs.len(),
            p.cyan,
            p.gray
        ),
        p,
    ));
    rows.push(double_row(
        cols,
        &format!(
            " {}{:<2} {:<24} {:<24} {:<19} {:<9} {:<18}{rst}",
            p.cyan, " ", "SERIAL HEX", "TIER / POLICY OID", "EXPIRES UTC", "STATUS", "ISSUED BY FP"
        ),
        p,
    ));

    let owned_apps = app.signer_owned_apps(publisher_id);
    let subs = app.signer_submissions(publisher_id);

    if certs.is_empty() {
        rows.push(double_row(
            cols,
            &format!(
                "  {}(no X.509 certificates issued to {publisher_id}; press [c] to issue Tier-3 cert){rst}",
                p.gray
            ),
            p,
        ));
    } else {
        let cert_cap = 3usize.min(certs.len());
        let c_sel = selected_cert.min(certs.len() - 1);
        let c_start = c_sel
            .saturating_sub(cert_cap / 2)
            .min(certs.len().saturating_sub(cert_cap));
        for (idx, cert) in certs.iter().enumerate().skip(c_start).take(cert_cap) {
            let is_sel = idx == c_sel;
            let tier_lbl = format!("T{}:{}", cert.tier, cert.policy_oid);
            let fp_lbl = cert.issued_by_fp.as_deref().unwrap_or("-");
            if is_sel {
                let st_txt = if cert.revoked_at_ms.is_some() {
                    "REVOKED"
                } else {
                    "ACTIVE "
                };
                rows.push(double_row(
                    cols,
                    &format!(
                        "{} > {:<24} {:<24} {:<19} {st_txt} {}",
                        p.bg_sel,
                        truncate_ellipsis(&cert.serial_hex, 24),
                        truncate_ellipsis(&tier_lbl, 24),
                        format_utc_ms(cert.expires_at_ms),
                        truncate_ellipsis(fp_lbl, 18),
                    ),
                    p,
                ));
            } else {
                let st = if cert.revoked_at_ms.is_some() {
                    format!("{}REVOKED{rst}", p.red)
                } else {
                    format!("{}ACTIVE {rst}", p.green)
                };
                rows.push(double_row(
                    cols,
                    &format!(
                        "   {}{:<24}{rst} {}{:<24}{rst} {}{:<19}{rst} {st} {}{}{rst}",
                        p.phosphor,
                        truncate_ellipsis(&cert.serial_hex, 24),
                        p.cyan,
                        truncate_ellipsis(&tier_lbl, 24),
                        p.gray,
                        format_utc_ms(cert.expires_at_ms),
                        p.white,
                        truncate_ellipsis(fp_lbl, 18),
                    ),
                    p,
                ));
            }
        }
    }

    // Owned Apps List
    rows.push(double_row(
        cols,
        &format!(
            " {}{}OWNED APPS ({} packages){rst} {}(j/k=select, Enter=inspect package){rst}",
            p.amber,
            p.bold,
            owned_apps.len(),
            p.gray
        ),
        p,
    ));
    rows.push(double_row(
        cols,
        &format!(
            " {}{:<2} {:<22} {:<10} {:<8} {:<10} {:<10} {:<8}{rst}",
            p.cyan, " ", "APP NAME", "VERSION", "ARCH", "DOWNLOADS", "MERKLE#", "STATE"
        ),
        p,
    ));

    let sub_reserve = if subs.is_empty() { 0 } else { (subs.len() + 2).min(5) };
    let app_cap = body_rows.saturating_sub(rows.len() + sub_reserve).max(2);

    if owned_apps.is_empty() {
        rows.push(double_row(
            cols,
            &format!("  {}(this signer owns 0 published packages){rst}", p.gray),
            p,
        ));
    } else {
        let sel = selected_app.min(owned_apps.len() - 1);
        let start = sel
            .saturating_sub(app_cap / 2)
            .min(owned_apps.len().saturating_sub(app_cap));
        for (idx, pkg) in owned_apps.iter().enumerate().skip(start).take(app_cap) {
            let is_sel = idx == sel;
            if is_sel {
                let st_txt = if pkg.yanked { "YANKED" } else { "ACTIVE" };
                rows.push(double_row(
                    cols,
                    &format!(
                        "{} > {:<22} {:<10} {:<8} {:<10} #{:<9} {st_txt}",
                        p.bg_sel,
                        truncate_ellipsis(&pkg.name, 22),
                        truncate_ellipsis(&pkg.version, 10),
                        truncate_ellipsis(&pkg.arch, 8),
                        pkg.download_count,
                        pkg.log_index
                    ),
                    p,
                ));
            } else {
                let st = if pkg.yanked {
                    format!("{}YANKED{rst}", p.red)
                } else {
                    format!("{}ACTIVE{rst}", p.green)
                };
                rows.push(double_row(
                    cols,
                    &format!(
                        "   {}{:<22}{rst} {}{:<10}{rst} {:<8} {}{:<10}{rst} #{:<9} {st}",
                        p.white,
                        truncate_ellipsis(&pkg.name, 22),
                        p.cyan,
                        truncate_ellipsis(&pkg.version, 10),
                        truncate_ellipsis(&pkg.arch, 8),
                        p.phosphor,
                        pkg.download_count,
                        pkg.log_index
                    ),
                    p,
                ));
            }
        }
    }

    if rows.len() + 2 < body_rows {
        rows.push(double_row(
            cols,
            &format!(
                " {}{}RECENT SUBMISSIONS BY {publisher_id} ({} total){rst}",
                p.cyan,
                p.bold,
                subs.len()
            ),
            p,
        ));
        if subs.is_empty() {
            rows.push(double_row(
                cols,
                &format!("  {}(no submissions recorded){rst}", p.gray),
                p,
            ));
        } else {
            for sub in subs {
                if rows.len() >= body_rows {
                    break;
                }
                rows.push(double_row(
                    cols,
                    &format!(
                        "  {}{:<14}{rst} {}{:<18}{rst} {}{:<8}{rst} Gate {}{}/6{rst} {} {}{}{rst}",
                        p.gray,
                        truncate_ellipsis(&sub.submission_id, 14),
                        p.white,
                        truncate_ellipsis(&sub.package_name, 18),
                        p.cyan,
                        truncate_ellipsis(&sub.version, 8),
                        p.amber,
                        sub.current_gate,
                        status_badge(&sub.status, p),
                        p.gray,
                        format_utc_ms(sub.updated_at)
                    ),
                    p,
                ));
            }
        }
    }

    rows
}
