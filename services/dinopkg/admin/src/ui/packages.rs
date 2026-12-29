use crate::app::App;
use crate::model::{PackageInspector, format_bytes, format_utc_ms, truncate_ellipsis};
use crate::ui::{Palette, double_row, single_box_bottom, single_box_row, single_box_top};

pub fn render_list(app: &App, cols: usize, body_rows: usize, p: &Palette) -> Vec<String> {
    let filtered = app.filtered_packages();
    let mut rows = Vec::with_capacity(body_rows);
    let rst = p.rst();

    let title = format!(
        " {}{}APPS / PACKAGES{rst} {}({} matching, Enter=Inspect, y=Yank/Unyank, x=Revoke){rst}",
        p.amber,
        p.bold,
        p.gray,
        filtered.len()
    );
    rows.push(double_row(cols, &title, p));
    rows.push(double_row(
        cols,
        &format!(
            " {}{:<2} {:<20} {:<10} {:<8} {:<16} {:<10} {:<8} {:<8}{rst}",
            p.cyan, " ", "NAME", "VERSION", "ARCH", "SIGNER", "SIZE", "DLs", "STATE"
        ),
        p,
    ));

    if filtered.is_empty() {
        rows.push(double_row(
            cols,
            &format!(" {}(no packages matching filter){rst}", p.gray),
            p,
        ));
        return rows;
    }

    let list_cap = body_rows.saturating_sub(2).max(1);
    let sel = app.pkg_selected.min(filtered.len() - 1);
    let start = sel
        .saturating_sub(list_cap / 2)
        .min(filtered.len().saturating_sub(list_cap));

    for (idx, pkg) in filtered.iter().enumerate().skip(start).take(list_cap) {
        let is_sel = idx == sel;
        if is_sel {
            let st_txt = if pkg.yanked { "YANKED" } else { "ACTIVE" };
            let line = format!(
                "{} > {:<20} {:<10} {:<8} {:<16} {:<10} {:<8} {:<8}",
                p.bg_sel,
                truncate_ellipsis(&pkg.name, 20),
                truncate_ellipsis(&pkg.version, 10),
                truncate_ellipsis(&pkg.arch, 8),
                truncate_ellipsis(&pkg.publisher_id, 16),
                format_bytes(pkg.size_bytes.max(0) as u64),
                pkg.download_count,
                st_txt,
            );
            rows.push(double_row(cols, &line, p));
        } else {
            let state = if pkg.yanked {
                format!("{}YANKED{rst}", p.red)
            } else {
                format!("{}ACTIVE{rst}", p.green)
            };
            let line = format!(
                "   {}{:<20}{rst} {}{:<10}{rst} {:<8} {:<16} {:<10} {}{:<8}{rst} {state}",
                p.white,
                truncate_ellipsis(&pkg.name, 20),
                p.cyan,
                truncate_ellipsis(&pkg.version, 10),
                truncate_ellipsis(&pkg.arch, 8),
                truncate_ellipsis(&pkg.publisher_id, 16),
                format_bytes(pkg.size_bytes.max(0) as u64),
                p.phosphor,
                pkg.download_count,
            );
            rows.push(double_row(cols, &line, p));
        }
    }

    rows
}

pub fn render_detail(
    inspector: &PackageInspector,
    cols: usize,
    body_rows: usize,
    p: &Palette,
) -> Vec<String> {
    let pkg = &inspector.package;
    let inner = cols.saturating_sub(4);
    let mut rows = Vec::with_capacity(body_rows);
    let rst = p.rst();

    let status = if pkg.yanked {
        format!("{}{}YANKED / REVOKED{rst}", p.red, p.bold)
    } else {
        format!("{}{}ACTIVE{rst}", p.green, p.bold)
    };

    rows.push(double_row(
        cols,
        &format!(
            " {}",
            single_box_top(
                inner,
                &format!(" PACKAGE INSPECTOR: {}@{}:{} ", pkg.name, pkg.version, pkg.arch),
                p.amber,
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
                    " Signer: {}{}{rst}   Status: {status}   Downloads: {}{}{rst}   Deltas: {}{}{rst}",
                    p.cyan,
                    pkg.publisher_id,
                    p.amber,
                    pkg.download_count,
                    p.white,
                    inspector.delta_count
                ),
                p.amber,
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
                    " Size: {}{}{rst}   Merkle Log Index: {}#{}{rst}   Published: {}{}{rst}",
                    p.white,
                    format_bytes(pkg.size_bytes.max(0) as u64),
                    p.phosphor,
                    pkg.log_index,
                    p.gray,
                    format_utc_ms(pkg.created_at)
                ),
                p.amber,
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
                    " DPK BLAKE3:      {}{}{rst}",
                    p.phosphor,
                    truncate_ellipsis(&pkg.dpk_blake3, inner.saturating_sub(20))
                ),
                p.amber,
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
                    " Archive BLAKE3:  {}{}{rst}",
                    p.phosphor,
                    truncate_ellipsis(&pkg.archive_blake3, inner.saturating_sub(20))
                ),
                p.amber,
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
                    " Manifest BLAKE3: {}{}{rst}",
                    p.phosphor,
                    truncate_ellipsis(&pkg.manifest_blake3, inner.saturating_sub(20))
                ),
                p.amber,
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
                    " Pub Key ID: {}{}{rst}   Registry Counter-Sig Key: {}{}{rst}",
                    p.white,
                    inspector.publisher_key_id.as_deref().unwrap_or("unknown"),
                    p.green,
                    inspector.registry_key_id.as_deref().unwrap_or("none")
                ),
                p.amber,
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
                    " elf_audit Caps:  {}{}{rst}",
                    p.cyan,
                    truncate_ellipsis(&inspector.capabilities.join(", "), inner.saturating_sub(20))
                ),
                p.amber,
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
                    " .loom GPU ISAs:  {}{}{rst}",
                    p.amber,
                    truncate_ellipsis(&inspector.loom_targets.join(", "), inner.saturating_sub(20))
                ),
                p.amber,
                p
            )
        ),
        p,
    ));
    rows.push(double_row(
        cols,
        &format!(" {}", single_box_bottom(inner, p.amber, p)),
        p,
    ));

    if rows.len() + 2 < body_rows {
        rows.push(double_row(
            cols,
            &format!(
                " {}{}VERSION HISTORY ({} releases for {}:{}) {rst}",
                p.cyan,
                p.bold,
                inspector.version_history.len(),
                pkg.name,
                pkg.arch
            ),
            p,
        ));
        for ver in &inspector.version_history {
            if rows.len() >= body_rows {
                break;
            }
            let cur = if ver.version == pkg.version { "*" } else { " " };
            let st = if ver.yanked {
                format!("{}YANKED{rst}", p.red)
            } else {
                format!("{}ACTIVE{rst}", p.green)
            };
            rows.push(double_row(
                cols,
                &format!(
                    "  {}{cur}{rst} {}{:<12}{rst} BLAKE3:{}{:<16}{rst} DLs:{}{:<6}{rst} Log:#{:<5} {} {}{}{rst}",
                    p.amber,
                    p.white,
                    truncate_ellipsis(&ver.version, 12),
                    p.phosphor,
                    truncate_ellipsis(&ver.dpk_blake3, 16),
                    p.amber,
                    ver.download_count,
                    ver.log_index,
                    st,
                    p.gray,
                    format_utc_ms(ver.created_at)
                ),
                p,
            ));
        }
    }

    rows
}
