use crate::app::App;
use crate::model::{format_bytes, truncate_ellipsis};
use crate::ui::{
    Palette, double_row, fit_ansi_width, render_sparkline, single_box_bottom, single_box_row,
    single_box_top,
};

pub fn render(app: &App, cols: usize, body_rows: usize, p: &Palette) -> Vec<String> {
    let inner = cols.saturating_sub(2);
    let s = &app.snapshot.stats;
    let sys = &app.snapshot.sys;
    let mut rows = Vec::with_capacity(body_rows);
    let rst = p.rst();

    let pass_rate = if s.submissions_total == 0 {
        100.0
    } else {
        (s.submissions_accepted as f64 / s.submissions_total as f64) * 100.0
    };
    let spark = render_sparkline(&s.sparkline_buckets);

    let col_w = inner.saturating_sub(3) / 2;
    let use_two_cols = cols >= 96 && col_w >= 42;

    if use_two_cols {
        let left_w = col_w;
        let right_w = inner.saturating_sub(left_w + 3);

        let l1 = [
            single_box_top(left_w, " REGISTRY & DOWNLOADS ", p.cyan, p),
            single_box_row(
                left_w,
                &format!(
                    " Apps: {}{:<6}{rst} Versions: {}{:<6}{rst} Yanked: {}{}{rst}",
                    p.green, s.total_apps, p.white, s.total_versions, p.red, s.yanked_versions
                ),
                p.cyan,
                p,
            ),
            single_box_row(
                left_w,
                &format!(
                    " Signers: {}{}{rst}/{}{} active{rst}",
                    p.green, s.active_publishers, p.white, s.total_publishers
                ),
                p.cyan,
                p,
            ),
            single_box_row(
                left_w,
                &format!(
                    " Downloads 24h: {}{:<6}{rst} 7d: {}{:<6}{rst} All: {}{}{rst}",
                    p.amber, s.downloads_24h, p.amber, s.downloads_7d, p.green, s.downloads_all
                ),
                p.cyan,
                p,
            ),
            single_box_row(
                left_w,
                &format!(
                    " Bandwidth: {}{}{rst}   24h: {}{spark}{rst}",
                    p.white,
                    format_bytes(s.bytes_served_all),
                    p.phosphor
                ),
                p.cyan,
                p,
            ),
            single_box_bottom(left_w, p.cyan, p),
        ];

        let root_short = truncate_ellipsis(&s.merkle_root_hex, right_w.saturating_sub(18));
        let integrity_badge = if s.merkle_tree_size == 0 {
            format!("{}EMPTY{rst}", p.gray)
        } else if s.checkpoint_matches_live {
            format!("{}VERIFIED{rst}", p.green)
        } else if s.checkpoint_tree_size.is_some() {
            format!("{}HEAD AHEAD OF CKPT{rst}", p.amber)
        } else {
            format!("{}NO CHECKPOINT{rst}", p.amber)
        };

        let r1 = [
            single_box_top(right_w, " 6-GATE & MERKLE LOG ", p.amber, p),
            single_box_row(
                right_w,
                &format!(
                    " Active Queue: {}{:<5}{rst} Pass Rate: {}{:.1}%{rst}",
                    p.amber, s.active_gate_queue, p.green, pass_rate
                ),
                p.amber,
                p,
            ),
            single_box_row(
                right_w,
                &format!(
                    " Submissions: {}{}{rst} ({}{} ok{rst} / {}{} rej{rst} / {}{} err{rst})",
                    p.white,
                    s.submissions_total,
                    p.green,
                    s.submissions_accepted,
                    p.red,
                    s.submissions_rejected,
                    p.red,
                    s.submissions_failed
                ),
                p.amber,
                p,
            ),
            single_box_row(
                right_w,
                &format!(
                    " Merkle Leaves: {}{:<6}{rst} Status: {integrity_badge}",
                    p.white, s.merkle_tree_size
                ),
                p.amber,
                p,
            ),
            single_box_row(
                right_w,
                &format!(" Root: {}{root_short}{rst}", p.phosphor),
                p.amber,
                p,
            ),
            single_box_bottom(right_w, p.amber, p),
        ];

        rows.push(double_row(cols, "", p));
        for (l, r) in l1.iter().zip(r1.iter()) {
            let line = format!(
                " {} {} ",
                fit_ansi_width(l, left_w, p, p.bg_canvas),
                fit_ansi_width(r, right_w, p, p.bg_canvas)
            );
            rows.push(double_row(cols, &line, p));
        }

        let mem_pct = if sys.mem_total_kib > 0 {
            (sys.mem_used_kib as f64 / sys.mem_total_kib as f64) * 100.0
        } else {
            0.0
        };
        let disk_pct = if sys.disk_total_bytes > 0 {
            (sys.disk_used_bytes as f64 / sys.disk_total_bytes as f64) * 100.0
        } else {
            0.0
        };
        let box_w = inner.saturating_sub(2);
        rows.push(double_row(
            cols,
            &format!(
                " {}",
                single_box_top(box_w, " VM HOST TELEMETRY (/proc & statvfs) ", p.green, p)
            ),
            p,
        ));
        rows.push(double_row(
            cols,
            &format!(
                " {}",
                single_box_row(
                    box_w,
                    &format!(
                        " CPU Load: {}{:.2} {:.2} {:.2}{rst}   RAM: {}{}{rst}/{}{}{rst} ({:.1}%)   Disk: {}{}{rst}/{}{}{rst} ({:.1}%)",
                        p.amber,
                        sys.load_1m,
                        sys.load_5m,
                        sys.load_15m,
                        p.white,
                        format_bytes(sys.mem_used_kib * 1024),
                        p.gray,
                        format_bytes(sys.mem_total_kib * 1024),
                        mem_pct,
                        p.white,
                        format_bytes(sys.disk_used_bytes),
                        p.gray,
                        format_bytes(sys.disk_total_bytes),
                        disk_pct
                    ),
                    p.green,
                    p
                )
            ),
            p,
        ));
        rows.push(double_row(
            cols,
            &format!(" {}", single_box_bottom(box_w, p.green, p)),
            p,
        ));
    } else {
        rows.push(double_row(
            cols,
            &format!(
                " {}{}REGISTRY:{rst} Apps={}{}{rst} Ver={}{}{rst} Yanked={}{}{rst} Signers={}{}/{}{rst}",
                p.cyan,
                p.bold,
                p.green,
                s.total_apps,
                p.white,
                s.total_versions,
                p.red,
                s.yanked_versions,
                p.green,
                s.active_publishers,
                s.total_publishers
            ),
            p,
        ));
        rows.push(double_row(
            cols,
            &format!(
                " {}{}DOWNLOADS:{rst} 24h={}{}{rst} 7d={}{}{rst} All={}{}{rst} [{}{spark}{rst}]",
                p.cyan, p.bold, p.amber, s.downloads_24h, p.amber, s.downloads_7d, p.green, s.downloads_all, p.phosphor
            ),
            p,
        ));
        rows.push(double_row(
            cols,
            &format!(
                " {}{}6-GATE:{rst} Queue={}{}{rst} Pass={}{:.1}%{rst} ({}/{})",
                p.amber, p.bold, p.amber, s.active_gate_queue, p.green, pass_rate, s.submissions_accepted, s.submissions_total
            ),
            p,
        ));
        rows.push(double_row(
            cols,
            &format!(
                " {}{}MERKLE:{rst} Leaves={} Root={}",
                p.phosphor,
                p.bold,
                s.merkle_tree_size,
                truncate_ellipsis(&s.merkle_root_hex, inner.saturating_sub(28))
            ),
            p,
        ));
    }

    if rows.len() + 3 < body_rows {
        rows.push(double_row(
            cols,
            &format!(" {}{}RECENT PACKAGES & SUBMISSIONS{rst}", p.amber, p.bold),
            p,
        ));
        let header = format!(
            " {}{:<22} {:<10} {:<8} {:<16} {:<10} {:<8}{rst}",
            p.gray, "PACKAGE", "VERSION", "ARCH", "PUBLISHER", "DOWNLOADS", "STATUS"
        );
        rows.push(double_row(cols, &header, p));
        for pkg in app.snapshot.packages.iter() {
            if rows.len() >= body_rows {
                break;
            }
            let st = if pkg.yanked {
                format!("{}YANKED{rst}", p.red)
            } else {
                format!("{}ACTIVE{rst}", p.green)
            };
            let line = format!(
                " {}{:<22}{rst} {}{:<10}{rst} {:<8} {:<16} {}{:<10}{rst} {}",
                p.white,
                truncate_ellipsis(&pkg.name, 22),
                p.cyan,
                truncate_ellipsis(&pkg.version, 10),
                truncate_ellipsis(&pkg.arch, 8),
                truncate_ellipsis(&pkg.publisher_id, 16),
                p.amber,
                pkg.download_count,
                st
            );
            rows.push(double_row(cols, &line, p));
        }
    }

    rows
}
