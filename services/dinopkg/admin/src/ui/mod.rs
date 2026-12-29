pub mod audit;
pub mod dashboard;
pub mod merkle;
pub mod packages;
pub mod signers;
pub mod submissions;

mod chrome;
mod theme;

use std::fmt::Write as _;

use crate::app::{ActiveTab, App, Drilldown};
use crate::model::{format_utc_ms, truncate_ellipsis};
use crate::tty::TermSize;

use chrome::{context_hotkeys, overlay_modal};
pub use chrome::{
    double_bottom, double_mid, double_row, double_row_bar, double_top_titled, fit_ansi_width,
    render_sparkline, single_box_bottom, single_box_row, single_box_top, status_badge,
};
pub use theme::{Palette, Theme};

pub fn render_frame(app: &App, size: TermSize) -> String {
    let p = app.theme.palette();
    let cols = usize::from(size.cols.max(76));
    let rows = usize::from(size.rows.max(22));
    let inner = cols.saturating_sub(2);
    let rst = p.rst();

    let mut lines: Vec<String> = Vec::with_capacity(rows);

    // Top Double-Line Retro BBS Frame Header
    let title = " DINOPKG-ADMIN v0.1 // SSH REGISTRY & MERKLE CONSOLE ";
    lines.push(double_top_titled(cols, title, &p));

    let fp_disp = truncate_ellipsis(&app.audit_fp, 26);
    let db_disp = truncate_ellipsis(
        &app.db_path.display().to_string(),
        cols.saturating_sub(72).max(12),
    );
    let ts_disp = format_utc_ms(app.snapshot.loaded_at_ms);
    let meta = format!(
        " {}DB:{rst} {}{db_disp}{rst}  {}SSH-FP:{rst} {}{fp_disp}{rst}  {}UTC:{rst} {}{ts_disp}{rst}  {}Theme:{rst} {}{}{rst}",
        p.cyan, p.white, p.cyan, p.green, p.cyan, p.amber, p.cyan, p.white, app.theme.label()
    );
    lines.push(double_row_bar(cols, &meta, &p));

    // Tab bar
    let mut tab_bar = String::from(" ");
    for tab in ActiveTab::ALL {
        let num = tab.number();
        let lbl = tab.label();
        if tab == app.tab {
            let _ = write!(tab_bar, "{}[{num}:{lbl}]{rst} ", p.bg_sel);
        } else {
            let _ = write!(tab_bar, "{}[{num}:{lbl}]{rst} ", p.gray);
        }
    }
    lines.push(double_row(cols, &tab_bar, &p));

    // Search bar / divider
    if app.search_active || !app.search_query.is_empty() {
        let cursor = if app.search_active { "_" } else { "" };
        let mode_lbl = if app.search_active { "SEARCH*" } else { "FILTER " };
        let search_line = format!(
            " {}{mode_lbl}{rst} {}/{rst} {}{}{cursor}{rst}  {}(Enter=lock, Esc=clear){rst}",
            p.amber,
            p.cyan,
            p.white,
            truncate_ellipsis(&app.search_query, inner.saturating_sub(36)),
            p.gray
        );
        lines.push(double_mid(cols, &p));
        lines.push(double_row(cols, &search_line, &p));
    }
    lines.push(double_mid(cols, &p));

    // Body area height (reserve 4 lines at bottom: mid-divider, status, hotkeys, bottom border)
    let body_rows = rows.saturating_sub(lines.len() + 4).max(8);

    let mut body = match app.drilldown_stack.last() {
        Some(Drilldown::PackageDetail(inspector)) => {
            packages::render_detail(inspector, cols, body_rows, &p)
        }
        Some(Drilldown::SignerDetail {
            publisher_id,
            selected_app,
            selected_cert,
        }) => signers::render_detail(
            app,
            publisher_id,
            *selected_app,
            *selected_cert,
            cols,
            body_rows,
            &p,
        ),
        Some(Drilldown::SubmissionDetail {
            submission_id,
            diag_scroll,
        }) => submissions::render_detail(app, submission_id, *diag_scroll, cols, body_rows, &p),
        None => match app.tab {
            ActiveTab::Dashboard => dashboard::render(app, cols, body_rows, &p),
            ActiveTab::Packages => packages::render_list(app, cols, body_rows, &p),
            ActiveTab::Signers => signers::render_list(app, cols, body_rows, &p),
            ActiveTab::Submissions => submissions::render_list(app, cols, body_rows, &p),
            ActiveTab::Merkle => merkle::render(app, cols, body_rows, &p),
            ActiveTab::Audit => audit::render(app, cols, body_rows, &p),
        },
    };

    body.truncate(body_rows);
    while body.len() < body_rows {
        body.push(double_row(cols, "", &p));
    }
    lines.extend(body);

    // Status + Hotkeys Footer
    lines.push(double_mid(cols, &p));
    let status = format!(
        " {}>{rst} {}{}{rst}",
        p.phosphor,
        p.white,
        truncate_ellipsis(&app.status_banner, inner.saturating_sub(4))
    );
    lines.push(double_row(cols, &status, &p));

    let hotkeys = context_hotkeys(app);
    let footer_bar = format!(" {}{hotkeys}{}", p.cyan, p.rst_bar());
    lines.push(double_row_bar(cols, &footer_bar, &p));
    lines.push(double_bottom(cols, &p));

    // Overlay confirmation modal if present
    if let Some(pending) = &app.modal {
        overlay_modal(&mut lines, cols, pending, &p);
    }

    // Assemble flicker-free ANSI frame with explicit canvas background active for \x1b[K and \x1b[J
    let mut out = String::with_capacity(cols * rows * 2);
    out.push_str("\x1b[H");
    out.push_str(p.bg_canvas);
    out.push_str(p.white);
    for (idx, line) in lines.iter().take(rows).enumerate() {
        out.push_str(line);
        out.push_str(&rst);
        out.push_str("\x1b[K");
        if idx + 1 < rows {
            out.push_str("\r\n");
        }
    }
    out.push_str(&rst);
    out.push_str("\x1b[J");
    out
}
