use crate::app::App;
use crate::model::{GateEvent, format_utc_ms, truncate_ellipsis};
use crate::ui::{
    Palette, double_row, single_box_bottom, single_box_row, single_box_top, status_badge,
};

const GATE_NAMES: [&str; 6] = [
    "1:Ed25519",
    "2:SAST/Loom",
    "3:Build",
    "4:elf_audit",
    "5:Smoke",
    "6:CounterSig",
];

pub fn render_list(app: &App, cols: usize, body_rows: usize, p: &Palette) -> Vec<String> {
    let filtered = app.filtered_submissions();
    let mut rows = Vec::with_capacity(body_rows);
    let rst = p.rst();

    rows.push(double_row(
        cols,
        &format!(
            " {}{}SUBMISSIONS & 6-GATE VERIFICATION PIPELINE{rst} {}({} matching, Enter=Inspect Gates & Diagnostics){rst}",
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
            " {}{:<2} {:<16} {:<18} {:<9} {:<7} {:<14} {:<6} {:<10} {:<19}{rst}",
            p.cyan, " ", "SUBMISSION ID", "PACKAGE", "VERSION", "ARCH", "SIGNER", "GATE", "STATUS", "UPDATED UTC"
        ),
        p,
    ));

    if filtered.is_empty() {
        rows.push(double_row(
            cols,
            &format!(" {}(no submissions matching filter){rst}", p.gray),
            p,
        ));
        return rows;
    }

    let list_cap = body_rows.saturating_sub(2).max(1);
    let sel = app.sub_selected.min(filtered.len() - 1);
    let start = sel
        .saturating_sub(list_cap / 2)
        .min(filtered.len().saturating_sub(list_cap));

    for (idx, sub) in filtered.iter().enumerate().skip(start).take(list_cap) {
        let is_sel = idx == sel;
        if is_sel {
            rows.push(double_row(
                cols,
                &format!(
                    "{} > {:<16} {:<18} {:<9} {:<7} {:<14} {}/6    {:<10} {}",
                    p.bg_sel,
                    truncate_ellipsis(&sub.submission_id, 16),
                    truncate_ellipsis(&sub.package_name, 18),
                    truncate_ellipsis(&sub.version, 9),
                    truncate_ellipsis(&sub.arch, 7),
                    truncate_ellipsis(&sub.publisher_id, 14),
                    sub.current_gate,
                    sub.status,
                    format_utc_ms(sub.updated_at),
                ),
                p,
            ));
        } else {
            rows.push(double_row(
                cols,
                &format!(
                    "   {}{:<16}{rst} {}{:<18}{rst} {}{:<9}{rst} {:<7} {:<14} {}{}/6   {rst} {:<10} {}{}{rst}",
                    p.white,
                    truncate_ellipsis(&sub.submission_id, 16),
                    p.white,
                    truncate_ellipsis(&sub.package_name, 18),
                    p.cyan,
                    truncate_ellipsis(&sub.version, 9),
                    truncate_ellipsis(&sub.arch, 7),
                    truncate_ellipsis(&sub.publisher_id, 14),
                    p.amber,
                    sub.current_gate,
                    status_badge(&sub.status, p),
                    p.gray,
                    format_utc_ms(sub.updated_at),
                ),
                p,
            ));
        }
    }

    rows
}

pub fn render_detail(
    app: &App,
    submission_id: &str,
    diag_scroll: usize,
    cols: usize,
    body_rows: usize,
    p: &Palette,
) -> Vec<String> {
    let inner = cols.saturating_sub(4);
    let mut rows = Vec::with_capacity(body_rows);
    let rst = p.rst();
    let Some(sub) = app
        .snapshot
        .submissions
        .iter()
        .find(|s| s.submission_id == submission_id)
    else {
        rows.push(double_row(
            cols,
            &format!(" {}Submission '{submission_id}' not found{rst}", p.red),
            p,
        ));
        return rows;
    };

    rows.push(double_row(
        cols,
        &format!(
            " {}",
            single_box_top(
                inner,
                &format!(
                    " 6-GATE INSPECTOR: {} ({}@{}:{}) ",
                    sub.submission_id, sub.package_name, sub.version, sub.arch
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
                    " Signer: {}{}{rst}   Status: {}   Current Gate: {}{}/6{rst}   Created: {}{}{rst}",
                    p.cyan,
                    sub.publisher_id,
                    status_badge(&sub.status, p),
                    p.amber,
                    sub.current_gate,
                    p.gray,
                    format_utc_ms(sub.created_at)
                ),
                p.amber,
                p
            )
        ),
        p,
    ));
    if let Some(err) = &sub.error_message {
        rows.push(double_row(
            cols,
            &format!(
                " {}",
                single_box_row(
                    inner,
                    &format!(" {}Error: {}{rst}", p.red, truncate_ellipsis(err, inner.saturating_sub(10))),
                    p.amber,
                    p
                )
            ),
            p,
        ));
    }

    let mut gate_badges = String::from(" Gates: ");
    for (idx, gname) in GATE_NAMES.iter().enumerate() {
        let gnum = (idx + 1) as u8;
        let state = resolve_gate_state(gnum, sub.current_gate, &sub.status, &sub.events);
        let colored = match state {
            "PASS" => format!("{}[{gname}:PASS]{rst}", p.green),
            "FAIL" => format!("{}[{gname}:FAIL]{rst}", p.red),
            "RUN " => format!("{}[{gname}:RUN]{rst}", p.amber),
            _ => format!("{}[{gname}:WAIT]{rst}", p.gray),
        };
        gate_badges.push_str(&colored);
        gate_badges.push(' ');
    }
    rows.push(double_row(
        cols,
        &format!(" {}", single_box_row(inner, &gate_badges, p.amber, p)),
        p,
    ));
    rows.push(double_row(
        cols,
        &format!(" {}", single_box_bottom(inner, p.amber, p)),
        p,
    ));

    let mut detail_lines: Vec<String> = Vec::new();
    for gnum in 1u8..=6 {
        let gname = GATE_NAMES[(gnum - 1) as usize];
        let state = resolve_gate_state(gnum, sub.current_gate, &sub.status, &sub.events);
        let mut ts_str = String::from("-");
        let mut note = String::new();
        for ev in &sub.events {
            match ev {
                GateEvent::Passed {
                    gate,
                    duration_ms,
                    summary,
                    timestamp_ms,
                    ..
                } if *gate == gnum => {
                    ts_str = format_utc_ms(*timestamp_ms as i64);
                    note = format!("{duration_ms}ms | {summary}");
                }
                GateEvent::Rejected {
                    gate,
                    reason,
                    timestamp_ms,
                    ..
                } if *gate == gnum => {
                    ts_str = format_utc_ms(*timestamp_ms as i64);
                    note = reason.clone();
                }
                GateEvent::Started {
                    gate, timestamp_ms, ..
                } if *gate == gnum && ts_str == "-" => {
                    ts_str = format_utc_ms(*timestamp_ms as i64);
                }
                _ => {}
            }
        }
        let st_col = match state {
            "PASS" => p.green,
            "FAIL" => p.red,
            "RUN " => p.amber,
            _ => p.gray,
        };
        detail_lines.push(format!(
            " {st_col}[{state}]{rst} {}{:<12}{rst} {}{:<19}{rst} {}{}{rst}",
            p.white,
            gname,
            p.gray,
            ts_str,
            p.cyan,
            truncate_ellipsis(&note, cols.saturating_sub(48))
        ));
    }

    detail_lines.push(format!(
        " {}{}DIAGNOSTICS (elf_audit / loomc / SAST): {} entries{rst}",
        p.amber,
        p.bold,
        sub.diagnostics.len()
    ));
    if sub.diagnostics.is_empty() {
        detail_lines.push(format!("  {}(no diagnostics recorded){rst}", p.gray));
    } else {
        for d in &sub.diagnostics {
            let sev_col = match d.severity {
                crate::model::DiagnosticSeverity::Error => p.red,
                crate::model::DiagnosticSeverity::Warning => p.amber,
                crate::model::DiagnosticSeverity::Info => p.phosphor,
            };
            detail_lines.push(format!(
                "  G{} {sev_col}[{}]{rst} {}{:<22}{rst} {}{}:{}{rst} — {}",
                d.gate,
                d.severity.as_label(),
                p.cyan,
                truncate_ellipsis(&d.code, 22),
                p.white,
                truncate_ellipsis(&d.file, 20),
                d.line,
                truncate_ellipsis(&d.message, cols.saturating_sub(62))
            ));
        }
    }

    let remaining = body_rows.saturating_sub(rows.len());
    let start = diag_scroll.min(detail_lines.len().saturating_sub(remaining.max(1)));
    for line in detail_lines.iter().skip(start).take(remaining) {
        rows.push(double_row(cols, line, p));
    }

    rows
}

fn resolve_gate_state(
    gate: u8,
    current_gate: u8,
    sub_status: &str,
    events: &[GateEvent],
) -> &'static str {
    for ev in events {
        match ev {
            GateEvent::Passed { gate: g, .. } if *g == gate => return "PASS",
            GateEvent::Rejected { gate: g, .. } if *g == gate => return "FAIL",
            _ => {}
        }
    }
    if sub_status == "accepted" && gate <= current_gate.max(6) {
        return "PASS";
    }
    if (sub_status == "rejected" || sub_status == "failed") && gate == current_gate {
        return "FAIL";
    }
    if gate < current_gate {
        "PASS"
    } else if gate == current_gate && (sub_status == "running" || sub_status == "queued") {
        "RUN "
    } else {
        "WAIT"
    }
}
