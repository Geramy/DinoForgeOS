//! Box-drawing chrome, modal overlays, ANSI width fitting, and status badges.

use super::theme::Palette;
use crate::app::{ActiveTab, App, Drilldown, PendingAction};
use crate::model::truncate_ellipsis;

pub(super) fn context_hotkeys(app: &App) -> String {
    let t = app.theme.label();
    if app.modal.is_some() {
        return "[Y/Enter] Confirm Mutation   [N/Esc] Cancel".to_owned();
    }
    if app.search_active {
        return "[Type] Filter   [Backspace] Delete   [Enter] Lock Filter   [Esc] Clear".to_owned();
    }
    if let Some(top) = app.drilldown_stack.last() {
        return match top {
            Drilldown::PackageDetail(_) => {
                format!("[←/→:Tab] [y] Yank/Unyank [x] Revoke [r] Refresh [t] Theme:{t} [Esc] Back [q] Quit")
            }
            Drilldown::SignerDetail { .. } => {
                format!("[j/k] App [Enter] Inspect [←/→] Cert [c] Issue T3 [r] Revoke [s/x/v] Signer [t] Theme:{t} [Esc] Back")
            }
            Drilldown::SubmissionDetail { .. } => {
                format!("[←/→:Tab] [j/k] Scroll [r] Refresh [t] Theme:{t} [Esc/Bksp] Back [q] Quit")
            }
        };
    }
    match app.tab {
        ActiveTab::Dashboard => {
            format!("[1-6/←/→:Tab] Switch View   [/] Search   [r] Refresh   [t] Theme:{t}   [q] Quit")
        }
        ActiveTab::Packages => {
            format!("[←/→:Tab] [j/k] Move [Enter] Inspect [y] Yank [x] Revoke [/] Search [t] Theme:{t} [q] Quit")
        }
        ActiveTab::Signers => {
            format!("[←/→:Tab] [j/k] Move [Enter] Apps+PKI [s/x/v] Status [/] Search [t] Theme:{t} [q] Quit")
        }
        ActiveTab::Submissions => {
            format!("[←/→:Tab] [j/k] Move [Enter] 6-Gate Detail [/] Search [r] Refresh [t] Theme:{t} [q] Quit")
        }
        ActiveTab::Merkle => {
            format!("[←/→:Tab] [j/k] Scroll [v] Verify Merkle [/] Search [r] Refresh [t] Theme:{t} [q] Quit")
        }
        ActiveTab::Audit => {
            format!("[←/→:Tab] [j/k] Scroll [/] Search [r] Refresh [t] Theme:{t} [q] Quit")
        }
    }
}

pub(super) fn overlay_modal(
    lines: &mut [String],
    cols: usize,
    pending: &PendingAction,
    p: &Palette,
) {
    let box_w = cols.saturating_sub(12).clamp(48, 78);
    let inner = box_w - 2;
    let prompt = truncate_ellipsis(&pending.prompt(), inner.saturating_sub(4));
    let rst = p.rst();
    let modal_lines = [
        format!("{}{}╔{}╗{rst}", p.bg_modal, p.amber, "═".repeat(inner)),
        format!(
            "{}{}║{}{}{}{}{}{}║{rst}",
            p.bg_modal,
            p.amber,
            p.white,
            p.bold,
            center_plain(&format!(" {} ", pending.title()), inner),
            p.normal,
            p.bg_modal,
            p.amber
        ),
        format!("{}{}╠{}╣{rst}", p.bg_modal, p.amber, "─".repeat(inner)),
        format!(
            "{}{}║{} {:<w$}{}║{rst}",
            p.bg_modal,
            p.amber,
            p.white,
            prompt,
            p.amber,
            w = inner.saturating_sub(1)
        ),
        format!(
            "{}{}║{:<w$}║{rst}",
            p.bg_modal,
            p.amber,
            "",
            w = inner
        ),
        format!(
            "{}{}║{}{}{}║{rst}",
            p.bg_modal,
            p.amber,
            p.green,
            center_plain("[Y / Enter] EXECUTE & AUDIT LOG    [N / Esc] CANCEL", inner),
            p.amber
        ),
        format!("{}{}╚{}╝{rst}", p.bg_modal, p.amber, "═".repeat(inner)),
    ];

    let start_row = lines.len().saturating_sub(modal_lines.len()) / 2;
    let pad_left = (cols.saturating_sub(box_w)) / 2;
    for (i, mline) in modal_lines.iter().enumerate() {
        if let Some(target) = lines.get_mut(start_row + i) {
            *target = format!("{}{}{}", p.bg_canvas, " ".repeat(pad_left), mline);
        }
    }
}

fn center_plain(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len >= width {
        return text.chars().take(width).collect();
    }
    let left = (width - len) / 2;
    let right = width - len - left;
    format!("{}{}{}", " ".repeat(left), text, " ".repeat(right))
}

pub fn double_top_titled(cols: usize, title: &str, p: &Palette) -> String {
    let inner = cols.saturating_sub(2);
    let rst = p.rst();
    let t_len = title.chars().count();
    if t_len >= inner {
        let clipped: String = title.chars().take(inner).collect();
        return format!("{}{}╔{clipped}╗{rst}", p.bg_canvas, p.amber);
    }
    let left = 2usize.min(inner - t_len);
    let right = inner - t_len - left;
    format!(
        "{}{}╔{}{}{title}{}{}╗{rst}",
        p.bg_canvas,
        p.amber,
        "═".repeat(left),
        p.white,
        p.amber,
        "═".repeat(right)
    )
}

pub fn double_mid(cols: usize, p: &Palette) -> String {
    let inner = cols.saturating_sub(2);
    let rst = p.rst();
    format!("{}{}╠{}╣{rst}", p.bg_canvas, p.amber, "═".repeat(inner))
}

pub fn double_bottom(cols: usize, p: &Palette) -> String {
    let inner = cols.saturating_sub(2);
    let rst = p.rst();
    format!("{}{}╚{}╝{rst}", p.bg_canvas, p.amber, "═".repeat(inner))
}

pub fn double_row(cols: usize, content: &str, p: &Palette) -> String {
    let inner = cols.saturating_sub(2);
    let rst = p.rst();
    let fitted = fit_ansi_width(content, inner, p, p.bg_canvas);
    format!(
        "{}{}║{rst}{fitted}{}{}║{rst}",
        p.bg_canvas, p.amber, p.bg_canvas, p.amber
    )
}

pub fn double_row_bar(cols: usize, content: &str, p: &Palette) -> String {
    let inner = cols.saturating_sub(2);
    let rst_bar = p.rst_bar();
    let rst = p.rst();
    let fitted = fit_ansi_width(content, inner, p, p.bg_bar);
    format!(
        "{}{}║{rst_bar}{fitted}{}{}║{rst}",
        p.bg_canvas, p.amber, p.bg_canvas, p.amber
    )
}

pub fn single_box_top(inner_cols: usize, title: &str, color: &str, p: &Palette) -> String {
    let w = inner_cols.saturating_sub(2);
    let rst = p.rst();
    let t_len = title.chars().count();
    if t_len >= w {
        let clipped: String = title.chars().take(w).collect();
        return format!("{color}┌{clipped}┐{rst}");
    }
    let left = 1usize.min(w - t_len);
    let right = w - t_len - left;
    format!(
        "{color}┌{}{}{}{title}{rst}{color}{}┐{rst}",
        "─".repeat(left),
        p.bold,
        p.white,
        "─".repeat(right)
    )
}

pub fn single_box_row(inner_cols: usize, content: &str, border_color: &str, p: &Palette) -> String {
    let w = inner_cols.saturating_sub(2);
    let rst = p.rst();
    let fitted = fit_ansi_width(content, w, p, p.bg_canvas);
    format!("{border_color}│{rst}{fitted}{border_color}│{rst}")
}

pub fn single_box_bottom(inner_cols: usize, border_color: &str, p: &Palette) -> String {
    let w = inner_cols.saturating_sub(2);
    let rst = p.rst();
    format!("{border_color}└{}┘{rst}", "─".repeat(w))
}

/// Truncates or pads an ANSI-colored string to an exact visible character width
/// without emitting bare `\x1b[0m` (preserves `row_bg`).
pub fn fit_ansi_width(input: &str, target_cols: usize, p: &Palette, row_bg: &str) -> String {
    let mut out = String::with_capacity(input.len() + 32);
    out.push_str(row_bg);
    out.push_str(p.white);
    let mut vis = 0usize;
    let mut chars = input.chars().peekable();
    let mut saw_ansi = false;

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            saw_ansi = true;
            let mut seq = String::from("\x1b");
            if matches!(chars.peek(), Some('[')) {
                seq.push(chars.next().unwrap());
                for c in chars.by_ref() {
                    seq.push(c);
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            if seq == "\x1b[0m" {
                out.push_str(p.normal);
                out.push_str(row_bg);
                out.push_str(p.white);
            } else {
                out.push_str(&seq);
            }
            continue;
        }
        if vis >= target_cols {
            continue;
        }
        out.push(ch);
        vis += 1;
    }

    if vis < target_cols {
        out.push_str(&" ".repeat(target_cols - vis));
    }
    if saw_ansi {
        out.push_str(p.normal);
        out.push_str(row_bg);
        out.push_str(p.white);
    }
    out
}

pub fn render_sparkline(buckets: &[u64]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if buckets.is_empty() {
        return "▁".repeat(24);
    }
    let max_val = buckets.iter().copied().max().unwrap_or(0);
    let mut out = String::with_capacity(buckets.len());
    for &v in buckets {
        if max_val == 0 || v == 0 {
            out.push(BARS[0]);
        } else {
            let idx = ((v as f64 / max_val as f64) * 7.0).round() as usize;
            out.push(BARS[idx.min(7)]);
        }
    }
    out
}

pub fn status_badge(status: &str, p: &Palette) -> String {
    let rst = p.rst();
    match status {
        "active" | "accepted" | "passed" | "OK" => format!("{}{status}{rst}", p.green),
        "queued" | "running" | "suspended" => format!("{}{status}{rst}", p.amber),
        "revoked" | "rejected" | "failed" | "YANKED" => format!("{}{status}{rst}", p.red),
        _ => format!("{}{status}{rst}", p.gray),
    }
}
