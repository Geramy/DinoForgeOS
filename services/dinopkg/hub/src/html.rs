use crate::db::{CheckpointResponse, PackageRecord, PublisherRecord, SubmissionRecord};

/// Renders the lightweight HTML registry status & package browser (`GET /`).
pub fn render_index_html(
    origin: &str,
    checkpoint: &CheckpointResponse,
    publishers: &[PublisherRecord],
    submissions: &[SubmissionRecord],
    packages: &[PackageRecord],
) -> String {
    let mut pkg_rows = String::new();
    for p in packages {
        pkg_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td><a href=\"{}\">.dpk</a></td></tr>\n",
            escape_html(&p.name),
            escape_html(&p.version),
            escape_html(&p.arch),
            escape_html(&p.publisher_id),
            escape_html(&p.dpk_blake3[..16.min(p.dpk_blake3.len())]),
            p.log_index,
            escape_html(&p.download_url),
        ));
    }
    if pkg_rows.is_empty() {
        pkg_rows.push_str("<tr><td colspan=\"7\">No packages published yet.</td></tr>\n");
    }

    let mut sub_rows = String::new();
    for s in submissions {
        sub_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}@{} ({})</td><td>{}</td><td>{}</td><td>Gate {}/6</td></tr>\n",
            escape_html(&s.submission_id),
            escape_html(&s.package_name),
            escape_html(&s.version),
            escape_html(&s.arch),
            escape_html(&s.publisher_id),
            escape_html(&s.status),
            s.current_gate,
        ));
    }
    if sub_rows.is_empty() {
        sub_rows.push_str("<tr><td colspan=\"5\">No submissions yet.</td></tr>\n");
    }

    format!(
        "<!doctype html>\n\
         <html lang=\"en\">\n\
         <head>\n\
           <meta charset=\"utf-8\">\n\
           <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
           <title>dinopkg-hub &mdash; {origin}</title>\n\
           <style>\n\
             body{{font-family:system-ui,-apple-system,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;background:#0e1116;color:#e6edf3}}\n\
             h1,h2{{font-weight:600;color:#7ee787}}\n\
             .meta{{display:flex;gap:1.5rem;flex-wrap:wrap;padding:0.75rem 1rem;background:#161b22;border:1px solid #30363d;border-radius:8px;margin-bottom:1.5rem}}\n\
             table{{width:100%;border-collapse:collapse;margin-bottom:2rem;background:#161b22;border:1px solid #30363d}}\n\
             th,td{{text-align:left;padding:0.5rem 0.75rem;border-bottom:1px solid #21262d;font-size:0.9rem}}\n\
             th{{color:#8b949e}} a{{color:#58a6ff}} code{{font-size:0.85rem;color:#d2a8ff}}\n\
           </style>\n\
         </head>\n\
         <body>\n\
           <h1>dinopkg-hub</h1>\n\
           <div class=\"meta\">\n\
             <div><strong>Origin:</strong> {origin}</div>\n\
             <div><strong>Publishers:</strong> {pub_count}</div>\n\
             <div><strong>Merkle Tree Size:</strong> {tree_size}</div>\n\
             <div><strong>Root Hash:</strong> <code>{root_prefix}</code></div>\n\
           </div>\n\
           <h2>Published Packages</h2>\n\
           <table><thead><tr><th>Name</th><th>Version</th><th>Arch</th><th>Publisher</th><th>BLAKE3</th><th>Log #</th><th>Artifact</th></tr></thead>\n\
           <tbody>{pkg_rows}</tbody></table>\n\
           <h2>Recent Submissions</h2>\n\
           <table><thead><tr><th>ID</th><th>Package</th><th>Publisher</th><th>Status</th><th>Gate</th></tr></thead>\n\
           <tbody>{sub_rows}</tbody></table>\n\
         </body>\n\
         </html>\n",
        origin = escape_html(origin),
        pub_count = publishers.len(),
        tree_size = checkpoint.tree_size,
        root_prefix = escape_html(&checkpoint.root_hash[..16.min(checkpoint.root_hash.len())]),
    )
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
