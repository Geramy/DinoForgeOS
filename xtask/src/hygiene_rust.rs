use std::path::PathBuf;

use crate::hygiene::{HygieneRule, HygieneViolation, PRIVATE_KEY_MARKER};

fn is_hot_path_no_dyn(rel_slash: &str) -> bool {
    (rel_slash.starts_with("dinoforge/kernel/")
        || rel_slash.starts_with("dinoforge/drivers/")
        || rel_slash.starts_with("dinoforge/runtime/loom-gfx/")
        || rel_slash.starts_with("runtime/loom-gfx/")
        || rel_slash.starts_with("runtime/loom-ui/"))
        && rel_slash.contains("/src/")
}

fn is_arch_neutral_src(rel_slash: &str) -> bool {
    (rel_slash.starts_with("dinoforge/kernel/core/src/")
        || rel_slash.starts_with("dinoforge/kernel/net/src/")
        || rel_slash.starts_with("dinoforge/kernel/fs/")
        || rel_slash.starts_with("dinoforge/kernel/driver-kit/src/")
        || rel_slash.starts_with("dinoforge/kernel/crypto-pki/src/")
        || rel_slash.starts_with("dinoforge/drivers/")
        || rel_slash.starts_with("runtime/loom-ui/src/")
        || rel_slash.starts_with("dinoforge/runtime/loom-gfx/src/"))
        && rel_slash.contains("/src/")
}

fn is_exempt_static_data_table(rel_slash: &str, content: &str) -> bool {
    if rel_slash == "dinoforge/runtime/loom-gfx/src/font_atlas.rs" {
        return true;
    }
    if rel_slash.ends_with("/src/profiles.rs") || rel_slash.contains("/src/profiles/") {
        return content.contains("static ") || content.contains("const ");
    }
    false
}

fn strip_comments_and_strings(line: &str, in_block_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        if *in_block_comment {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_str {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn contains_rust_keyword_token(code: &str, keyword: &str) -> bool {
    let mut start = None;
    for (idx, ch) in code.char_indices() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take()
            && &code[s..idx] == keyword
        {
            return true;
        }
    }
    start.is_some_and(|s| &code[s..] == keyword)
}

fn looks_like_pem_body_line(line: &str) -> bool {
    let t = line.trim().trim_matches('"').trim_end_matches("\\n");
    t.len() >= 24 && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn scan_rust_private_key_blocks(rel_slash: &str, content: &str, out: &mut Vec<HygieneViolation>) {
    let lines: Vec<&str> = content.lines().collect();
    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let Some(pos) = raw.find("-----BEGIN ") else {
            continue;
        };
        if !raw[pos..].contains(PRIVATE_KEY_MARKER) {
            continue;
        }
        let same_line_payload = raw[pos..]
            .find("-----END ")
            .is_some_and(|end_off| end_off > 40);
        let next_has_body = lines
            .get(idx + 1)
            .is_some_and(|next| looks_like_pem_body_line(next));
        if same_line_payload || next_has_body {
            out.push(HygieneViolation {
                rule: HygieneRule::PrivateKeyMaterial,
                path: PathBuf::from(rel_slash),
                line: Some(idx + 1),
                detail: "embedded private key PEM block detected in Rust source".into(),
            });
        }
    }
}

pub fn audit_rust_file(rel_slash: &str, content: &str, out: &mut Vec<HygieneViolation>) {
    let line_count = content.lines().count();
    let is_src = rel_slash.contains("/src/");

    if rel_slash.ends_with("/src/lib.rs") && line_count > 80 {
        out.push(HygieneViolation {
            rule: HygieneRule::LibRsTooLong,
            path: PathBuf::from(rel_slash),
            line: Some(line_count),
            detail: format!("lib.rs has {line_count} lines (max 80 per AGENTS.md §1)"),
        });
    }

    if is_src && line_count > 400 && !is_exempt_static_data_table(rel_slash, content) {
        out.push(HygieneViolation {
            rule: HygieneRule::FileTooLarge,
            path: PathBuf::from(rel_slash),
            line: Some(line_count),
            detail: format!("src module has {line_count} lines (max 400 single-responsibility)"),
        });
    }

    scan_rust_private_key_blocks(rel_slash, content, out);

    let check_dyn = is_hot_path_no_dyn(rel_slash);
    let check_arch = is_arch_neutral_src(rel_slash);
    let mut in_block_comment = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let lineno = idx + 1;
        let code = strip_comments_and_strings(raw_line, &mut in_block_comment);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_src && trimmed.starts_with("#[cfg(test)]") {
            out.push(HygieneViolation {
                rule: HygieneRule::InlineTestsInSrc,
                path: PathBuf::from(rel_slash),
                line: Some(lineno),
                detail: "inline #[cfg(test)] in src/ (move unit tests into crate tests/)".into(),
            });
        }
        if check_dyn && contains_rust_keyword_token(trimmed, "dyn") {
            out.push(HygieneViolation {
                rule: HygieneRule::DynDispatchHotPath,
                path: PathBuf::from(rel_slash),
                line: Some(lineno),
                detail: "forbidden `dyn` dispatch in hot-path kernel/driver/gfx/ui src/".into(),
            });
        }
        if check_arch && trimmed.contains("target_arch") {
            out.push(HygieneViolation {
                rule: HygieneRule::TargetArchLeak,
                path: PathBuf::from(rel_slash),
                line: Some(lineno),
                detail: "`target_arch` leaked into arch-neutral crate src/".into(),
            });
        }
    }
}
