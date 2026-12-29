use anyhow::{Result, bail};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::hygiene_rust::audit_rust_file;

const USERS_PATH_PREFIX: &str = concat!("/", "Users", "/");
pub(crate) const PRIVATE_KEY_MARKER: &str = concat!("PRIVATE ", "KEY-----");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HygieneRule {
    LibRsTooLong,
    InlineTestsInSrc,
    DynDispatchHotPath,
    TargetArchLeak,
    PersonalUsersPath,
    PrivateKeyMaterial,
    FileTooLarge,
}

impl HygieneRule {
    pub const fn code(self) -> &'static str {
        match self {
            Self::LibRsTooLong => "lib-rs-max-80",
            Self::InlineTestsInSrc => "no-inline-tests-in-src",
            Self::DynDispatchHotPath => "zero-dyn-hot-path",
            Self::TargetArchLeak => "zero-target-arch-leak",
            Self::PersonalUsersPath => "no-personal-home-path",
            Self::PrivateKeyMaterial => "no-private-key",
            Self::FileTooLarge => "src-max-400-lines",
        }
    }

    pub const fn is_hard_rule(self) -> bool {
        !matches!(self, Self::FileTooLarge)
    }
}

impl fmt::Display for HygieneRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HygieneViolation {
    pub rule: HygieneRule,
    pub path: PathBuf,
    pub line: Option<usize>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HygieneOptions {
    pub enforce_size_limit: bool,
    pub summary_only: bool,
}

impl Default for HygieneOptions {
    fn default() -> Self {
        Self {
            enforce_size_limit: true,
            summary_only: false,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct HygieneReport {
    pub files_scanned: usize,
    pub violations: Vec<HygieneViolation>,
}

impl HygieneReport {
    pub fn hard_violation_count(&self) -> usize {
        self.violations.iter().filter(|v| v.rule.is_hard_rule()).count()
    }

    pub fn size_violation_count(&self) -> usize {
        self.violations.iter().filter(|v| !v.rule.is_hard_rule()).count()
    }

    pub fn counts_by_rule(&self) -> BTreeMap<HygieneRule, usize> {
        let mut map = BTreeMap::new();
        for v in &self.violations {
            *map.entry(v.rule).or_insert(0) += 1;
        }
        map
    }
}

fn should_skip_dir(rel_slash: &str, dir_name: &str) -> bool {
    if matches!(
        dir_name,
        "target" | ".git" | ".cargo" | "node_modules" | "sysroot" | "vendor" | "third_party" | ".venv"
    ) {
        return true;
    }
    rel_slash == "runtime/sdk"
        || rel_slash.starts_with("runtime/sdk/")
        || rel_slash == "ports"
        || rel_slash.starts_with("ports/")
        || rel_slash == "dinoforge/ports"
        || rel_slash.starts_with("dinoforge/ports/")
}

fn is_checked_text_ext(ext: &str) -> bool {
    matches!(
        ext,
        "rs" | "toml" | "yml" | "yaml" | "sh" | "c" | "cpp" | "cc" | "h" | "hpp" | "py" | "json" | "ld" | "crt" | "pem"
    )
}

fn collect_files(repo_root: &Path, dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|d| d.path())).collect();
    paths.sort();

    for p in paths {
        let rel = p.strip_prefix(repo_root).unwrap_or(&p);
        let rel_slash = rel.to_string_lossy().replace('\\', "/");
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !should_skip_dir(&rel_slash, name) {
                collect_files(repo_root, &p, files)?;
            }
        } else if p.is_file() {
            files.push(p);
        }
    }
    Ok(())
}

pub fn audit_hygiene(repo_root: &Path, _opts: HygieneOptions) -> Result<HygieneReport> {
    let roots = [
        "dinoforge", "forge", "runtime", "user", "services/dinopkg", "xtask", "config", ".github",
    ];
    let mut files = Vec::new();
    for root in roots {
        let full = repo_root.join(root);
        if full.is_dir() {
            collect_files(repo_root, &full, &mut files)?;
        }
    }

    let mut report = HygieneReport::default();
    for path in files {
        let rel = path.strip_prefix(repo_root).unwrap_or(&path);
        let rel_slash = rel.to_string_lossy().replace('\\', "/");
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");

        if matches!(ext, "key" | "p12" | "pfx") {
            report.files_scanned += 1;
            report.violations.push(HygieneViolation {
                rule: HygieneRule::PrivateKeyMaterial,
                path: PathBuf::from(&rel_slash),
                line: None,
                detail: "disallowed private key / PKCS12 artifact committed in repo".into(),
            });
            continue;
        }
        if !is_checked_text_ext(ext) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        report.files_scanned += 1;

        for (idx, line) in content.lines().enumerate() {
            if line.contains(USERS_PATH_PREFIX) {
                report.violations.push(HygieneViolation {
                    rule: HygieneRule::PersonalUsersPath,
                    path: PathBuf::from(&rel_slash),
                    line: Some(idx + 1),
                    detail: "hardcoded personal home path in source/config".into(),
                });
            }
            if ext != "rs" && line.contains(PRIVATE_KEY_MARKER) {
                report.violations.push(HygieneViolation {
                    rule: HygieneRule::PrivateKeyMaterial,
                    path: PathBuf::from(&rel_slash),
                    line: Some(idx + 1),
                    detail: "private key PEM block detected in config/cert".into(),
                });
            }
        }

        if ext == "rs" {
            audit_rust_file(&rel_slash, &content, &mut report.violations);
        }
    }

    Ok(report)
}

pub fn run_hygiene_cli(repo_root: &Path, strict: bool, summary: bool) -> Result<()> {
    let opts = HygieneOptions {
        enforce_size_limit: true,
        summary_only: summary && !strict,
    };
    let report = audit_hygiene(repo_root, opts)?;

    println!(
        "[hygiene] Scanned {} file(s); hard_violations={}, size_violations={}",
        report.files_scanned,
        report.hard_violation_count(),
        report.size_violation_count()
    );
    if !summary {
        for v in &report.violations {
            let loc = v.line.map(|l| format!(":{l}")).unwrap_or_default();
            println!("[hygiene][{}] {}{loc}: {}", v.rule.code(), v.path.display(), v.detail);
        }
    }
    let counts = report.counts_by_rule();
    if !counts.is_empty() {
        println!("[hygiene] Breakdown by rule:");
        for (rule, count) in counts {
            println!("  - {:24} : {}", rule.code(), count);
        }
    }

    let should_fail = if strict {
        !report.violations.is_empty()
    } else if summary {
        report.hard_violation_count() > 0
    } else {
        !report.violations.is_empty()
    };
    if should_fail {
        bail!(
            "hygiene audit failed ({} total violations: {} hard, {} >400L)",
            report.violations.len(),
            report.hard_violation_count(),
            report.size_violation_count()
        );
    }
    Ok(())
}
