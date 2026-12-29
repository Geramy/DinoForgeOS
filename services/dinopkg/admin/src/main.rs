use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::Parser;
use dinopkg_admin::{
    ActiveTab, App, HubDb, RawTerminal, TermSize, render_frame, sanitize_terminal_text,
};

#[derive(Debug, Parser)]
#[command(
    name = "dinopkg-admin",
    version,
    about = "SSH-native retro ANSI TUI Admin Console for dinopkg-hub"
)]
struct Cli {
    /// Path to dinopkg-hub SQLite WAL database
    #[arg(long, default_value = "/var/lib/dinopkg-hub/hub.db")]
    db: PathBuf,

    /// Directory containing ONLY Tier-3 Issuing CA files (dinoforge-tier3-pkg-ca.{crt,key})
    #[arg(long, env = "DINOPKG_HUB_PKI_DIR", default_value = "/etc/dinopkg-hub/pki")]
    pki_dir: PathBuf,

    /// SSH key fingerprint recorded as actor in admin_audit_log
    #[arg(long, default_value = "")]
    audit_fp: String,

    /// Render a single ANSI frame to stdout without entering raw TTY mode
    #[arg(long)]
    smoke_render: bool,

    /// Initial tab (1..=6) for --smoke-render or startup
    #[arg(long, default_value_t = 1)]
    tab: u8,

    /// Terminal columns override (used with --smoke-render)
    #[arg(long, default_value_t = 120)]
    cols: u16,

    /// Terminal rows override (used with --smoke-render)
    #[arg(long, default_value_t = 36)]
    rows: u16,
}

fn main() {
    if let Err(err) = run() {
        let _ = writeln!(io::stderr(), "dinopkg-admin error: {err}");
        std::process::exit(1);
    }
}

fn run() -> dinopkg_admin::Result<()> {
    let cli = Cli::parse();
    let audit_fp = resolve_audit_fingerprint(&cli.audit_fp);

    let db = HubDb::open(&cli.db)?;
    let mut app = App::load_with_pki(&db, cli.db.clone(), audit_fp, cli.pki_dir)?;
    app.tab = match cli.tab {
        2 => ActiveTab::Packages,
        3 => ActiveTab::Signers,
        4 => ActiveTab::Submissions,
        5 => ActiveTab::Merkle,
        6 => ActiveTab::Audit,
        _ => ActiveTab::Dashboard,
    };

    if cli.smoke_render {
        let frame = render_frame(
            &app,
            TermSize {
                cols: cli.cols.max(76),
                rows: cli.rows.max(22),
            },
        );
        let mut stdout = io::stdout().lock();
        stdout.write_all(frame.as_bytes())?;
        stdout.write_all(b"\x1b[0m\n")?;
        stdout.flush()?;
        return Ok(());
    }

    let mut term = RawTerminal::enter()?;
    let mut size = term.size();
    let mut pending_bytes = Vec::with_capacity(64);
    let mut last_refresh = Instant::now();
    let mut dirty = true;

    while !app.should_quit {
        if term.take_resize_flag() {
            let new_size = term.size();
            if new_size != size {
                size = new_size;
                dirty = true;
            }
        }

        if dirty {
            let frame = render_frame(&app, size);
            term.write_raw(&frame)?;
            dirty = false;
        }

        if let Some(key) = term.read_key(&mut pending_bytes)? {
            if let Err(err) = app.handle_key(key, &db) {
                app.status_banner = format!("ERROR: {err}");
            }
            dirty = true;
            last_refresh = Instant::now();
        } else if last_refresh.elapsed() >= Duration::from_secs(5) {
            // Periodic live WAL refresh when idle without disrupting modals/search.
            if app.modal.is_none() && !app.search_active {
                let _ = app.refresh(&db);
                dirty = true;
            }
            last_refresh = Instant::now();
        }
    }

    term.leave();
    Ok(())
}

fn resolve_audit_fingerprint(cli_fp: &str) -> String {
    let trimmed = sanitize_terminal_text(cli_fp.trim());
    if !trimmed.is_empty() {
        return trimmed;
    }
    if let Ok(env_fp) = std::env::var("DINOADMIN_KEY_FP") {
        let clean = sanitize_terminal_text(env_fp.trim());
        if !clean.is_empty() {
            return clean;
        }
    }
    if let Ok(auth_info_path) = std::env::var("SSH_AUTH_INFO_0")
        && let Ok(contents) = std::fs::read_to_string(auth_info_path)
    {
        for line in contents.lines() {
            let clean = sanitize_terminal_text(line.trim());
            if !clean.is_empty() {
                let digest = blake3::hash(clean.as_bytes());
                return format!("BLAKE3:{}", &hex::encode(digest.as_bytes())[..16]);
            }
        }
    }
    if std::env::var_os("SSH_CONNECTION").is_some() {
        "ssh-unattributed".to_owned()
    } else {
        "local-tty".to_owned()
    }
}
