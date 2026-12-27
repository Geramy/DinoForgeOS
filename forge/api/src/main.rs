//! Subiquity-style headless JSON-RPC daemon for DinoForgeOS Installer UI (Flutter) & CLI.
//!
//! Reads newline-delimited JSON requests on stdin and writes JSON responses on stdout:
//! - `{"op":"probe"}` -> live hardware probe + generated `machine.toml`
//! - `{"op":"profiles"}` -> available reference machine profiles
//! - `{"op":"validate","toml":"..."}` -> validates a user-edited `machine.toml`
//! - `{"op":"build","profile":"qemu-x86_64"}` -> compiles & stages ESP + `/efi/reforge.efi`

use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Probe,
    Profiles,
    Validate { toml: String },
    Build { profile: String },
}

#[derive(Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or(Path::new("."))
        .to_path_buf()
}

fn handle(req: Request) -> Response {
    match req {
        Request::Probe => match forge_probe::probe_current_host() {
            Ok(manifest) => {
                let toml_text = toml::to_string_pretty(&manifest).unwrap_or_default();
                Response {
                    ok: true,
                    error: None,
                    data: Some(serde_json::json!({
                        "manifest": manifest,
                        "toml": toml_text,
                    })),
                }
            }
            Err(e) => Response {
                ok: false,
                error: Some(format!("{e:#}")),
                data: None,
            },
        },
        Request::Profiles => {
            let dir = forge_builder::resolve_kernel_root(&repo_root()).join("forge/profiles");
            let mut names = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for ent in rd.flatten() {
                    if let Some(stem) = ent.path().file_stem().and_then(|s| s.to_str())
                        && ent.path().extension().is_some_and(|e| e == "toml")
                    {
                        names.push(stem.to_string());
                    }
                }
            }
            names.sort();
            Response {
                ok: true,
                error: None,
                data: Some(serde_json::json!({ "profiles": names })),
            }
        }
        Request::Validate { toml: raw } => {
            match toml::from_str::<forge_manifest::MachineManifest>(&raw)
                .map_err(anyhow::Error::from)
                .and_then(|m| {
                    m.validate()?;
                    Ok(m)
                }) {
                Ok(m) => Response {
                    ok: true,
                    error: None,
                    data: Some(serde_json::json!({
                        "id": m.machine.id,
                        "arch": m.machine.arch.as_str(),
                        "cores": m.cpu.cores,
                        "page_size": m.cpu.page_size,
                    })),
                },
                Err(e) => Response {
                    ok: false,
                    error: Some(format!("{e:#}")),
                    data: None,
                },
            }
        }
        Request::Build { profile } => {
            let root = repo_root();
            let path = forge_builder::resolve_kernel_root(&root)
                .join("forge/profiles")
                .join(format!("{profile}.toml"));
            match forge_builder::build_profile(&root, &path) {
                Ok(art) => Response {
                    ok: true,
                    error: None,
                    data: Some(serde_json::json!({
                        "profile_id": art.profile_id,
                        "esp_dir": art.esp_dir.display().to_string(),
                        "efi_binary": art.efi_binary.display().to_string(),
                        "kernel_elf": art.kernel_elf.display().to_string(),
                    })),
                },
                Err(e) => Response {
                    ok: false,
                    error: Some(format!("{e:#}")),
                    data: None,
                },
            }
        }
    }
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Request>(trimmed) {
            Ok(req) => handle(req),
            Err(e) => Response {
                ok: false,
                error: Some(format!("invalid request JSON: {e}")),
                data: None,
            },
        };
        if let Ok(json_line) = serde_json::to_string(&resp) {
            let _ = writeln!(stdout, "{json_line}");
            let _ = stdout.flush();
        }
    }
}
