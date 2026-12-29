use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use serde::{Deserialize, Serialize};

use crate::consent::{atomic_write_bytes, now_ns};
use crate::error::{ClientError, IoContextExt, Result, ensure_dir_tree};
use crate::store::{PackageStore, hardlink_tree_into};

/// Metadata stored in `<root>/store/envs/<env_name>/env.manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvManifest {
    pub name: String,
    pub packages: Vec<String>,
    pub store_ids: Vec<String>,
    pub linked_files: usize,
    pub bytes_copied: u64,
    pub created_at_ns: u64,
}

/// Manages zero-copy isolated per-project development environments (`dino env`).
#[derive(Debug, Clone)]
pub struct EnvManager {
    root: PathBuf,
    envs_dir: PathBuf,
}

impl EnvManager {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            envs_dir: root.join("store").join("envs"),
        }
    }

    pub fn env_dir(&self, name: &str) -> Result<PathBuf> {
        validate_env_name(name)?;
        Ok(self.envs_dir.join(name))
    }

    /// Materializes an isolated dev environment using zero-copy hardlinks from immutable
    /// `/store/packages/<blake3>-<name>-<ver>/files/`.
    pub fn create(&self, name: &str, package_names: &[String]) -> Result<EnvManifest> {
        validate_env_name(name)?;
        if package_names.is_empty() {
            return Err(ClientError::InvalidArg(
                "dino env create requires at least one package".to_owned(),
            ));
        }

        let store = PackageStore::new(&self.root);
        let cur_gen = store.current_generation()?;

        let mut store_ids = Vec::with_capacity(package_names.len());
        let mut resolved_pkgs = Vec::with_capacity(package_names.len());
        for req in package_names {
            let rec = cur_gen.packages.get(req).ok_or_else(|| {
                ClientError::NotFound(format!("installed package '{req}' in active generation"))
            })?;
            store_ids.push(rec.store_id.clone());
            resolved_pkgs.push(rec.name.clone());
        }

        ensure_dir_tree(&self.envs_dir)?;
        let env_path = self.envs_dir.join(name);
        let staging = self
            .envs_dir
            .join(format!(".staging-{name}-{}", std::process::id()));
        if staging.exists() {
            fs::remove_dir_all(&staging)
                .io_ctx(|| format!("remove_dir_all '{}'", staging.display()))?;
        }
        ensure_dir_tree(&staging)?;

        let mut linked_files = 0usize;
        for sid in &store_ids {
            let files_dir = store.packages_dir().join(sid).join("files");
            if files_dir.is_dir() {
                linked_files += hardlink_tree_into(&files_dir, &staging)?;
            }
        }

        let manifest = EnvManifest {
            name: name.to_owned(),
            packages: resolved_pkgs,
            store_ids,
            linked_files,
            bytes_copied: 0,
            created_at_ns: now_ns(),
        };
        atomic_write_bytes(
            &staging.join("env.manifest.json"),
            &serde_json::to_vec_pretty(&manifest)?,
        )?;

        if env_path.exists() {
            fs::remove_dir_all(&env_path)
                .io_ctx(|| format!("remove_dir_all '{}'", env_path.display()))?;
        }
        fs::rename(&staging, &env_path).io_ctx(|| {
            format!("rename '{}' -> '{}'", staging.display(), env_path.display())
        })?;
        Ok(manifest)
    }

    /// Loads an existing environment manifest.
    pub fn load(&self, name: &str) -> Result<EnvManifest> {
        let dir = self.env_dir(name)?;
        let path = dir.join("env.manifest.json");
        if !path.is_file() {
            return Err(ClientError::NotFound(format!("dino env '{name}'")));
        }
        let raw = fs::read(&path).io_ctx(|| format!("read '{}'", path.display()))?;
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Lists all active dev environments sorted by name.
    pub fn list(&self) -> Result<Vec<EnvManifest>> {
        if !self.envs_dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut envs: Vec<EnvManifest> = Vec::new();
        for entry in
            fs::read_dir(&self.envs_dir).io_ctx(|| format!("read_dir '{}'", self.envs_dir.display()))?
        {
            let entry = entry.io_ctx(|| format!("read_dir entry in '{}'", self.envs_dir.display()))?;
            let path = entry.path();
            if path.is_dir()
                && !entry
                    .file_name()
                    .to_str()
                    .is_some_and(|s| s.starts_with('.'))
            {
                let mpath = path.join("env.manifest.json");
                if mpath.is_file() {
                    let raw = fs::read(&mpath).io_ctx(|| format!("read '{}'", mpath.display()))?;
                    let parsed: EnvManifest = serde_json::from_slice(&raw)?;
                    envs.push(parsed);
                }
            }
        }
        envs.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(envs)
    }

    /// Returns shell environment export lines (`PATH`, `LD_LIBRARY_PATH`, `DINO_ENV`, `DINO_ENV_ROOT`).
    pub fn export_shell(&self, name: &str) -> Result<String> {
        let _ = self.load(name)?;
        let dir = self.env_dir(name)?;
        let bin_dir = dir.join("bin");
        let lib_dir = dir.join("lib");
        Ok(format!(
            "export DINO_ENV=\"{name}\"\nexport DINO_ENV_ROOT=\"{}\"\nexport PATH=\"{}:$PATH\"\nexport LD_LIBRARY_PATH=\"{}:${{LD_LIBRARY_PATH:-}}\"\n",
            dir.display(),
            bin_dir.display(),
            lib_dir.display()
        ))
    }

    /// Runs a command isolated inside `name` with `PATH`, `LD_LIBRARY_PATH`, and `DINO_ENV`.
    pub fn run(&self, name: &str, program: &str, args: &[String]) -> Result<ExitStatus> {
        let _ = self.load(name)?;
        let dir = self.env_dir(name)?;
        let bin_dir = dir.join("bin");
        let lib_dir = dir.join("lib");

        let cur_path = std::env::var("PATH").unwrap_or_default();
        let new_path = if cur_path.is_empty() {
            bin_dir.display().to_string()
        } else {
            format!("{}:{cur_path}", bin_dir.display())
        };

        let cur_ld = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
        let new_ld = if cur_ld.is_empty() {
            lib_dir.display().to_string()
        } else {
            format!("{}:{cur_ld}", lib_dir.display())
        };

        let status = Command::new(program)
            .args(args)
            .env("DINO_ENV", name)
            .env("DINO_ENV_ROOT", &dir)
            .env("PATH", new_path)
            .env("LD_LIBRARY_PATH", new_ld)
            .status()
            .io_ctx(|| format!("run '{program}' in dino env '{name}'"))?;
        Ok(status)
    }

    /// Removes environments whose referenced store packages no longer exist, or removes `target` if specified.
    pub fn remove(&self, name: &str) -> Result<()> {
        let dir = self.env_dir(name)?;
        if !dir.exists() {
            return Err(ClientError::NotFound(format!("dino env '{name}'")));
        }
        fs::remove_dir_all(&dir).io_ctx(|| format!("remove_dir_all '{}'", dir.display()))?;
        Ok(())
    }

    /// Garbage-collects stale/dangling dev environments whose store IDs are all missing from `/store/packages/`.
    pub fn gc(&self) -> Result<Vec<String>> {
        if !self.envs_dir.is_dir() {
            return Ok(Vec::new());
        }
        let store = PackageStore::new(&self.root);
        let mut removed = Vec::new();
        for env in self.list()? {
            let all_present = env
                .store_ids
                .iter()
                .all(|sid| store.packages_dir().join(sid).is_dir());
            if !all_present {
                let dir = self.envs_dir.join(&env.name);
                if dir.exists() {
                    fs::remove_dir_all(&dir)
                        .io_ctx(|| format!("remove_dir_all '{}'", dir.display()))?;
                    removed.push(env.name);
                }
            }
        }
        Ok(removed)
    }

    /// Returns all `/store/packages/<store_id>` pinned by existing dev environments.
    pub fn pinned_store_ids(&self) -> Result<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        for env in self.list()? {
            for sid in env.store_ids {
                out.insert(sid);
            }
        }
        Ok(out)
    }
}

fn validate_env_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ClientError::InvalidArg(format!(
            "invalid environment name '{name}'"
        )));
    }
    Ok(())
}
