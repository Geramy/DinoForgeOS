mod ops;
pub mod types;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use dinopkg_core::{DpkArchive, PackageSignatureEnvelope};

pub(crate) use ops::hardlink_tree_into;
use ops::{
    collect_reverse_dependents, flip_current_pointer, materialize_store_entry,
    validate_dependencies_for_install, write_generation_and_flip,
};
pub use types::{
    GcReport, GenerationManifest, GenerationSwitchReport, InstallReport, StoreEntryRecord,
    store_dir_name,
};

use crate::consent::now_ns;
use crate::env::EnvManager;
use crate::error::{ClientError, IoContextExt, Result, ensure_dir_tree};

/// Content-addressed immutable `/store/` + atomic generation manager.
#[derive(Debug, Clone)]
pub struct PackageStore {
    pub(super) root: PathBuf,
    pub(super) packages_dir: PathBuf,
    pub(super) generations_dir: PathBuf,
    pub(super) current_link: PathBuf,
    pub(super) current_gen_file: PathBuf,
}

impl PackageStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let store_dir = root.join("store");
        Self {
            packages_dir: store_dir.join("packages"),
            generations_dir: store_dir.join("generations"),
            current_link: store_dir.join("current"),
            current_gen_file: store_dir.join("current.gen"),
            root,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn packages_dir(&self) -> &Path {
        &self.packages_dir
    }

    pub fn generations_dir(&self) -> &Path {
        &self.generations_dir
    }

    pub fn current_link(&self) -> &Path {
        &self.current_link
    }

    /// Initializes the `/store/` directory layout if absent.
    pub fn ensure_layout(&self) -> Result<()> {
        let _ = ensure_dir_tree(&self.root.join("tmp"));
        ensure_dir_tree(&self.packages_dir)?;
        ensure_dir_tree(&self.generations_dir)?;
        Ok(())
    }

    /// Returns the currently active generation number, or `None` if no generation exists yet.
    pub fn current_generation_id(&self) -> Result<Option<u64>> {
        if self.current_gen_file.is_file() {
            let txt = fs::read_to_string(&self.current_gen_file)
                .io_ctx(|| format!("read '{}'", self.current_gen_file.display()))?;
            if let Ok(g) = txt.trim().parse::<u64>() {
                return Ok(Some(g));
            }
        }
        if let Ok(target) = fs::read_link(&self.current_link)
            && let Some(name) = target.file_name().and_then(|s| s.to_str())
            && let Some(num) = name.strip_prefix("gen-")
            && let Ok(g) = num.parse::<u64>()
        {
            return Ok(Some(g));
        }
        if self.current_link.is_file()
            && let Ok(txt) = fs::read_to_string(&self.current_link)
            && let Some(name) = Path::new(txt.trim()).file_name().and_then(|s| s.to_str())
            && let Some(num) = name.strip_prefix("gen-")
            && let Ok(g) = num.parse::<u64>()
        {
            return Ok(Some(g));
        }
        Ok(None)
    }

    /// Loads a specific generation manifest.
    pub fn load_generation(&self, gen_id: u64) -> Result<GenerationManifest> {
        let path = self
            .generations_dir
            .join(format!("gen-{gen_id}"))
            .join("manifest.json");
        if !path.is_file() {
            return Err(ClientError::NotFound(format!("generation gen-{gen_id}")));
        }
        let raw = fs::read_to_string(&path).io_ctx(|| format!("read '{}'", path.display()))?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// Returns the currently active generation manifest, or an empty generation `0` in-memory.
    pub fn current_generation(&self) -> Result<GenerationManifest> {
        match self.current_generation_id()? {
            Some(g) => self.load_generation(g),
            None => Ok(GenerationManifest {
                generation: 0,
                created_at_ns: 0,
                reason: "empty".to_owned(),
                packages: BTreeMap::new(),
            }),
        }
    }

    /// Lists all generation IDs present on disk in ascending order.
    pub fn list_generations(&self) -> Result<Vec<u64>> {
        if !self.generations_dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut gens = Vec::new();
        for entry in fs::read_dir(&self.generations_dir)
            .io_ctx(|| format!("read_dir '{}'", self.generations_dir.display()))?
        {
            let entry = entry
                .io_ctx(|| format!("read_dir entry in '{}'", self.generations_dir.display()))?;
            if let Some(name) = entry.file_name().to_str()
                && let Some(num) = name.strip_prefix("gen-")
                && let Ok(g) = num.parse::<u64>()
            {
                gens.push(g);
            }
        }
        gens.sort_unstable();
        Ok(gens)
    }

    /// Reads the raw `.dpk` bytes stored for an installed package (used as base for delta updates).
    pub fn read_installed_dpk(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let cur = self.current_generation()?;
        let Some(rec) = cur.packages.get(name) else {
            return Ok(None);
        };
        let dpk_path = self.packages_dir.join(&rec.store_id).join("archive.dpk");
        if dpk_path.is_file() {
            Ok(Some(
                fs::read(&dpk_path).io_ctx(|| format!("read '{}'", dpk_path.display()))?,
            ))
        } else {
            Ok(None)
        }
    }

    /// Installs a verified [`DpkArchive`] into immutable `/store/packages/<blake3>-<name>-<ver>/`,
    /// runs install-time `.loom` shader specialization, and atomically advances `/store/current`.
    pub fn install_verified(
        &self,
        archive: &DpkArchive,
        raw_dpk_bytes: Option<&[u8]>,
        envelope: Option<&PackageSignatureEnvelope>,
        isa_override: Option<&str>,
    ) -> Result<InstallReport> {
        archive.verify()?;
        self.ensure_layout()?;

        let mut current = self.current_generation()?;
        validate_dependencies_for_install(&archive.manifest, &current)?;

        let mat = materialize_store_entry(self, archive, raw_dpk_bytes, envelope, isa_override)?;
        let _ = mat.envelope_present;
        current
            .packages
            .insert(archive.manifest.name.clone(), mat.record);

        let next_gen = self.next_generation_id()?;
        let new_gen = GenerationManifest {
            generation: next_gen,
            created_at_ns: now_ns(),
            reason: format!(
                "install {} {}",
                archive.manifest.name, archive.manifest.version
            ),
            packages: current.packages,
        };
        write_generation_and_flip(self, &new_gen)?;

        Ok(InstallReport {
            store_id: mat.store_id,
            store_path: mat.store_path,
            generation: next_gen,
            reused_existing_store: mat.reused_existing_store,
            loom_cache: mat.loom_cache,
        })
    }

    /// Removes `name` from a new generation. Refuses if reverse dependencies exist unless `cascade == true`.
    pub fn remove(&self, name: &str, cascade: bool) -> Result<GenerationSwitchReport> {
        let start = Instant::now();
        let mut current = self.current_generation()?;
        if !current.packages.contains_key(name) {
            return Err(ClientError::NotFound(name.to_owned()));
        }

        let to_remove = collect_reverse_dependents(name, &current.packages);
        if to_remove.len() > 1 && !cascade {
            let mut dependents: Vec<String> = to_remove
                .into_iter()
                .filter(|p| p != name)
                .collect();
            dependents.sort();
            return Err(ClientError::DependencyConflict {
                package: name.to_owned(),
                dependents,
            });
        }

        let from_gen = current.generation;
        for pkg in &to_remove {
            current.packages.remove(pkg);
        }

        let next_gen = self.next_generation_id()?;
        let new_gen = GenerationManifest {
            generation: next_gen,
            created_at_ns: now_ns(),
            reason: if cascade {
                format!("remove {name} --cascade")
            } else {
                format!("remove {name}")
            },
            packages: current.packages,
        };
        write_generation_and_flip(self, &new_gen)?;

        Ok(GenerationSwitchReport {
            from_generation: from_gen,
            to_generation: next_gen,
            elapsed_us: start.elapsed().as_micros(),
        })
    }

    /// Atomically rolls back `/store/current` to `target_gen` (or the immediately previous generation).
    /// Zero file copies — flips `/store/current` symlink via atomic `rename(2)` in `<100ms` (typically `<1ms`).
    pub fn rollback(&self, target_gen: Option<u64>) -> Result<GenerationSwitchReport> {
        let start = Instant::now();
        let from_gen = self
            .current_generation_id()?
            .ok_or_else(|| ClientError::Store("no active generation to roll back from".to_owned()))?;

        let gens = self.list_generations()?;
        let to_gen = match target_gen {
            Some(g) => {
                if !gens.contains(&g) {
                    return Err(ClientError::NotFound(format!("generation gen-{g}")));
                }
                g
            }
            None => gens
                .iter()
                .copied()
                .rev()
                .find(|&g| g < from_gen)
                .ok_or_else(|| {
                    ClientError::Store(format!(
                        "no prior generation available before gen-{from_gen}"
                    ))
                })?,
        };

        let _ = self.load_generation(to_gen)?;
        flip_current_pointer(self, to_gen)?;

        Ok(GenerationSwitchReport {
            from_generation: from_gen,
            to_generation: to_gen,
            elapsed_us: start.elapsed().as_micros(),
        })
    }

    /// Reclaims old generations (keeping active + `keep_last_generations` most recent) and deletes
    /// all unreferenced `/store/packages/*` directories (zero orphans, preserving active `dino env` pins).
    pub fn gc(&self, keep_last_generations: usize) -> Result<GcReport> {
        self.ensure_layout()?;
        let current_gen = self.current_generation_id()?;
        let gens = self.list_generations()?;

        let mut keep_gens = BTreeSet::new();
        if let Some(cur) = current_gen {
            keep_gens.insert(cur);
        }
        for &g in gens.iter().rev().take(keep_last_generations) {
            keep_gens.insert(g);
        }

        let mut removed_generations = Vec::new();
        for g in &gens {
            if !keep_gens.contains(g) {
                let dir = self.generations_dir.join(format!("gen-{g}"));
                if dir.exists() {
                    fs::remove_dir_all(&dir)
                        .io_ctx(|| format!("remove_dir_all '{}'", dir.display()))?;
                    removed_generations.push(*g);
                }
            }
        }

        let mut live_store_ids = BTreeSet::new();
        for g in &keep_gens {
            if let Ok(gm) = self.load_generation(*g) {
                for rec in gm.packages.values() {
                    live_store_ids.insert(rec.store_id.clone());
                }
            }
        }

        let env_mgr = EnvManager::new(&self.root);
        for sid in env_mgr.pinned_store_ids()? {
            live_store_ids.insert(sid);
        }

        let mut removed_store_ids = Vec::new();
        if self.packages_dir.is_dir() {
            for entry in fs::read_dir(&self.packages_dir)
                .io_ctx(|| format!("read_dir '{}'", self.packages_dir.display()))?
            {
                let entry =
                    entry.io_ctx(|| format!("read_dir entry in '{}'", self.packages_dir.display()))?;
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if name.starts_with('.') {
                    let _ = fs::remove_dir_all(entry.path());
                    continue;
                }
                if !live_store_ids.contains(&name) && entry.path().is_dir() {
                    let p = entry.path();
                    fs::remove_dir_all(&p).io_ctx(|| format!("remove_dir_all '{}'", p.display()))?;
                    removed_store_ids.push(name);
                }
            }
        }
        removed_store_ids.sort();

        Ok(GcReport {
            removed_generations,
            removed_store_ids,
            retained_store_ids: live_store_ids.len(),
        })
    }

    fn next_generation_id(&self) -> Result<u64> {
        let max_on_disk = self.list_generations()?.into_iter().max().unwrap_or(0);
        let cur = self.current_generation_id()?.unwrap_or(0);
        Ok(max_on_disk.max(cur) + 1)
    }
}
