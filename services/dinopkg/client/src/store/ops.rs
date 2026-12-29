use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

use dinopkg_core::{DpkArchive, PackageManifest, PackageSignatureEnvelope};

use super::PackageStore;
use super::types::{GenerationManifest, MaterializedEntry, StoreEntryRecord, store_dir_name};
use crate::consent::{atomic_write_bytes, now_ns};
use crate::error::{ClientError, IoContextExt, Result, ensure_dir_tree};
use crate::loom_specialize::{detect_target_isa, specialize_archive_shaders};

pub(super) fn materialize_store_entry(
    store: &PackageStore,
    archive: &DpkArchive,
    raw_dpk_bytes: Option<&[u8]>,
    envelope: Option<&PackageSignatureEnvelope>,
    isa_override: Option<&str>,
) -> Result<MaterializedEntry> {
    let store_id = store_dir_name(
        &archive.archive_blake3,
        &archive.manifest.name,
        &archive.manifest.version,
    );
    let final_pkg_dir = store.packages_dir.join(&store_id);
    let target_isa = detect_target_isa(&store.root, isa_override);
    let loomc_path = store.root.join("bin/loomc");

    if final_pkg_dir.is_dir() {
        let cache_index = final_pkg_dir.join("loom-cache").join("index.json");
        let report = if cache_index.is_file() {
            let raw = fs::read(&cache_index)
                .io_ctx(|| format!("read '{}'", cache_index.display()))?;
            serde_json::from_slice(&raw)?
        } else {
            specialize_archive_shaders(archive, &final_pkg_dir, &target_isa, Some(&loomc_path))?
        };
        let entry_path = final_pkg_dir.join("store_entry.json");
        let entry_raw =
            fs::read(&entry_path).io_ctx(|| format!("read '{}'", entry_path.display()))?;
        let entry_rec: StoreEntryRecord = serde_json::from_slice(&entry_raw)?;
        return Ok(MaterializedEntry::from_existing(
            store_id,
            final_pkg_dir,
            report,
            entry_rec,
            envelope,
        ));
    }

    let staging_dir = store
        .packages_dir
        .join(format!(".staging-{store_id}-{}", std::process::id()));
    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir)
            .io_ctx(|| format!("remove_dir_all '{}'", staging_dir.display()))?;
    }
    ensure_dir_tree(&staging_dir)?;
    let files_dir = staging_dir.join("files");
    ensure_dir_tree(&files_dir)?;
    archive.unpack_to_dir(&files_dir)?;

    let toml_text = archive.manifest.to_toml_string()?;
    let pkg_toml_path = staging_dir.join("Package.toml");
    fs::write(&pkg_toml_path, toml_text.as_bytes())
        .io_ctx(|| format!("write '{}'", pkg_toml_path.display()))?;
    if let Some(env) = envelope {
        let env_path = staging_dir.join("envelope.json");
        fs::write(&env_path, serde_json::to_vec_pretty(env)?)
            .io_ctx(|| format!("write '{}'", env_path.display()))?;
    }
    let dpk_out_path = staging_dir.join("archive.dpk");
    if let Some(dpk) = raw_dpk_bytes {
        fs::write(&dpk_out_path, dpk).io_ctx(|| format!("write '{}'", dpk_out_path.display()))?;
    } else {
        fs::write(&dpk_out_path, archive.to_dpk_bytes()?)
            .io_ctx(|| format!("write '{}'", dpk_out_path.display()))?;
    }

    let loom_report = specialize_archive_shaders(
        archive,
        &staging_dir,
        &target_isa,
        Some(&loomc_path),
    )?;

    let dpk_b3 = raw_dpk_bytes
        .map(|b| hex::encode(blake3::hash(b).as_bytes()))
        .unwrap_or_else(|| hex::encode(archive.archive_blake3));

    let deps_map: BTreeMap<String, String> = archive
        .manifest
        .dependencies
        .iter()
        .map(|(k, v)| (k.clone(), v.to_string()))
        .collect();

    let entry_rec = StoreEntryRecord {
        store_id: store_id.clone(),
        name: archive.manifest.name.clone(),
        version: archive.manifest.version.clone(),
        arch: archive.manifest.arch,
        publisher_id: archive.manifest.publisher_id.clone(),
        manifest_blake3: hex::encode(archive.manifest_blake3),
        archive_blake3: hex::encode(archive.archive_blake3),
        dpk_blake3: dpk_b3,
        dependencies: deps_map,
        provides: archive.manifest.provides.clone(),
        installed_at_ns: now_ns(),
        loom_target_isa: Some(target_isa),
    };
    let rec_path = staging_dir.join("store_entry.json");
    fs::write(&rec_path, serde_json::to_vec_pretty(&entry_rec)?)
        .io_ctx(|| format!("write '{}'", rec_path.display()))?;

    if let Err(err) = fs::rename(&staging_dir, &final_pkg_dir) {
        if final_pkg_dir.is_dir() {
            let _ = fs::remove_dir_all(&staging_dir);
        } else {
            return Err(err).io_ctx(|| {
                format!(
                    "rename '{}' -> '{}'",
                    staging_dir.display(),
                    final_pkg_dir.display()
                )
            });
        }
    }

    let final_rec_path = final_pkg_dir.join("store_entry.json");
    let final_rec_raw = fs::read(&final_rec_path)
        .io_ctx(|| format!("read '{}'", final_rec_path.display()))?;
    let final_rec: StoreEntryRecord = serde_json::from_slice(&final_rec_raw)?;
    Ok(MaterializedEntry {
        store_id,
        store_path: final_pkg_dir,
        reused_existing_store: false,
        loom_cache: loom_report,
        record: final_rec,
        envelope_present: envelope.is_some(),
    })
}

pub(super) fn validate_dependencies_for_install(
    manifest: &PackageManifest,
    current: &GenerationManifest,
) -> Result<()> {
    for (dep, req) in &manifest.dependencies {
        if let Some(installed) = current.packages.get(dep)
            && req.matches(&installed.version)
        {
            continue;
        }
        let provided = current
            .packages
            .values()
            .any(|p| p.provides.iter().any(|pr| pr == dep) && req == &semver::VersionReq::STAR);
        if !provided {
            return Err(ClientError::MissingDependency {
                package: manifest.name.clone(),
                dependency: dep.clone(),
                constraint: req.to_string(),
            });
        }
    }
    Ok(())
}

pub(super) fn collect_reverse_dependents(
    root_pkg: &str,
    packages: &BTreeMap<String, StoreEntryRecord>,
) -> BTreeSet<String> {
    let mut removed = BTreeSet::new();
    let mut queue = VecDeque::new();
    removed.insert(root_pkg.to_owned());
    queue.push_back(root_pkg.to_owned());

    while let Some(target) = queue.pop_front() {
        for (pkg_name, rec) in packages {
            if !removed.contains(pkg_name) && rec.dependencies.contains_key(&target) {
                removed.insert(pkg_name.clone());
                queue.push_back(pkg_name.clone());
            }
        }
    }
    removed
}

pub(crate) fn hardlink_tree_into(src_dir: &Path, dst_dir: &Path) -> Result<usize> {
    let mut count = 0usize;
    ensure_dir_tree(dst_dir)?;
    for entry in fs::read_dir(src_dir).io_ctx(|| format!("read_dir '{}'", src_dir.display()))? {
        let entry = entry.io_ctx(|| format!("read_dir entry in '{}'", src_dir.display()))?;
        let src_path = entry.path();
        let dst_path = dst_dir.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)
            .io_ctx(|| format!("symlink_metadata '{}'", src_path.display()))?;
        if meta.file_type().is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&src_path)
                    .io_ctx(|| format!("read_link '{}'", src_path.display()))?;
                if dst_path.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&dst_path);
                }
                #[cfg(unix)]
                match std::os::unix::fs::symlink(&target, &dst_path) {
                    Ok(()) => {}
                    Err(e) if is_symlink_unsupported(&e) => {
                        fs::write(&dst_path, target.as_os_str().as_encoded_bytes())
                            .io_ctx(|| format!("write fallback symlink '{}'", dst_path.display()))?;
                    }
                    Err(e) => {
                        return Err(ClientError::Io {
                            context: format!(
                                "symlink '{}' -> '{}'",
                                dst_path.display(),
                                target.display()
                            ),
                            source: e,
                        });
                    }
                }
                #[cfg(not(unix))]
                fs::write(&dst_path, target.as_os_str().as_encoded_bytes())
                    .io_ctx(|| format!("write fallback symlink '{}'", dst_path.display()))?;
                count += 1;
            }
        } else if meta.is_dir() {
            count += hardlink_tree_into(&src_path, &dst_path)?;
        } else {
            if dst_path.symlink_metadata().is_ok() {
                fs::remove_file(&dst_path)
                    .io_ctx(|| format!("remove_file '{}'", dst_path.display()))?;
            }
            if fs::hard_link(&src_path, &dst_path).is_err() {
                #[cfg(unix)]
                match std::os::unix::fs::symlink(&src_path, &dst_path) {
                    Ok(()) => {}
                    Err(e) if is_symlink_unsupported(&e) => {
                        fs::copy(&src_path, &dst_path).io_ctx(|| {
                            format!("copy '{}' -> '{}'", src_path.display(), dst_path.display())
                        })?;
                    }
                    Err(e) => {
                        return Err(ClientError::Io {
                            context: format!(
                                "symlink '{}' -> '{}'",
                                dst_path.display(),
                                src_path.display()
                            ),
                            source: e,
                        });
                    }
                }
                #[cfg(not(unix))]
                fs::copy(&src_path, &dst_path).io_ctx(|| {
                    format!("copy '{}' -> '{}'", src_path.display(), dst_path.display())
                })?;
            }
            count += 1;
        }
    }
    Ok(count)
}

pub(super) fn write_generation_and_flip(
    store: &PackageStore,
    gen_manifest: &GenerationManifest,
) -> Result<()> {
    let gen_dir = store
        .generations_dir
        .join(format!("gen-{}", gen_manifest.generation));
    let staging = store.generations_dir.join(format!(
        ".staging-gen-{}-{}",
        gen_manifest.generation,
        std::process::id()
    ));
    if staging.exists() {
        fs::remove_dir_all(&staging)
            .io_ctx(|| format!("remove_dir_all '{}'", staging.display()))?;
    }
    ensure_dir_tree(&staging)?;

    for rec in gen_manifest.packages.values() {
        let pkg_files = store.packages_dir.join(&rec.store_id).join("files");
        if pkg_files.is_dir() {
            hardlink_tree_into(&pkg_files, &staging)?;
        }
    }

    atomic_write_bytes(
        &staging.join("manifest.json"),
        &serde_json::to_vec_pretty(gen_manifest)?,
    )?;

    if gen_dir.exists() {
        fs::remove_dir_all(&gen_dir)
            .io_ctx(|| format!("remove_dir_all '{}'", gen_dir.display()))?;
    }
    fs::rename(&staging, &gen_dir)
        .io_ctx(|| format!("rename '{}' -> '{}'", staging.display(), gen_dir.display()))?;
    flip_current_pointer(store, gen_manifest.generation)
}

fn is_symlink_unsupported(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::Unsupported || e.raw_os_error() == Some(38)
}

pub(super) fn flip_current_pointer(store: &PackageStore, gen_id: u64) -> Result<()> {
    let rel_target = format!("generations/gen-{gen_id}");
    let tmp_link = store
        .root
        .join("store")
        .join(format!(".current.tmp.{}.{}", std::process::id(), now_ns()));
    #[cfg(unix)]
    {
        match std::os::unix::fs::symlink(&rel_target, &tmp_link) {
            Ok(()) => {
                fs::rename(&tmp_link, &store.current_link).io_ctx(|| {
                    format!(
                        "rename '{}' -> '{}'",
                        tmp_link.display(),
                        store.current_link.display()
                    )
                })?;
            }
            Err(e) if is_symlink_unsupported(&e) => {
                atomic_write_bytes(&store.current_link, format!("{rel_target}\n").as_bytes())?;
            }
            Err(e) => {
                return Err(ClientError::Io {
                    context: format!("symlink '{}' -> '{rel_target}'", tmp_link.display()),
                    source: e,
                });
            }
        }
    }
    #[cfg(not(unix))]
    {
        atomic_write_bytes(&store.current_link, format!("{rel_target}\n").as_bytes())?;
    }
    atomic_write_bytes(&store.current_gen_file, format!("{gen_id}\n").as_bytes())?;
    Ok(())
}
