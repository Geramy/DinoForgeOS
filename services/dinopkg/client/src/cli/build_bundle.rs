use std::fs;
use std::path::{Path, PathBuf};

use dinopkg_core::{DpkArchive, DpkBuilder, PackageManifest};

use super::req_val;
use crate::error::{ClientError, IoContextExt, Result};

/// Packs a package directory containing `Package.toml` into a deterministic [`DpkArchive`].
pub fn build_dpk_from_dir(dir: &Path) -> Result<(DpkArchive, Vec<u8>)> {
    let pkg_toml = dir.join("Package.toml");
    let manifest_text =
        fs::read_to_string(&pkg_toml).io_ctx(|| format!("read '{}'", pkg_toml.display()))?;
    let manifest = PackageManifest::parse_toml(&manifest_text)?;
    let mut builder = DpkBuilder::new(manifest)?;
    add_dir_recursive(&mut builder, dir, dir)?;
    let archive = builder.build()?;
    let bytes = archive.to_dpk_bytes()?;
    Ok((archive, bytes))
}

fn add_dir_recursive(builder: &mut DpkBuilder, root: &Path, cur: &Path) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(cur)
        .io_ctx(|| format!("read_dir '{}'", cur.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .io_ctx(|| format!("read_dir entries in '{}'", cur.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "Package.toml" || name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|e| ClientError::Store(e.to_string()))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let meta = fs::symlink_metadata(&path)
            .io_ctx(|| format!("symlink_metadata '{}'", path.display()))?;
        if meta.file_type().is_symlink() {
            let target =
                fs::read_link(&path).io_ctx(|| format!("read_link '{}'", path.display()))?;
            builder.add_symlink(rel_str, target.to_string_lossy().into_owned())?;
        } else if meta.is_dir() {
            add_dir_recursive(builder, root, &path)?;
        } else {
            let data = fs::read(&path).io_ctx(|| format!("read '{}'", path.display()))?;
            #[cfg(unix)]
            let (mode, is_exec) = {
                use std::os::unix::fs::PermissionsExt;
                let m = meta.permissions().mode();
                (m & 0o777, (m & 0o111) != 0)
            };
            #[cfg(not(unix))]
            let (mode, is_exec) = (0o644u32, false);
            builder.add_file(rel_str, mode, is_exec, data)?;
        }
    }
    Ok(())
}

pub(super) fn parse_build_args(
    args: &[String],
) -> Result<(PathBuf, Option<PathBuf>, Option<PathBuf>)> {
    let mut dir = PathBuf::from(".");
    let mut out = None;
    let mut key = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                out = Some(PathBuf::from(req_val(args, i, "--out")?));
                i += 2;
            }
            "--key" => {
                key = Some(PathBuf::from(req_val(args, i, "--key")?));
                i += 2;
            }
            arg if !arg.starts_with('-') => {
                dir = PathBuf::from(arg);
                i += 1;
            }
            other => {
                return Err(ClientError::InvalidArg(format!(
                    "unexpected arg '{other}' in dino pkg build"
                )));
            }
        }
    }
    Ok((dir, out, key))
}
