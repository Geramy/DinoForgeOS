use crate::error::{DinopkgError, Result};
use crate::manifest::PackageManifest;

const FORBIDDEN_SCRIPT_KEYS: &[&str] = &[
    "postinst",
    "preinst",
    "postrm",
    "prerm",
    "post_install",
    "pre_install",
    "post_remove",
    "pre_remove",
    "post_upgrade",
    "pre_upgrade",
    "install_script",
    "uninstall_script",
    "upgrade_script",
    "build_script",
    "exec_script",
    "script",
    "scripts",
    "hook",
    "hooks",
    "shell",
    "run",
    "command",
    "cmd",
];

pub(crate) fn reject_forbidden_keys(val: &toml::Value) -> Result<()> {
    match val {
        toml::Value::Table(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_SCRIPT_KEYS.contains(&lower.as_str()) {
                    return Err(DinopkgError::ForbiddenInstallScript(k.clone()));
                }
                reject_forbidden_keys(v)?;
            }
        }
        toml::Value::Array(arr) => {
            for item in arr {
                reject_forbidden_keys(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn validate_manifest(m: &PackageManifest) -> Result<()> {
    validate_identifier("name", &m.name)?;
    if m.abi_version == 0 {
        return Err(DinopkgError::InvalidManifest {
            field: "abi_version",
            reason: "abi_version must be >= 1".to_owned(),
        });
    }
    if m.license.trim().is_empty() {
        return Err(DinopkgError::InvalidManifest {
            field: "license",
            reason: "license must not be empty".to_owned(),
        });
    }
    if m.description.trim().is_empty() {
        return Err(DinopkgError::InvalidManifest {
            field: "description",
            reason: "description must not be empty".to_owned(),
        });
    }
    validate_identifier("publisher_id", &m.publisher_id)?;

    for dep_name in m.dependencies.keys() {
        validate_identifier("dependencies", dep_name)?;
    }
    for provided in &m.provides {
        validate_identifier("provides", provided)?;
    }

    for p in m
        .permissions
        .fs
        .read_paths
        .iter()
        .chain(m.permissions.fs.write_paths.iter())
    {
        validate_declared_fs_path("permissions.fs", p)?;
    }

    for shader in &m.loom_shaders {
        validate_identifier("loom_shaders.name", &shader.name)?;
        validate_identifier("loom_shaders.entry", &shader.entry)?;
        validate_relative_pkg_path(&shader.source)?;
        if !shader.source.ends_with(".loom") {
            return Err(DinopkgError::InvalidManifest {
                field: "loom_shaders.source",
                reason: format!(
                    "shader '{}' must reference a .loom source file",
                    shader.source
                ),
            });
        }
    }

    for ep in &m.entrypoints {
        validate_identifier("entrypoints.id", &ep.id)?;
        if ep.name.trim().is_empty() {
            return Err(DinopkgError::InvalidManifest {
                field: "entrypoints.name",
                reason: "entrypoint name must not be empty".to_owned(),
            });
        }
        validate_relative_pkg_path(&ep.exec)?;
    }

    for unit in &m.service_units {
        validate_identifier("service_units.name", &unit.name)?;
        if let Some(sid) = &unit.service_id {
            validate_identifier("service_units.service_id", sid)?;
        }
        validate_relative_pkg_path(&unit.exec)?;
        if unit.cpu_quota_pct == 0 || unit.cpu_quota_pct > 100 {
            return Err(DinopkgError::InvalidManifest {
                field: "service_units.cpu_quota_pct",
                reason: "cpu_quota_pct must be in 1..=100".to_owned(),
            });
        }
    }

    Ok(())
}

fn validate_identifier(field: &'static str, s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 128 {
        return Err(DinopkgError::InvalidManifest {
            field,
            reason: "identifier must be 1..=128 bytes".to_owned(),
        });
    }
    if s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return Err(DinopkgError::InvalidManifest {
            field,
            reason: format!("invalid identifier '{s}'"),
        });
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DinopkgError::InvalidManifest {
            field,
            reason: format!("identifier '{s}' contains disallowed characters"),
        });
    }
    Ok(())
}

fn validate_declared_fs_path(field: &'static str, path: &str) -> Result<()> {
    if path.is_empty() || path.contains('\0') || path.contains('\\') {
        return Err(DinopkgError::InvalidManifest {
            field,
            reason: format!("invalid fs permission path '{path}'"),
        });
    }
    for comp in path.split('/') {
        if comp == ".." {
            return Err(DinopkgError::InvalidManifest {
                field,
                reason: format!("fs permission path '{path}' must not contain '..'"),
            });
        }
    }
    Ok(())
}

/// Validates a relative path inside a `.dpk` archive (shared by manifest & archive layers).
pub(crate) fn validate_relative_pkg_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(DinopkgError::UnsafePath {
            path: path.to_owned(),
            reason: "empty path",
        });
    }
    if path.contains('\0') {
        return Err(DinopkgError::UnsafePath {
            path: path.to_owned(),
            reason: "NUL byte in path",
        });
    }
    if path.starts_with('/') {
        return Err(DinopkgError::UnsafePath {
            path: path.to_owned(),
            reason: "leading '/' absolute path is forbidden",
        });
    }
    if path.contains('\\') {
        return Err(DinopkgError::UnsafePath {
            path: path.to_owned(),
            reason: "backslash separator is forbidden",
        });
    }
    if path.as_bytes().get(1) == Some(&b':') && path.as_bytes()[0].is_ascii_alphabetic() {
        return Err(DinopkgError::UnsafePath {
            path: path.to_owned(),
            reason: "drive prefix is forbidden",
        });
    }
    for comp in path.split('/') {
        if comp.is_empty() {
            return Err(DinopkgError::UnsafePath {
                path: path.to_owned(),
                reason: "empty path segment (trailing or double '/')",
            });
        }
        if comp == "." || comp == ".." {
            return Err(DinopkgError::UnsafePath {
                path: path.to_owned(),
                reason: "'.' or '..' path traversal segment is forbidden",
            });
        }
    }
    Ok(())
}
