use std::fs;
use std::path::{Path, PathBuf};

use dinopkg_core::PackageManifest;
use serde::Serialize;

use crate::error::{CliError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectTemplate {
    CppCmake,
    Rust,
    Go,
    Python,
}

impl ProjectTemplate {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cpp-cmake" | "cpp" | "c++" | "cmake" => Ok(Self::CppCmake),
            "rust" | "rs" => Ok(Self::Rust),
            "go" | "golang" => Ok(Self::Go),
            "python" | "py" | "python3" => Ok(Self::Python),
            other => Err(CliError::InvalidArg(format!(
                "unknown template '{other}' (expected cpp-cmake, rust, go, or python)"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CppCmake => "cpp-cmake",
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Python => "python",
        }
    }

    const fn default_kebab(self) -> &'static str {
        match self {
            Self::CppCmake => "dinoforge-cpp-app",
            Self::Rust => "dinoforge-rust-app",
            Self::Go => "dinoforge-go-app",
            Self::Python => "dinoforge-python-app",
        }
    }

    const fn default_snake(self) -> &'static str {
        match self {
            Self::CppCmake => "dinoforge_cpp_app",
            Self::Rust => "dinoforge_rust_app",
            Self::Go => "dinoforge_go_app",
            Self::Python => "dinoforge_python_app",
        }
    }

    const fn files(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::CppCmake => &[
                (
                    "Package.toml",
                    include_str!("../../../../templates/dinopkg/cpp-cmake/Package.toml"),
                ),
                (
                    "CMakeLists.txt",
                    include_str!("../../../../templates/dinopkg/cpp-cmake/CMakeLists.txt"),
                ),
                (
                    "src/main.cpp",
                    include_str!("../../../../templates/dinopkg/cpp-cmake/src/main.cpp"),
                ),
                (
                    "shaders/compute.loom",
                    include_str!("../../../../templates/dinopkg/cpp-cmake/shaders/compute.loom"),
                ),
                (
                    "README.md",
                    include_str!("../../../../templates/dinopkg/cpp-cmake/README.md"),
                ),
            ],
            Self::Rust => &[
                (
                    "Package.toml",
                    include_str!("../../../../templates/dinopkg/rust/Package.toml"),
                ),
                (
                    "Cargo.toml",
                    include_str!("../../../../templates/dinopkg/rust/Cargo.toml"),
                ),
                (
                    ".cargo/config.toml",
                    include_str!("../../../../templates/dinopkg/rust/.cargo/config.toml"),
                ),
                (
                    "src/main.rs",
                    include_str!("../../../../templates/dinopkg/rust/src/main.rs"),
                ),
                (
                    "shaders/compute.loom",
                    include_str!("../../../../templates/dinopkg/rust/shaders/compute.loom"),
                ),
                (
                    "README.md",
                    include_str!("../../../../templates/dinopkg/rust/README.md"),
                ),
            ],
            Self::Go => &[
                (
                    "Package.toml",
                    include_str!("../../../../templates/dinopkg/go/Package.toml"),
                ),
                (
                    "go.mod",
                    include_str!("../../../../templates/dinopkg/go/go.mod"),
                ),
                (
                    "main.go",
                    include_str!("../../../../templates/dinopkg/go/main.go"),
                ),
                (
                    "shaders/compute.loom",
                    include_str!("../../../../templates/dinopkg/go/shaders/compute.loom"),
                ),
                (
                    "README.md",
                    include_str!("../../../../templates/dinopkg/go/README.md"),
                ),
            ],
            Self::Python => &[
                (
                    "Package.toml",
                    include_str!("../../../../templates/dinopkg/python/Package.toml"),
                ),
                (
                    "pyproject.toml",
                    include_str!("../../../../templates/dinopkg/python/pyproject.toml"),
                ),
                (
                    "app.py",
                    include_str!("../../../../templates/dinopkg/python/app.py"),
                ),
                (
                    "shaders/compute.loom",
                    include_str!("../../../../templates/dinopkg/python/shaders/compute.loom"),
                ),
                (
                    "README.md",
                    include_str!("../../../../templates/dinopkg/python/README.md"),
                ),
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub template: ProjectTemplate,
    pub name: String,
    pub parent_dir: Option<PathBuf>,
    pub publisher_id: Option<String>,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InitResult {
    pub template: String,
    pub name: String,
    pub project_dir: PathBuf,
    pub files: Vec<String>,
}

pub fn run_init(opts: InitOptions) -> Result<InitResult> {
    validate_project_name(&opts.name)?;
    let parent = opts
        .parent_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));
    let project_dir = parent.join(&opts.name);

    if project_dir.exists() && !opts.force {
        let has_entries = fs::read_dir(&project_dir)?.next().is_some();
        if has_entries {
            return Err(CliError::InvalidArg(format!(
                "destination '{}' already exists and is not empty (pass --force to overwrite)",
                project_dir.display()
            )));
        }
    }

    fs::create_dir_all(&project_dir)?;

    let snake_name: String = opts
        .name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let default_kebab = opts.template.default_kebab();
    let default_snake = opts.template.default_snake();

    let mut written = Vec::new();
    for &(rel_path, raw_content) in opts.template.files() {
        let mut content = raw_content
            .replace(default_kebab, &opts.name)
            .replace(default_snake, &snake_name);
        if let Some(pub_id) = &opts.publisher_id {
            content = content.replace("org.dinoforge.dev", pub_id);
        }

        if rel_path == "Package.toml" {
            let _ = PackageManifest::parse_toml(&content)?;
        }

        let dst = project_dir.join(Path::new(rel_path));
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(&dst, content.as_bytes())?;
        written.push(rel_path.to_owned());
    }

    Ok(InitResult {
        template: opts.template.as_str().to_owned(),
        name: opts.name,
        project_dir,
        files: written,
    })
}

fn validate_project_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        return Err(CliError::InvalidArg(
            "project name must be 1..=128 characters".into(),
        ));
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return Err(CliError::InvalidArg(format!(
            "invalid project name '{name}'"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CliError::InvalidArg(format!(
            "project name '{name}' contains unsupported characters (allowed: A-Z, a-z, 0-9, -, _, .)"
        )));
    }
    Ok(())
}
