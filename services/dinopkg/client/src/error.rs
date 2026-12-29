use thiserror::Error;

/// Unified error type for the on-device `dinopkg-client` (`dino`).
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("core package error: {0}")]
    Core(#[from] dinopkg_core::DinopkgError),

    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid argument: {0}")]
    InvalidArg(String),

    #[error("package '{0}' not found")]
    NotFound(String),

    #[error("cannot remove '{package}': required by installed package(s): {dependents:?}")]
    DependencyConflict {
        package: String,
        dependents: Vec<String>,
    },

    #[error("missing dependency '{dependency}' ({constraint}) required by '{package}'")]
    MissingDependency {
        package: String,
        dependency: String,
        constraint: String,
    },

    #[error("verification failed: {0}")]
    Verification(String),

    #[error("explicit user consent required (request_id={request_id}) for elevated capabilities: {caps:?}")]
    ConsentRequired {
        request_id: String,
        caps: Vec<String>,
    },

    #[error("elevated capabilities explicitly denied for '{package}': {caps:?}")]
    ConsentDenied { package: String, caps: Vec<String> },

    #[error("Loom GPU shader specialization failed: {0}")]
    LoomCompile(String),

    #[error("HTTP/hub error ({status}): {message}")]
    Http { status: u16, message: String },

    #[error("store error: {0}")]
    Store(String),
}

pub type Result<T> = core::result::Result<T, ClientError>;

pub(crate) trait IoContextExt<T> {
    fn io_ctx<F: FnOnce() -> String>(self, context: F) -> Result<T>;
}

impl<T> IoContextExt<T> for core::result::Result<T, std::io::Error> {
    #[inline]
    fn io_ctx<F: FnOnce() -> String>(self, context: F) -> Result<T> {
        self.map_err(|source| ClientError::Io {
            context: context(),
            source,
        })
    }
}

/// Creates `path` and every missing ancestor directory component one by one so
/// filesystems whose `mkdir` expects caller-driven ancestor traversal (like DinoFS)
/// always materialize every intermediate directory inode.
pub(crate) fn ensure_dir_tree(path: &std::path::Path) -> Result<()> {
    if path.as_os_str().is_empty() || path.is_dir() {
        return Ok(());
    }
    let mut cur = std::path::PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(
            comp,
            std::path::Component::RootDir | std::path::Component::CurDir
        ) {
            continue;
        }
        if cur.is_dir() {
            continue;
        }
        match std::fs::create_dir(&cur) {
            Ok(()) => {}
            Err(_) if cur.is_dir() => {}
            Err(e) => {
                return Err(ClientError::Io {
                    context: format!("create_dir '{}'", cur.display()),
                    source: e,
                });
            }
        }
    }
    Ok(())
}
