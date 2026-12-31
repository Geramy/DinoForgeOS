//! Declarative service unit specification and zero-alloc `/config/services/<name>.toml` parser.

pub mod defaults;
pub mod parse;
pub mod types;

pub use parse::{
    collect_service_unit_entries, default_sessiond_unit, default_sshd_unit, default_userd_unit,
    parse_hex_sha256, parse_unit_toml,
};
pub use defaults::{DEFAULT_SESSIOND_UNIT_TOML, DEFAULT_SSHD_UNIT_TOML, DEFAULT_USERD_UNIT_TOML};
pub use types::{
    MAX_ARG_LEN, MAX_ARGS, MAX_DEPS, MAX_EXEC_LEN, MAX_NAME_LEN, MAX_UNIT_ID_LEN, PowerClass,
    RestartPolicy, ServiceUnit, ServiceVisibility, UnitParseError,
};
pub(crate) use types::eq_ignore_ascii_case;
