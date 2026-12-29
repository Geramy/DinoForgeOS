//! SQLite WAL administrative database handle (`HubDb`).

mod mutations;
mod pki_ops;
mod queries;
mod schema;
mod stats;

use std::path::Path;

use crate::error::Result;
use crate::sqlite_ffi::SqliteConn;

pub struct HubDb {
    pub(super) conn: SqliteConn,
}

impl HubDb {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = SqliteConn::open_wal(path)?;
        let db = Self { conn };
        db.ensure_schema()?;
        Ok(db)
    }
}
