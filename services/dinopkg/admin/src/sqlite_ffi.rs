use core::ffi::{CStr, c_char, c_int, c_void};
use std::path::Path;
use std::ptr;

use crate::error::{AdminError, Result};

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_NULL: c_int = 5;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;

#[repr(C)]
struct Sqlite3 {
    _private: [u8; 0],
}

#[repr(C)]
struct Sqlite3Stmt {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut Sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close_v2(db: *mut Sqlite3) -> c_int;
    fn sqlite3_errmsg(db: *mut Sqlite3) -> *const c_char;
    fn sqlite3_exec(
        db: *mut Sqlite3,
        sql: *const c_char,
        callback: *const c_void,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_free(ptr: *mut c_void);
    fn sqlite3_prepare_v2(
        db: *mut Sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut Sqlite3Stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_step(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut Sqlite3Stmt,
        idx: c_int,
        val: *const c_char,
        n_bytes: c_int,
        destructor: isize,
    ) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut Sqlite3Stmt, idx: c_int, val: i64) -> c_int;
    fn sqlite3_bind_null(stmt: *mut Sqlite3Stmt, idx: c_int) -> c_int;
    fn sqlite3_column_type(stmt: *mut Sqlite3Stmt, col: c_int) -> c_int;
    fn sqlite3_column_text(stmt: *mut Sqlite3Stmt, col: c_int) -> *const u8;
    fn sqlite3_column_bytes(stmt: *mut Sqlite3Stmt, col: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut Sqlite3Stmt, col: c_int) -> i64;
    fn sqlite3_changes(db: *mut Sqlite3) -> c_int;
}

const SQLITE_TRANSIENT: isize = -1;

pub struct SqliteConn {
    raw: *mut Sqlite3,
}

unsafe impl Send for SqliteConn {}

impl SqliteConn {
    pub fn open_wal(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && parent != Path::new(":memory:")
        {
            std::fs::create_dir_all(parent)?;
        }
        let path_str = path.to_str().ok_or_else(|| {
            AdminError::InvalidInput("database path is not valid UTF-8".to_owned())
        })?;
        let c_path = std::ffi::CString::new(path_str).map_err(|_| {
            AdminError::InvalidInput("database path contains interior NUL byte".to_owned())
        })?;
        let mut raw: *mut Sqlite3 = ptr::null_mut();
        let rc = unsafe {
            sqlite3_open_v2(
                c_path.as_ptr(),
                &mut raw,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                ptr::null(),
            )
        };
        if rc != SQLITE_OK {
            let msg = unsafe { db_errmsg(raw) };
            if !raw.is_null() {
                unsafe {
                    sqlite3_close_v2(raw);
                }
            }
            return Err(AdminError::Sqlite { code: rc, message: msg });
        }
        let conn = Self { raw };
        conn.exec_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA busy_timeout=5000;
             PRAGMA foreign_keys=ON;",
        )?;
        Ok(conn)
    }

    pub fn exec_batch(&self, sql: &str) -> Result<()> {
        let c_sql = std::ffi::CString::new(sql)
            .map_err(|_| AdminError::InvalidInput("SQL contains interior NUL byte".to_owned()))?;
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let rc = unsafe {
            sqlite3_exec(
                self.raw,
                c_sql.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                &mut err_ptr,
            )
        };
        if rc != SQLITE_OK {
            let message = if !err_ptr.is_null() {
                let s = unsafe { CStr::from_ptr(err_ptr).to_string_lossy().into_owned() };
                unsafe {
                    sqlite3_free(err_ptr.cast());
                }
                s
            } else {
                unsafe { db_errmsg(self.raw) }
            };
            return Err(AdminError::Sqlite { code: rc, message });
        }
        Ok(())
    }

    pub fn prepare<'a>(&'a self, sql: &str) -> Result<SqliteStmt<'a>> {
        let bytes = sql.as_bytes();
        let len = c_int::try_from(bytes.len())
            .map_err(|_| AdminError::InvalidInput("SQL statement too large".to_owned()))?;
        let mut stmt: *mut Sqlite3Stmt = ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v2(
                self.raw,
                bytes.as_ptr().cast::<c_char>(),
                len,
                &mut stmt,
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || stmt.is_null() {
            return Err(AdminError::Sqlite {
                code: rc,
                message: unsafe { db_errmsg(self.raw) },
            });
        }
        Ok(SqliteStmt { conn: self, raw: stmt })
    }

    pub fn changes(&self) -> i64 {
        unsafe { i64::from(sqlite3_changes(self.raw)) }
    }

    pub fn begin_immediate(&self) -> Result<SqliteTx<'_>> {
        self.exec_batch("BEGIN IMMEDIATE;")?;
        Ok(SqliteTx {
            conn: self,
            committed: false,
        })
    }

    fn last_error(&self, code: c_int) -> AdminError {
        AdminError::Sqlite {
            code,
            message: unsafe { db_errmsg(self.raw) },
        }
    }
}

impl Drop for SqliteConn {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                sqlite3_close_v2(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

pub struct SqliteTx<'a> {
    conn: &'a SqliteConn,
    committed: bool,
}

impl<'a> SqliteTx<'a> {
    pub fn commit(mut self) -> Result<()> {
        self.conn.exec_batch("COMMIT;")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for SqliteTx<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.exec_batch("ROLLBACK;");
        }
    }
}

pub struct SqliteStmt<'a> {
    conn: &'a SqliteConn,
    raw: *mut Sqlite3Stmt,
}

impl<'a> SqliteStmt<'a> {
    pub fn bind_text(&mut self, idx: usize, value: &str) -> Result<()> {
        let idx = c_int::try_from(idx)
            .map_err(|_| AdminError::InvalidInput("parameter index overflow".to_owned()))?;
        let n_bytes = c_int::try_from(value.len())
            .map_err(|_| AdminError::InvalidInput("text parameter too large".to_owned()))?;
        let rc = unsafe {
            sqlite3_bind_text(
                self.raw,
                idx,
                value.as_ptr().cast::<c_char>(),
                n_bytes,
                SQLITE_TRANSIENT,
            )
        };
        if rc != SQLITE_OK {
            return Err(self.conn.last_error(rc));
        }
        Ok(())
    }

    pub fn bind_i64(&mut self, idx: usize, value: i64) -> Result<()> {
        let idx = c_int::try_from(idx)
            .map_err(|_| AdminError::InvalidInput("parameter index overflow".to_owned()))?;
        let rc = unsafe { sqlite3_bind_int64(self.raw, idx, value) };
        if rc != SQLITE_OK {
            return Err(self.conn.last_error(rc));
        }
        Ok(())
    }

    pub fn bind_opt_text(&mut self, idx: usize, value: Option<&str>) -> Result<()> {
        match value {
            Some(v) => self.bind_text(idx, v),
            None => {
                let idx = c_int::try_from(idx)
                    .map_err(|_| AdminError::InvalidInput("parameter index overflow".to_owned()))?;
                let rc = unsafe { sqlite3_bind_null(self.raw, idx) };
                if rc != SQLITE_OK {
                    return Err(self.conn.last_error(rc));
                }
                Ok(())
            }
        }
    }

    pub fn step(&mut self) -> Result<bool> {
        let rc = unsafe { sqlite3_step(self.raw) };
        match rc {
            SQLITE_ROW => Ok(true),
            SQLITE_DONE => Ok(false),
            _ => Err(self.conn.last_error(rc)),
        }
    }

    pub fn exec(&mut self) -> Result<()> {
        while self.step()? {}
        Ok(())
    }

    pub fn col_i64(&self, col: usize) -> i64 {
        let col = col as c_int;
        unsafe { sqlite3_column_int64(self.raw, col) }
    }

    pub fn col_opt_text(&self, col: usize) -> Option<String> {
        let col = col as c_int;
        let ty = unsafe { sqlite3_column_type(self.raw, col) };
        if ty == SQLITE_NULL {
            return None;
        }
        let ptr = unsafe { sqlite3_column_text(self.raw, col) };
        let len = unsafe { sqlite3_column_bytes(self.raw, col) };
        if ptr.is_null() || len <= 0 {
            return Some(String::new());
        }
        let slice = unsafe { core::slice::from_raw_parts(ptr, len as usize) };
        Some(String::from_utf8_lossy(slice).into_owned())
    }

    pub fn col_text(&self, col: usize) -> String {
        self.col_opt_text(col).unwrap_or_default()
    }
}

impl Drop for SqliteStmt<'_> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                sqlite3_finalize(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

unsafe fn db_errmsg(db: *mut Sqlite3) -> String {
    if db.is_null() {
        return "null sqlite3 handle".to_owned();
    }
    let ptr = unsafe { sqlite3_errmsg(db) };
    if ptr.is_null() {
        "unknown sqlite3 error".to_owned()
    } else {
        unsafe { CStr::from_ptr(ptr).to_string_lossy().into_owned() }
    }
}
