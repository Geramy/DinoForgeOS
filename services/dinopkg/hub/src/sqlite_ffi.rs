use core::ffi::{CStr, c_char, c_int, c_void};
use std::ffi::CString;
use std::path::Path;
use std::ptr;

use crate::error::{HubError, Result};

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_NULL: c_int = 5;

const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
const SQLITE_OPEN_FULLMUTEX: c_int = 0x0001_0000;

/// Value of `SQLITE_TRANSIENT` (`(void(*)(void*))-1`) telling SQLite to copy bound buffers.
fn sqlite_transient() -> isize {
    -1
}

#[repr(C)]
struct sqlite3 {
    _private: [u8; 0],
}

#[repr(C)]
struct sqlite3_stmt {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close_v2(db: *mut sqlite3) -> c_int;
    fn sqlite3_busy_timeout(db: *mut sqlite3, ms: c_int) -> c_int;
    fn sqlite3_errmsg(db: *mut sqlite3) -> *const c_char;
    fn sqlite3_exec(
        db: *mut sqlite3,
        sql: *const c_char,
        callback: Option<unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int>,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_free(ptr: *mut c_void);
    fn sqlite3_prepare_v2(
        db: *mut sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut sqlite3_stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(p_stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_step(p_stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_bind_null(p_stmt: *mut sqlite3_stmt, idx: c_int) -> c_int;
    fn sqlite3_bind_int64(p_stmt: *mut sqlite3_stmt, idx: c_int, val: i64) -> c_int;
    fn sqlite3_bind_text(
        p_stmt: *mut sqlite3_stmt,
        idx: c_int,
        val: *const c_char,
        n_bytes: c_int,
        destructor: isize,
    ) -> c_int;
    fn sqlite3_column_type(p_stmt: *mut sqlite3_stmt, i_col: c_int) -> c_int;
    fn sqlite3_column_int64(p_stmt: *mut sqlite3_stmt, i_col: c_int) -> i64;
    fn sqlite3_column_text(p_stmt: *mut sqlite3_stmt, i_col: c_int) -> *const c_char;
    fn sqlite3_column_bytes(p_stmt: *mut sqlite3_stmt, i_col: c_int) -> c_int;
}

/// Bound parameter value for parameterized SQLite statements.
#[derive(Debug, Clone)]
pub enum SqlParam<'a> {
    Null,
    Int(i64),
    Text(&'a str),
}

/// Safe RAII wrapper around an open `sqlite3` connection configured for WAL mode.
pub struct SqliteConnection {
    raw: *mut sqlite3,
}

// SQLite is opened with `SQLITE_OPEN_FULLMUTEX` and externally synchronized via `Mutex`.
unsafe impl Send for SqliteConnection {}

impl Drop for SqliteConnection {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                sqlite3_close_v2(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

impl SqliteConnection {
    pub fn open(path: &Path) -> Result<Self> {
        let path_str = path.to_str().ok_or_else(|| {
            HubError::Sqlite("database path contains invalid UTF-8".to_owned())
        })?;
        let c_path = CString::new(path_str)
            .map_err(|_| HubError::Sqlite("database path contains NUL byte".to_owned()))?;

        let mut raw: *mut sqlite3 = ptr::null_mut();
        let rc = unsafe {
            sqlite3_open_v2(
                c_path.as_ptr(),
                &mut raw,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                ptr::null(),
            )
        };
        if rc != SQLITE_OK || raw.is_null() {
            let msg = if raw.is_null() {
                format!("sqlite3_open_v2 failed with code {rc}")
            } else {
                let err = last_error_msg(raw);
                unsafe { sqlite3_close_v2(raw) };
                err
            };
            return Err(HubError::Sqlite(msg));
        }

        let conn = Self { raw };
        unsafe {
            sqlite3_busy_timeout(conn.raw, 5_000);
        }
        Ok(conn)
    }

    pub fn execute_batch(&self, sql: &str) -> Result<()> {
        let c_sql = CString::new(sql)
            .map_err(|_| HubError::Sqlite("SQL batch contains NUL byte".to_owned()))?;
        let mut errmsg: *mut c_char = ptr::null_mut();
        let rc = unsafe {
            sqlite3_exec(
                self.raw,
                c_sql.as_ptr(),
                None,
                ptr::null_mut(),
                &mut errmsg,
            )
        };
        if rc != SQLITE_OK {
            let msg = if errmsg.is_null() {
                last_error_msg(self.raw)
            } else {
                let s = unsafe { CStr::from_ptr(errmsg).to_string_lossy().into_owned() };
                unsafe { sqlite3_free(errmsg as *mut c_void) };
                s
            };
            return Err(HubError::Sqlite(msg));
        }
        Ok(())
    }

    pub fn execute(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<()> {
        let stmt = self.prepare(sql)?;
        stmt.bind_all(params)?;
        let rc = unsafe { sqlite3_step(stmt.raw) };
        if rc != SQLITE_DONE && rc != SQLITE_ROW {
            return Err(HubError::Sqlite(last_error_msg(self.raw)));
        }
        Ok(())
    }

    pub fn query_map<T, F>(&self, sql: &str, params: &[SqlParam<'_>], mut f: F) -> Result<Vec<T>>
    where
        F: FnMut(&SqliteRow<'_>) -> Result<T>,
    {
        let stmt = self.prepare(sql)?;
        stmt.bind_all(params)?;
        let mut rows = Vec::new();
        loop {
            let rc = unsafe { sqlite3_step(stmt.raw) };
            match rc {
                SQLITE_ROW => {
                    let row = SqliteRow { stmt: &stmt };
                    rows.push(f(&row)?);
                }
                SQLITE_DONE => break,
                _ => return Err(HubError::Sqlite(last_error_msg(self.raw))),
            }
        }
        Ok(rows)
    }

    pub fn query_one_opt<T, F>(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
        mut f: F,
    ) -> Result<Option<T>>
    where
        F: FnMut(&SqliteRow<'_>) -> Result<T>,
    {
        let stmt = self.prepare(sql)?;
        stmt.bind_all(params)?;
        let rc = unsafe { sqlite3_step(stmt.raw) };
        match rc {
            SQLITE_ROW => {
                let row = SqliteRow { stmt: &stmt };
                Ok(Some(f(&row)?))
            }
            SQLITE_DONE => Ok(None),
            _ => Err(HubError::Sqlite(last_error_msg(self.raw))),
        }
    }

    pub fn with_transaction<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&Self) -> Result<T>,
    {
        self.execute_batch("BEGIN IMMEDIATE;")?;
        match f(self) {
            Ok(val) => {
                self.execute_batch("COMMIT;")?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    fn prepare(&self, sql: &str) -> Result<SqliteStatement<'_>> {
        let len = c_int::try_from(sql.len())
            .map_err(|_| HubError::Sqlite("SQL statement exceeds c_int length".to_owned()))?;
        let mut raw_stmt: *mut sqlite3_stmt = ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v2(
                self.raw,
                sql.as_ptr() as *const c_char,
                len,
                &mut raw_stmt,
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || raw_stmt.is_null() {
            return Err(HubError::Sqlite(last_error_msg(self.raw)));
        }
        Ok(SqliteStatement {
            conn: self,
            raw: raw_stmt,
        })
    }
}

struct SqliteStatement<'a> {
    conn: &'a SqliteConnection,
    raw: *mut sqlite3_stmt,
}

impl Drop for SqliteStatement<'_> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                sqlite3_finalize(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

impl SqliteStatement<'_> {
    fn bind_all(&self, params: &[SqlParam<'_>]) -> Result<()> {
        for (i, param) in params.iter().enumerate() {
            let idx = c_int::try_from(i + 1)
                .map_err(|_| HubError::Sqlite("too many SQL bind parameters".to_owned()))?;
            let rc = match param {
                SqlParam::Null => unsafe { sqlite3_bind_null(self.raw, idx) },
                SqlParam::Int(v) => unsafe { sqlite3_bind_int64(self.raw, idx, *v) },
                SqlParam::Text(s) => {
                    let len = c_int::try_from(s.len()).map_err(|_| {
                        HubError::Sqlite("bound text exceeds c_int length".to_owned())
                    })?;
                    let ptr = if s.is_empty() {
                        c"".as_ptr()
                    } else {
                        s.as_ptr() as *const c_char
                    };
                    unsafe { sqlite3_bind_text(self.raw, idx, ptr, len, sqlite_transient()) }
                }
            };
            if rc != SQLITE_OK {
                return Err(HubError::Sqlite(last_error_msg(self.conn.raw)));
            }
        }
        Ok(())
    }
}

/// Borrowed view over the current SQLite result row.
pub struct SqliteRow<'a> {
    stmt: &'a SqliteStatement<'a>,
}

impl SqliteRow<'_> {
    pub fn get_i64(&self, col: usize) -> Result<i64> {
        let c = c_int::try_from(col).map_err(|_| HubError::Sqlite("column index overflow".to_owned()))?;
        Ok(unsafe { sqlite3_column_int64(self.stmt.raw, c) })
    }

    pub fn get_u64(&self, col: usize) -> Result<u64> {
        let v = self.get_i64(col)?;
        u64::try_from(v).map_err(|_| HubError::Sqlite(format!("negative integer {v} for u64")))
    }

    pub fn get_opt_u64(&self, col: usize) -> Result<Option<u64>> {
        let c = c_int::try_from(col).map_err(|_| HubError::Sqlite("column index overflow".to_owned()))?;
        if unsafe { sqlite3_column_type(self.stmt.raw, c) } == SQLITE_NULL {
            return Ok(None);
        }
        Ok(Some(self.get_u64(col)?))
    }

    pub fn get_string(&self, col: usize) -> Result<String> {
        self.get_opt_string(col)?
            .ok_or_else(|| HubError::Sqlite(format!("unexpected NULL at column {col}")))
    }

    pub fn get_opt_string(&self, col: usize) -> Result<Option<String>> {
        let c = c_int::try_from(col).map_err(|_| HubError::Sqlite("column index overflow".to_owned()))?;
        let ty = unsafe { sqlite3_column_type(self.stmt.raw, c) };
        if ty == SQLITE_NULL {
            return Ok(None);
        }
        let ptr = unsafe { sqlite3_column_text(self.stmt.raw, c) };
        if ptr.is_null() {
            return Ok(Some(String::new()));
        }
        let len = unsafe { sqlite3_column_bytes(self.stmt.raw, c) };
        let len_usize = usize::try_from(len).unwrap_or(0);
        let slice = unsafe { core::slice::from_raw_parts(ptr as *const u8, len_usize) };
        let s = core::str::from_utf8(slice)
            .map_err(|_| HubError::Sqlite("non-UTF8 SQLite text column".to_owned()))?;
        Ok(Some(s.to_owned()))
    }
}

fn last_error_msg(db: *mut sqlite3) -> String {
    if db.is_null() {
        return "null sqlite3 handle".to_owned();
    }
    unsafe {
        let ptr = sqlite3_errmsg(db);
        if ptr.is_null() {
            "unknown sqlite3 error".to_owned()
        } else {
            CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    }
}
