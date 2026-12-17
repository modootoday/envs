//! The exact section 8 schema and the checks that refuse any other file.

use rusqlite::Connection;
use rusqlite::types::ValueRef;

use crate::error::StoreError;

pub const META_SQL: &str = "CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id = 1), format INTEGER NOT NULL CHECK (format = 5), catalog_id BLOB NOT NULL) STRICT";
pub const LOG_SQL: &str =
    "CREATE TABLE log (seq INTEGER PRIMARY KEY, entry BLOB NOT NULL, sig BLOB NOT NULL) STRICT";
pub const BLOBS_SQL: &str =
    "CREATE TABLE blobs (hash BLOB PRIMARY KEY, bytes BLOB NOT NULL) STRICT, WITHOUT ROWID";

const TABLES: [(&str, &str); 3] = [("meta", META_SQL), ("log", LOG_SQL), ("blobs", BLOBS_SQL)];

/// Refuses the file unless `sqlite_schema` holds exactly the three tables, byte for byte.
///
/// # Errors
/// `File` for any other row or text.
pub fn check(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn.prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema")?;
    let mut rows = stmt.query([])?;
    let mut seen = [false; 3];
    let mut count = 0usize;
    while let Some(row) = rows.next()? {
        count += 1;
        let text = |i: usize| -> Result<Option<String>, StoreError> {
            match row.get_ref(i)? {
                ValueRef::Text(t) => Ok(Some(String::from_utf8_lossy(t).into_owned())),
                ValueRef::Null => Ok(None),
                _ => Err(StoreError::File("sqlite_schema holds a non-text value")),
            }
        };
        let (kind, name, table, sql) = (text(0)?, text(1)?, text(2)?, text(3)?);
        let found = TABLES.iter().position(|(want_name, want_sql)| {
            kind.as_deref() == Some("table")
                && name.as_deref() == Some(*want_name)
                && table.as_deref() == Some(*want_name)
                && sql.as_deref() == Some(*want_sql)
        });
        match found {
            Some(i) if !seen[i] => seen[i] = true,
            _ => return Err(StoreError::File("unexpected row in sqlite_schema")),
        }
    }
    if count != 3 || seen.iter().any(|s| !s) {
        return Err(StoreError::File(
            "sqlite_schema does not hold exactly the three tables",
        ));
    }
    Ok(())
}
