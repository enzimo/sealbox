mod backup;
pub(crate) mod health;
pub(crate) mod master_key;
mod migrations;
pub(crate) mod secret;
pub(crate) mod tenant;

use std::{fs, io, path::Path};

use rusqlite::Connection;

use crate::error::{Result, SealboxError};

pub use self::{
    backup::{BackupReport, RestoreReport, backup_database, restore_database, verify_backup},
    migrations::{MigrationReport, inspect_migration_path},
};
pub(crate) use self::{
    health::SqliteHealthRepo,
    master_key::SqliteMasterKeyRepo,
    migrations::{backup_before_migration, run_migrations},
    secret::SqliteSecretRepo,
    tenant::SqliteTenantRepo,
};

/// Create `path` as an empty, owner-only file, failing if it already exists.
///
/// SQLite treats an empty file as a new database, both when opening it and as a
/// `VACUUM INTO` target, and gives `-wal`/`-shm` files the same mode. Creating
/// the file first means its contents are never readable by other local users.
fn create_private_file(path: &Path) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map(drop)
}

pub(crate) fn create_db_connection(db_path: &str) -> Result<Connection> {
    if db_path != ":memory:" && !db_path.starts_with("file:") {
        match create_private_file(Path::new(db_path)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(SealboxError::DatabaseError(format!(
                    "failed to create database {db_path}: {error}"
                )));
            }
        }
    }
    let conn = Connection::open(db_path)?;

    // Overwrite deleted rows, so removed secrets and superseded wrapped keys do
    // not linger in free pages of the database file.
    conn.pragma_update(None, "secure_delete", "ON")?;

    // Enable WAL mode to improve concurrency
    conn.pragma_update(None, "journal_mode", "WAL")?;

    // Set busy timeout to prevent immediate failure on lock conflicts
    conn.busy_timeout(std::time::Duration::from_millis(500))?;

    Ok(conn)
}
