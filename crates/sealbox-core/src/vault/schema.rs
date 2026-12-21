use std::collections::HashSet;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::{Result, SealBoxError};

use super::crypto::generate_uuid_v4;

pub(super) const VAULT_SCHEMA_VERSION: u32 = 2;

pub(super) const SQLITE_SIDECAR_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

pub(super) fn is_special_sqlite_path(path: &Path) -> bool {
    let raw = path.as_os_str();
    raw.is_empty() || raw == ":memory:"
}

pub(super) fn vault_sidecar_path(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}

pub(super) fn reject_vault_file_if_unsafe(path: &Path) -> Result<()> {
    crate::security::reject_if_symlink_or_reparse(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(SealBoxError::UnsafePath(format!(
            "refusing non-regular file at vault path: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SealBoxError::Io(e)),
    }
}

pub(super) fn reject_vault_and_sidecars_if_unsafe(path: &Path) -> Result<()> {
    reject_vault_file_if_unsafe(path)?;
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar = vault_sidecar_path(path, suffix);
        reject_vault_file_if_unsafe(&sidecar)?;
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn precreate_vault_file_0600(path: &Path) -> Result<bool> {
    use std::io::ErrorKind;

    if is_special_sqlite_path(path) {
        return Ok(false);
    }

    match crate::security::open_exclusive_new_file_no_follow(path, true) {
        Ok(_file) => Ok(true),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(SealBoxError::Vault(format!(
            "failed to create vault file: {e}"
        ))),
    }
}

#[cfg(unix)]
pub(super) fn set_mode_0600_if_present(path: &Path) -> Result<()> {
    crate::security::enforce_regular_file_mode_0600_if_present(path)
}

pub(super) fn cleanup_newly_created_vault_files(path: &Path) {
    let _ = std::fs::remove_file(path);
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let _ = std::fs::remove_file(vault_sidecar_path(path, suffix));
    }
}

#[cfg(unix)]
pub(super) fn enforce_vault_permissions(path: &Path) -> Result<()> {
    if is_special_sqlite_path(path) {
        return Ok(());
    }
    set_mode_0600_if_present(path)?;
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar = vault_sidecar_path(path, suffix);
        set_mode_0600_if_present(&sidecar)?;
    }
    Ok(())
}


pub(super) fn read_schema_version(conn: &Connection) -> Result<Option<u32>> {
    let raw: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM vault_meta WHERE key = 'version'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| SealBoxError::Vault(format!("failed to read schema version: {e}")))?;

    match raw {
        Some(bytes) if bytes.len() == 4 => Ok(Some(u32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        Some(_) => Err(SealBoxError::Vault(
            "corrupted vault schema version metadata".into(),
        )),
        None => Ok(None),
    }
}

pub(super) fn migrate_schema(conn: &mut Connection) -> Result<()> {
    let tx = conn
        .transaction()
        .map_err(|e| SealBoxError::Vault(format!("failed to begin migration tx: {e}")))?;

    let columns: HashSet<String> = {
        let mut stmt = tx
            .prepare("PRAGMA table_info(passwords)")
            .map_err(|e| SealBoxError::Vault(format!("failed to inspect passwords schema: {e}")))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;
        let mut set = HashSet::new();
        for col in rows {
            set.insert(col.map_err(|e| SealBoxError::Vault(e.to_string()))?);
        }
        set
    };

    if !columns.contains("uuid") {
        tx.execute_batch("ALTER TABLE passwords ADD COLUMN uuid TEXT NOT NULL DEFAULT '';")
            .map_err(|e| SealBoxError::Vault(format!("failed adding uuid column: {e}")))?;
    }

    if !columns.contains("updated_at") {
        tx.execute_batch(
            "ALTER TABLE passwords ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
             UPDATE passwords SET updated_at = updated_unix WHERE updated_at = 0;",
        )
        .map_err(|e| SealBoxError::Vault(format!("failed adding updated_at column: {e}")))?;
    }

    if !columns.contains("deleted") {
        tx.execute_batch("ALTER TABLE passwords ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0;")
            .map_err(|e| SealBoxError::Vault(format!("failed adding deleted column: {e}")))?;
    }

    let missing_uuid_ids: Vec<i64> = {
        let mut stmt = tx
            .prepare("SELECT id FROM passwords WHERE uuid IS NULL OR uuid = ''")
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, i64>(0))
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;
        let mut ids = Vec::new();
        for id in rows {
            ids.push(id.map_err(|e| SealBoxError::Vault(e.to_string()))?);
        }
        ids
    };

    for id in missing_uuid_ids {
        let uuid = generate_uuid_v4();
        tx.execute(
            "UPDATE passwords SET uuid = ?1 WHERE id = ?2",
            params![uuid, id],
        )
        .map_err(|e| SealBoxError::Vault(format!("failed backfilling uuid for row {id}: {e}")))?;
    }

    tx.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS idx_passwords_uuid ON passwords(uuid);")
        .map_err(|e| SealBoxError::Vault(format!("failed creating uuid index: {e}")))?;

    tx.execute(
        "INSERT INTO vault_meta (key, value) VALUES ('version', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![VAULT_SCHEMA_VERSION.to_le_bytes().as_slice()],
    )
    .map_err(|e| SealBoxError::Vault(format!("failed updating schema version: {e}")))?;

    tx.commit()
        .map_err(|e| SealBoxError::Vault(format!("failed committing migration tx: {e}")))?;
    Ok(())
}
