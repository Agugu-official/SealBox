use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use zeroize::Zeroizing;

use crate::{
    Result, SealBoxError,
    password::{PasswordRecord, PasswordVault, RankingContext, SecretPassword, score_candidate},
    prober::ProbeCandidate,
};

use super::crypto::{
    MasterKey, VERIFIER_PLAINTEXT, decrypt_bytes, decrypt_secret, derive_master_key,
    encrypt_bytes, generate_uuid_v4, now_unix_secs, read_vault_meta_crypto,
    verify_master_password_against_meta,
};
#[cfg(unix)]
use super::schema::{
    SQLITE_SIDECAR_SUFFIXES, enforce_vault_permissions, precreate_vault_file_0600,
    set_mode_0600_if_present, vault_sidecar_path,
};
use super::schema::{
    VAULT_SCHEMA_VERSION, cleanup_newly_created_vault_files, is_special_sqlite_path,
    migrate_schema, read_schema_version, reject_vault_and_sidecars_if_unsafe,
};

pub(super) struct VaultState {
    pub(super) conn: Connection,
    pub(super) key: MasterKey,
}

/// Local encrypted password vault backed by bundled SQLite + Argon2id + AES-256-GCM.
///
/// Zero external OpenSSL dependency: compiles cleanly across Windows, macOS, Linux, and Android NDK.
pub struct SqlitePasswordVault {
    pub(super) state: Mutex<VaultState>,
}

impl SqlitePasswordVault {
    /// Opens an existing encrypted vault or initializes a new one with the provided master password.
    ///
    /// Automatically and idempotently migrates v1 vaults to v2 (adding `uuid`, `updated_at`,
    /// and `deleted` soft-delete tombstone columns) after verifying the master password.
    pub fn open(path: impl AsRef<Path>, master_password: &SecretPassword) -> Result<Self> {
        let path = path.as_ref();
        let special = is_special_sqlite_path(path);
        if !special {
            reject_vault_and_sidecars_if_unsafe(path)?;
        }

        #[cfg(unix)]
        let created_new = {
            let created = precreate_vault_file_0600(path)?;
            if !special {
                if !created {
                    set_mode_0600_if_present(path)?;
                }
                for suffix in SQLITE_SIDECAR_SUFFIXES {
                    set_mode_0600_if_present(&vault_sidecar_path(path, suffix))?;
                }
            }
            created
        };
        #[cfg(not(unix))]
        let created_new = !special && std::fs::symlink_metadata(path).is_err();

        let mut conn = match Connection::open(path) {
            Ok(conn) => conn,
            Err(e) => {
                if created_new && !special {
                    cleanup_newly_created_vault_files(path);
                }
                return Err(SealBoxError::Vault(format!(
                    "failed to open sqlite db: {e}"
                )));
            }
        };

        let init_res = (|| -> Result<MasterKey> {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA foreign_keys = ON;
                 CREATE TABLE IF NOT EXISTS vault_meta (
                     key TEXT PRIMARY KEY,
                     value BLOB NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS passwords (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     uuid TEXT NOT NULL DEFAULT '',
                     label TEXT NOT NULL UNIQUE,
                     secret_nonce BLOB NOT NULL,
                     secret_ct BLOB NOT NULL,
                     tags_json TEXT NOT NULL,
                     manual_priority INTEGER NOT NULL DEFAULT 0,
                     success_count INTEGER NOT NULL DEFAULT 0,
                     failure_count INTEGER NOT NULL DEFAULT 0,
                     last_success_unix INTEGER,
                     created_unix INTEGER NOT NULL,
                     updated_unix INTEGER NOT NULL,
                     updated_at INTEGER NOT NULL DEFAULT 0,
                     deleted INTEGER NOT NULL DEFAULT 0
                 );",
            )
            .map_err(|e| SealBoxError::Vault(format!("failed to init vault schema: {e}")))?;

            #[cfg(unix)]
            enforce_vault_permissions(path)?;

            let existing_salt: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT value FROM vault_meta WHERE key = 'kdf_salt'",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| SealBoxError::Vault(format!("failed to query vault_meta: {e}")))?;

            let key = match existing_salt {
                Some(salt) => {
                    if let Some(ver) =
                        read_schema_version(&conn)?.filter(|&v| v > VAULT_SCHEMA_VERSION)
                    {
                        return Err(SealBoxError::Vault(format!(
                            "unsupported vault schema version {ver} (max supported: {VAULT_SCHEMA_VERSION})"
                        )));
                    }

                    let derived = derive_master_key(master_password.expose().as_bytes(), &salt)?;
                    let verifier_nonce: Vec<u8> = conn
                        .query_row(
                            "SELECT value FROM vault_meta WHERE key = 'verifier_nonce'",
                            [],
                            |row| row.get(0),
                        )
                        .map_err(|e| SealBoxError::Vault(format!("missing verifier_nonce: {e}")))?;
                    let verifier_ct: Vec<u8> = conn
                        .query_row(
                            "SELECT value FROM vault_meta WHERE key = 'verifier_ct'",
                            [],
                            |row| row.get(0),
                        )
                        .map_err(|e| SealBoxError::Vault(format!("missing verifier_ct: {e}")))?;

                    let plain =
                        decrypt_bytes(&derived, &verifier_nonce, &verifier_ct, b"vault_meta")
                            .map_err(|_| SealBoxError::InvalidPassword)?;
                    if plain.as_slice() != VERIFIER_PLAINTEXT {
                        return Err(SealBoxError::InvalidPassword);
                    }
                    derived
                }
                None => {
                    let mut salt = [0u8; 16];
                    crate::security::fill_os_random(&mut salt);
                    let derived = derive_master_key(master_password.expose().as_bytes(), &salt)?;
                    let (v_nonce, v_ct) =
                        encrypt_bytes(&derived, VERIFIER_PLAINTEXT, b"vault_meta")?;

                    conn.execute(
                        "INSERT INTO vault_meta (key, value) VALUES ('version', ?1)",
                        params![VAULT_SCHEMA_VERSION.to_le_bytes().as_slice()],
                    )
                    .map_err(|e| SealBoxError::Vault(e.to_string()))?;
                    conn.execute(
                        "INSERT INTO vault_meta (key, value) VALUES ('kdf_salt', ?1)",
                        params![salt.as_slice()],
                    )
                    .map_err(|e| SealBoxError::Vault(e.to_string()))?;
                    conn.execute(
                        "INSERT INTO vault_meta (key, value) VALUES ('verifier_nonce', ?1)",
                        params![v_nonce.as_slice()],
                    )
                    .map_err(|e| SealBoxError::Vault(e.to_string()))?;
                    conn.execute(
                        "INSERT INTO vault_meta (key, value) VALUES ('verifier_ct', ?1)",
                        params![v_ct.as_slice()],
                    )
                    .map_err(|e| SealBoxError::Vault(e.to_string()))?;
                    derived
                }
            };

            migrate_schema(&mut conn)?;

            #[cfg(unix)]
            enforce_vault_permissions(path)?;

            Ok(key)
        })();

        match init_res {
            Ok(key) => Ok(Self {
                state: Mutex::new(VaultState { conn, key }),
            }),
            Err(err) => {
                drop(conn);
                if created_new && !special {
                    cleanup_newly_created_vault_files(path);
                }
                Err(err)
            }
        }
    }

    /// Returns the vault schema version stored in `vault_meta`.
    pub fn schema_version(&self) -> Result<u32> {
        let state = self.lock_state()?;
        Ok(read_schema_version(&state.conn)?.unwrap_or(0))
    }

    /// Atomically rotates the vault's master password, re-encrypting all stored entries
    /// (both active records and soft-delete tombstones) with a fresh Argon2id salt and fresh
    /// random AES-256-GCM nonces inside a single SQLite `BEGIN IMMEDIATE` transaction.
    ///
    /// - Rejects an empty `new_master` without modifying the database.
    /// - Verifies `current_master` against `vault_meta` before opening a write transaction,
    ///   returning [`SealBoxError::InvalidPassword`] on mismatch.
    /// - Preserves every record's `id`, `uuid`, `label`, `tags_json`, counters, timestamps,
    ///   and soft-delete tombstone (`deleted`) state unchanged.
    /// - Swaps the in-memory master key only after `tx.commit()` succeeds; the previous
    ///   key is zeroized on drop.
    pub fn change_master_password(
        &self,
        current_master: &SecretPassword,
        new_master: &SecretPassword,
    ) -> Result<()> {
        if new_master.is_empty() {
            return Err(SealBoxError::Vault(
                "new master password must not be empty".into(),
            ));
        }

        let mut state = self.lock_state()?;
        let VaultState { conn, key } = &mut *state;

        // Verify current_master before starting a write transaction so invalid attempts
        // never mutate the database or hold a SQLite write lock.
        let pre_meta = read_vault_meta_crypto(conn)?;
        let old_key = verify_master_password_against_meta(current_master, &pre_meta)?;

        // Derive the replacement key and verifier outside the SQLite write transaction so
        // Argon2id does not hold the database write lock.
        let mut new_salt = [0u8; 16];
        crate::security::fill_os_random(&mut new_salt);
        let new_key = derive_master_key(new_master.expose().as_bytes(), &new_salt)?;
        let (new_verifier_nonce, new_verifier_ct) =
            encrypt_bytes(&new_key, VERIFIER_PLAINTEXT, b"vault_meta")?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| SealBoxError::Vault(format!("failed to begin rekey tx: {e}")))?;

        // Guard against another process rotating vault_meta between pre-check and BEGIN IMMEDIATE.
        let tx_meta = read_vault_meta_crypto(&tx)?;
        if tx_meta.salt != pre_meta.salt
            || tx_meta.verifier_nonce != pre_meta.verifier_nonce
            || tx_meta.verifier_ct != pre_meta.verifier_ct
        {
            return Err(SealBoxError::Vault(
                "vault metadata changed concurrently during master password rotation".into(),
            ));
        }

        // Read every row (both active `deleted = 0` and soft-deleted tombstones `deleted = 1`).
        let existing_rows: Vec<(i64, String, Vec<u8>, Vec<u8>)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT id, label, secret_nonce, secret_ct
                     FROM passwords
                     ORDER BY id ASC",
                )
                .map_err(|e| SealBoxError::Vault(e.to_string()))?;

            let mapped = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                    ))
                })
                .map_err(|e| SealBoxError::Vault(e.to_string()))?;

            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row.map_err(|e| SealBoxError::Vault(e.to_string()))?);
            }
            rows
        };

        {
            let mut update_stmt = tx
                .prepare(
                    "UPDATE passwords
                     SET secret_nonce = ?1,
                         secret_ct = ?2
                     WHERE id = ?3",
                )
                .map_err(|e| SealBoxError::Vault(e.to_string()))?;

            for (id, label, old_nonce, old_ct) in existing_rows {
                let plaintext: Zeroizing<Vec<u8>> =
                    decrypt_bytes(&old_key, &old_nonce, &old_ct, label.as_bytes())?;
                let (new_nonce, new_ct) =
                    encrypt_bytes(&new_key, plaintext.as_slice(), label.as_bytes())?;
                update_stmt
                    .execute(params![new_nonce.as_slice(), new_ct.as_slice(), id])
                    .map_err(|e| SealBoxError::Vault(e.to_string()))?;
            }
        }

        for (meta_key, meta_val) in [
            ("kdf_salt", new_salt.as_slice()),
            ("verifier_nonce", new_verifier_nonce.as_slice()),
            ("verifier_ct", new_verifier_ct.as_slice()),
        ] {
            tx.execute(
                "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![meta_key, meta_val],
            )
            .map_err(|e| {
                SealBoxError::Vault(format!("failed to update vault_meta '{meta_key}': {e}"))
            })?;
        }

        tx.commit()
            .map_err(|e| SealBoxError::Vault(format!("failed to commit rekey tx: {e}")))?;

        // Replace in-memory MasterKey ONLY after SQLite commit succeeds.
        // The previous MasterKey is immediately dropped and zeroized via ZeroizeOnDrop.
        *key = new_key;
        Ok(())
    }

    /// Flushes and truncates the SQLite WAL into the main `.sbvault` file, failing if another
    /// reader/writer prevented a full checkpoint (`busy != 0` or `checkpointed < log`).
    pub fn checkpoint(&self) -> Result<()> {
        let state = self.lock_state()?;
        let (busy, log, checkpointed): (i64, i64, i64) = state
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|e| SealBoxError::Vault(format!("failed to checkpoint vault WAL: {e}")))?;
        if busy != 0 || (log >= 0 && checkpointed < log) {
            return Err(SealBoxError::Vault(format!(
                "vault WAL checkpoint incomplete (busy={busy}, checkpointed={checkpointed}/{log})"
            )));
        }
        Ok(())
    }

    /// Exports a consistent, self-contained single-file snapshot of the vault to a fresh path
    /// `dest` using SQLite `VACUUM INTO`, even while concurrent WAL readers hold snapshots open.
    pub fn export_snapshot_to(&self, dest: &Path) -> Result<()> {
        crate::security::reject_if_symlink_or_reparse(dest)?;
        if std::fs::symlink_metadata(dest).is_ok() {
            return Err(SealBoxError::Vault(format!(
                "snapshot target already exists: {}",
                dest.display()
            )));
        }
        let dest_str = dest.to_str().ok_or_else(|| {
            SealBoxError::Vault(format!(
                "snapshot target path is not valid UTF-8: {}",
                dest.display()
            ))
        })?;
        let state = self.lock_state()?;
        state
            .conn
            .execute("VACUUM INTO ?1", params![dest_str])
            .map_err(|e| SealBoxError::Vault(format!("failed to export vault snapshot: {e}")))?;
        #[cfg(unix)]
        set_mode_0600_if_present(dest)?;
        Ok(())
    }

    /// Returns all active candidate passwords sorted by multi-factor score (highest probability first).
    ///
    /// Soft-deleted (`deleted = 1`) entries are excluded.
    pub fn ranked_probe_candidates(&self, ctx: &RankingContext) -> Result<Vec<ProbeCandidate>> {
        let mut records = self.list_records()?;
        records.sort_by(|a, b| {
            score_candidate(b, ctx)
                .partial_cmp(&score_candidate(a, ctx))
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let mut out = Vec::with_capacity(records.len());
        for rec in records {
            let secret = self.get_secret(rec.id)?;
            out.push(ProbeCandidate::from_vault(rec.id, secret));
        }
        Ok(out)
    }

    /// Scans active (non-deleted) vault records and returns the first record whose decrypted
    /// secret matches `secret`, without logging or persisting plaintext.
    pub fn find_record_by_secret(&self, secret: &SecretPassword) -> Result<Option<PasswordRecord>> {
        let state = self.lock_state()?;
        find_record_by_secret_conn(&state.conn, &state.key, secret)
    }

    /// Saves a newly discovered archive password into the vault without creating duplicates or
    /// overwriting unrelated entries that happen to share `suggested_label`.
    ///
    /// - If the exact secret value is already stored in an active record, returns
    ///   `Ok((existing.id, false))`.
    /// - Otherwise, picks a non-colliding label (`suggested_label`, or `suggested_label (2)`,
    ///   `suggested_label (3)`, ... if `suggested_label` is already taken) and inserts a new
    ///   record atomically, returning `Ok((new_id, true))`.
    pub fn save_discovered_password(
        &self,
        suggested_label: &str,
        secret: &SecretPassword,
        tags: &[String],
    ) -> Result<(i64, bool)> {
        let mut state = self.lock_state()?;
        let VaultState { conn, key } = &mut *state;
        let tx = conn
            .transaction()
            .map_err(|e| SealBoxError::Vault(format!("failed to begin save tx: {e}")))?;

        if let Some(existing) = find_record_by_secret_conn(&tx, key, secret)? {
            return Ok((existing.id, false));
        }

        let chosen_label = resolve_discovered_label(&tx, suggested_label)?;
        let now = now_unix_secs();
        let uuid = generate_uuid_v4();
        let tags_json =
            serde_json::to_string(tags).map_err(|e| SealBoxError::Vault(e.to_string()))?;
        let (nonce, ct) = encrypt_bytes(key, secret.expose().as_bytes(), chosen_label.as_bytes())?;

        tx.execute(
            "INSERT INTO passwords (
                 uuid, label, secret_nonce, secret_ct, tags_json, manual_priority,
                 created_unix, updated_unix, updated_at, deleted
             )
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?6, ?6, 0)",
            params![
                uuid,
                chosen_label,
                nonce.as_slice(),
                ct.as_slice(),
                tags_json,
                now
            ],
        )
        .map_err(|e| SealBoxError::Vault(e.to_string()))?;

        let new_id: i64 = tx
            .query_row(
                "SELECT id FROM passwords WHERE label = ?1",
                params![&chosen_label],
                |row| row.get(0),
            )
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;

        tx.commit()
            .map_err(|e| SealBoxError::Vault(format!("failed to commit save tx: {e}")))?;

        Ok((new_id, true))
    }

    /// Soft-deletes an entry by `id`, recording a syncable tombstone (`deleted = 1`) at `now_unix`
    /// and overwriting the stored ciphertext with an empty payload.
    ///
    /// Returns `Ok(true)` if an active entry was tombstoned, or `Ok(false)` if no active entry
    /// matched `id`.
    pub fn delete_password_by_id(&self, id: i64, now_unix: i64) -> Result<bool> {
        let state = self.lock_state()?;
        let VaultState { conn, key } = &*state;
        let label: Option<String> = conn
            .query_row(
                "SELECT label FROM passwords WHERE id = ?1 AND deleted = 0",
                params![id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;

        let Some(label) = label else {
            return Ok(false);
        };

        let (nonce, ct) = encrypt_bytes(key, b"", label.as_bytes())?;
        let updated = conn
            .execute(
                "UPDATE passwords
                 SET secret_nonce = ?1,
                     secret_ct = ?2,
                     tags_json = '[]',
                     manual_priority = 0,
                     success_count = 0,
                     failure_count = 0,
                     last_success_unix = NULL,
                     deleted = 1,
                     updated_at = ?3,
                     updated_unix = ?3
                 WHERE id = ?4 AND deleted = 0",
                params![nonce.as_slice(), ct.as_slice(), now_unix, id],
            )
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;

        Ok(updated > 0)
    }


    pub(super) fn lock_state(&self) -> Result<MutexGuard<'_, VaultState>> {
        self.state
            .lock()
            .map_err(|_| SealBoxError::Vault("vault state mutex poisoned".into()))
    }
}


impl PasswordVault for SqlitePasswordVault {
    fn list_records(&self) -> Result<Vec<PasswordRecord>> {
        let state = self.lock_state()?;
        let conn = &state.conn;
        let mut stmt = conn
            .prepare(
                "SELECT id, label, tags_json, manual_priority, success_count, failure_count, last_success_unix
                 FROM passwords
                 WHERE deleted = 0
                 ORDER BY id ASC",
            )
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                let tags_json: String = row.get(2)?;
                let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
                Ok(PasswordRecord {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    tags,
                    manual_priority: row.get(3)?,
                    success_count: row.get::<_, i64>(4)?.max(0) as u64,
                    failure_count: row.get::<_, i64>(5)?.max(0) as u64,
                    last_success_unix: row.get(6)?,
                })
            })
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| SealBoxError::Vault(e.to_string()))?);
        }
        Ok(out)
    }

    fn get_secret(&self, id: i64) -> Result<SecretPassword> {
        let state = self.lock_state()?;
        let VaultState { conn, key } = &*state;
        let (label, nonce, ct): (String, Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT label, secret_nonce, secret_ct FROM passwords WHERE id = ?1 AND deleted = 0",
                params![id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|e| SealBoxError::Vault(format!("password id {id} not found: {e}")))?;

        decrypt_secret(key, &nonce, &ct, label.as_bytes())
    }

    fn upsert_password(
        &self,
        label: &str,
        secret: &SecretPassword,
        tags: &[String],
        manual_priority: i32,
    ) -> Result<i64> {
        let state = self.lock_state()?;
        let VaultState { conn, key } = &*state;
        let now = now_unix_secs();
        let uuid = generate_uuid_v4();
        let tags_json =
            serde_json::to_string(tags).map_err(|e| SealBoxError::Vault(e.to_string()))?;
        let (nonce, ct) = encrypt_bytes(key, secret.expose().as_bytes(), label.as_bytes())?;

        conn.execute(
            "INSERT INTO passwords (
                 uuid, label, secret_nonce, secret_ct, tags_json, manual_priority,
                 created_unix, updated_unix, updated_at, deleted
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?7, 0)
             ON CONFLICT(label) DO UPDATE SET
               secret_nonce = excluded.secret_nonce,
               secret_ct = excluded.secret_ct,
               tags_json = excluded.tags_json,
               manual_priority = excluded.manual_priority,
               updated_unix = excluded.updated_unix,
               updated_at = excluded.updated_at,
               deleted = 0",
            params![
                uuid,
                label,
                nonce.as_slice(),
                ct.as_slice(),
                tags_json,
                manual_priority,
                now
            ],
        )
        .map_err(|e| SealBoxError::Vault(e.to_string()))?;

        let id: i64 = conn
            .query_row(
                "SELECT id FROM passwords WHERE label = ?1",
                params![label],
                |row| row.get(0),
            )
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;
        Ok(id)
    }

    fn delete_password(&self, id: i64) -> Result<()> {
        self.delete_password_by_id(id, now_unix_secs())?;
        Ok(())
    }

    fn record_outcome(&self, id: i64, succeeded: bool, unix_ts: i64) -> Result<()> {
        let state = self.lock_state()?;
        let conn = &state.conn;
        if succeeded {
            conn.execute(
                "UPDATE passwords
                 SET success_count = success_count + 1,
                     last_success_unix = CASE
                         WHEN last_success_unix IS NULL OR last_success_unix < ?2 THEN ?2
                         ELSE last_success_unix
                     END,
                     updated_unix = ?2,
                     updated_at = CASE WHEN updated_at > ?2 THEN updated_at ELSE ?2 END
                 WHERE id = ?1 AND deleted = 0",
                params![id, unix_ts],
            )
        } else {
            conn.execute(
                "UPDATE passwords
                 SET failure_count = failure_count + 1,
                     updated_unix = ?2,
                     updated_at = CASE WHEN updated_at > ?2 THEN updated_at ELSE ?2 END
                 WHERE id = ?1 AND deleted = 0",
                params![id, unix_ts],
            )
        }
        .map_err(|e| SealBoxError::Vault(e.to_string()))?;
        Ok(())
    }
}


pub(super) fn find_record_by_secret_conn(
    conn: &Connection,
    key: &MasterKey,
    secret: &SecretPassword,
) -> Result<Option<PasswordRecord>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, label, secret_nonce, secret_ct, tags_json, manual_priority,
                    success_count, failure_count, last_success_unix
             FROM passwords
             WHERE deleted = 0
             ORDER BY id ASC",
        )
        .map_err(|e| SealBoxError::Vault(e.to_string()))?;

    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i32>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, Option<i64>>(8)?,
            ))
        })
        .map_err(|e| SealBoxError::Vault(e.to_string()))?;

    for row in rows {
        let (
            id,
            label,
            nonce,
            ct,
            tags_json,
            manual_priority,
            success_count,
            failure_count,
            last_success_unix,
        ) = row.map_err(|e| SealBoxError::Vault(e.to_string()))?;

        let candidate = decrypt_secret(key, &nonce, &ct, label.as_bytes())?;
        if candidate.expose() == secret.expose() {
            let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
            return Ok(Some(PasswordRecord {
                id,
                label,
                tags,
                manual_priority,
                success_count: success_count.max(0) as u64,
                failure_count: failure_count.max(0) as u64,
                last_success_unix,
            }));
        }
    }

    Ok(None)
}

pub(super) fn resolve_discovered_label(conn: &Connection, suggested: &str) -> Result<String> {
    let base = {
        let trimmed = suggested.trim();
        if trimmed.is_empty() {
            "discovered"
        } else {
            trimmed
        }
    };

    let exists = |candidate: &str| -> Result<bool> {
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM passwords WHERE label = ?1",
                params![candidate],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;
        Ok(found.is_some())
    };

    if !exists(base)? {
        return Ok(base.to_string());
    }

    for suffix in 2u32..=100_000 {
        let candidate = format!("{base} ({suffix})");
        if !exists(&candidate)? {
            return Ok(candidate);
        }
    }

    Err(SealBoxError::Vault(format!(
        "unable to allocate unique label for '{base}'"
    )))
}

pub(super) fn resolve_unique_label(conn: &Connection, desired: &str, owner_uuid: &str) -> Result<String> {
    let collides = |candidate: &str| -> Result<bool> {
        let existing_uuid: Option<String> = conn
            .query_row(
                "SELECT uuid FROM passwords WHERE label = ?1",
                params![candidate],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;
        Ok(matches!(existing_uuid, Some(u) if u != owner_uuid))
    };

    if !collides(desired)? {
        return Ok(desired.to_string());
    }

    let short_uuid: String = owner_uuid.chars().take(8).collect();
    let base = format!("{desired} ({short_uuid})");
    if !collides(&base)? {
        return Ok(base);
    }

    for suffix in 2u32..=10_000 {
        let candidate = format!("{base}-{suffix}");
        if !collides(&candidate)? {
            return Ok(candidate);
        }
    }

    Err(SealBoxError::Vault(format!(
        "unable to allocate unique label for '{desired}'"
    )))
}
