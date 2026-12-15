use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, AeadCore, OsRng, Payload, rand_core::RngCore},
};
use argon2::{Algorithm, Argon2, Params, Version};
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    Result, SealBoxError,
    password::{PasswordRecord, PasswordVault, RankingContext, SecretPassword, score_candidate},
    prober::ProbeCandidate,
};

const VAULT_SCHEMA_VERSION: u32 = 2;
const VERIFIER_PLAINTEXT: &[u8] = b"SEALBOX_VAULT_V1_OK";

#[derive(Zeroize, ZeroizeOnDrop)]
struct MasterKey([u8; 32]);

/// Full password entry representation (including soft-delete tombstones) for cross-device sync.
#[derive(Clone)]
pub struct SyncableRecord {
    pub uuid: String,
    pub label: String,
    pub secret: SecretPassword,
    pub tags: Vec<String>,
    pub manual_priority: i32,
    pub success_count: u64,
    pub failure_count: u64,
    pub last_used_unix: Option<i64>,
    pub updated_at: i64,
    pub deleted: bool,
}

impl std::fmt::Debug for SyncableRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncableRecord")
            .field("uuid", &self.uuid)
            .field("label", &self.label)
            .field("secret", &"[REDACTED]")
            .field("tags", &self.tags)
            .field("manual_priority", &self.manual_priority)
            .field("success_count", &self.success_count)
            .field("failure_count", &self.failure_count)
            .field("last_used_unix", &self.last_used_unix)
            .field("updated_at", &self.updated_at)
            .field("deleted", &self.deleted)
            .finish()
    }
}

/// Outcome of applying a single remote [`SyncableRecord`] to a local vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeAction {
    /// A previously unknown live record was inserted.
    Inserted,
    /// An existing record was updated via LWW resolution or monotonic counter merge.
    Updated,
    /// A deletion tombstone was applied (soft-deleting a live entry or storing a new tombstone).
    TombstoneApplied,
    /// No state change was required.
    Unchanged,
}

struct LocalSyncRow {
    id: i64,
    label: String,
    nonce: Vec<u8>,
    ct: Vec<u8>,
    tags_json: String,
    manual_priority: i32,
    success_count: u64,
    failure_count: u64,
    last_used_unix: Option<i64>,
    updated_at: i64,
    deleted: bool,
}

/// Local encrypted password vault backed by bundled SQLite + Argon2id + AES-256-GCM.
///
/// Zero external OpenSSL dependency: compiles cleanly across Windows, macOS, Linux, and Android NDK.
pub struct SqlitePasswordVault {
    conn: Mutex<Connection>,
    key: MasterKey,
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
                    OsRng.fill_bytes(&mut salt);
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
                conn: Mutex::new(conn),
                key,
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
        let conn = self.lock_conn()?;
        Ok(read_schema_version(&conn)?.unwrap_or(0))
    }

    /// Flushes and truncates the SQLite WAL into the main `.sbvault` file.
    ///
    /// Call before copying the database file to external sync storage so all committed
    /// transactions are self-contained inside the single `.sbvault` file.
    pub fn checkpoint(&self) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| SealBoxError::Vault(format!("failed to checkpoint vault WAL: {e}")))?;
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
            out.push(ProbeCandidate {
                record_id: rec.id,
                secret,
            });
        }
        Ok(out)
    }

    /// Scans active (non-deleted) vault records and returns the first record whose decrypted
    /// secret matches `secret`, without logging or persisting plaintext.
    pub fn find_record_by_secret(&self, secret: &SecretPassword) -> Result<Option<PasswordRecord>> {
        let conn = self.lock_conn()?;
        find_record_by_secret_conn(&conn, &self.key, secret)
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
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| SealBoxError::Vault(format!("failed to begin save tx: {e}")))?;

        if let Some(existing) = find_record_by_secret_conn(&tx, &self.key, secret)? {
            return Ok((existing.id, false));
        }

        let chosen_label = resolve_discovered_label(&tx, suggested_label)?;
        let now = now_unix_secs();
        let uuid = generate_uuid_v4();
        let tags_json =
            serde_json::to_string(tags).map_err(|e| SealBoxError::Vault(e.to_string()))?;
        let (nonce, ct) = encrypt_bytes(
            &self.key,
            secret.expose().as_bytes(),
            chosen_label.as_bytes(),
        )?;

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
        let conn = self.lock_conn()?;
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

        let (nonce, ct) = encrypt_bytes(&self.key, b"", label.as_bytes())?;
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

    /// Exports all records (including soft-delete tombstones) for cross-device sync.
    pub fn export_sync_records(&self) -> Result<Vec<SyncableRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT uuid, label, secret_nonce, secret_ct, tags_json, manual_priority,
                        success_count, failure_count, last_success_unix, updated_at, deleted
                 FROM passwords
                 ORDER BY id ASC",
            )
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i32>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, i64>(10)?,
                ))
            })
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (
                uuid,
                label,
                nonce,
                ct,
                tags_json,
                manual_priority,
                success_count,
                failure_count,
                last_used_unix,
                updated_at,
                deleted_int,
            ) = row.map_err(|e| SealBoxError::Vault(e.to_string()))?;

            let deleted = deleted_int != 0;
            let secret = if deleted {
                SecretPassword::new("")
            } else {
                decrypt_secret(&self.key, &nonce, &ct, label.as_bytes())?
            };
            let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();

            out.push(SyncableRecord {
                uuid,
                label,
                secret,
                tags,
                manual_priority,
                success_count: success_count.max(0) as u64,
                failure_count: failure_count.max(0) as u64,
                last_used_unix,
                updated_at,
                deleted,
            });
        }
        Ok(out)
    }

    /// Applies a remote [`SyncableRecord`] to this vault using deterministic conflict resolution.
    ///
    /// - Unknown UUID: inserts the record (or tombstone), disambiguating `label` if another UUID
    ///   already owns the same label.
    /// - Existing UUID: Last-Write-Wins on `updated_at` (with deterministic symmetric tie-breaking
    ///   where tombstones win ties). When entries are not deleted, usage counters (`success_count`,
    ///   `failure_count`, `last_used_unix`) are merged monotonically via `max(...)`.
    pub fn apply_sync_record(&self, rec: &SyncableRecord) -> Result<MergeAction> {
        if rec.uuid.trim().is_empty() {
            return Err(SealBoxError::Vault(
                "sync record uuid cannot be empty".into(),
            ));
        }

        let conn = self.lock_conn()?;
        let existing: Option<LocalSyncRow> = conn
            .query_row(
                "SELECT id, label, secret_nonce, secret_ct, tags_json, manual_priority,
                        success_count, failure_count, last_success_unix, updated_at, deleted
                 FROM passwords
                 WHERE uuid = ?1",
                params![rec.uuid],
                |row| {
                    Ok(LocalSyncRow {
                        id: row.get(0)?,
                        label: row.get(1)?,
                        nonce: row.get(2)?,
                        ct: row.get(3)?,
                        tags_json: row.get(4)?,
                        manual_priority: row.get(5)?,
                        success_count: row.get::<_, i64>(6)?.max(0) as u64,
                        failure_count: row.get::<_, i64>(7)?.max(0) as u64,
                        last_used_unix: row.get(8)?,
                        updated_at: row.get(9)?,
                        deleted: row.get::<_, i64>(10)? != 0,
                    })
                },
            )
            .optional()
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;

        let Some(local) = existing else {
            let resolved_label = resolve_unique_label(&conn, &rec.label, &rec.uuid)?;
            let plaintext: &[u8] = if rec.deleted {
                b""
            } else {
                rec.secret.expose().as_bytes()
            };
            let (nonce, ct) = encrypt_bytes(&self.key, plaintext, resolved_label.as_bytes())?;
            let tags_json = if rec.deleted {
                "[]".to_string()
            } else {
                serde_json::to_string(&rec.tags)
                    .map_err(|e| SealBoxError::Vault(e.to_string()))?
            };
            let (manual_priority, success_count, failure_count, last_used_unix) = if rec.deleted {
                (0, 0, 0, None)
            } else {
                (
                    rec.manual_priority,
                    u64_to_sql_i64(rec.success_count),
                    u64_to_sql_i64(rec.failure_count),
                    rec.last_used_unix,
                )
            };

            conn.execute(
                "INSERT INTO passwords (
                     uuid, label, secret_nonce, secret_ct, tags_json, manual_priority,
                     success_count, failure_count, last_success_unix,
                     created_unix, updated_unix, updated_at, deleted
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?10, ?11)",
                params![
                    rec.uuid,
                    resolved_label,
                    nonce.as_slice(),
                    ct.as_slice(),
                    tags_json,
                    manual_priority,
                    success_count,
                    failure_count,
                    last_used_unix,
                    rec.updated_at,
                    i32::from(rec.deleted),
                ],
            )
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;

            return Ok(if rec.deleted {
                MergeAction::TombstoneApplied
            } else {
                MergeAction::Inserted
            });
        };

        if rec.updated_at > local.updated_at {
            if rec.deleted {
                let resolved_label = if rec.label == local.label {
                    local.label.clone()
                } else {
                    resolve_unique_label(&conn, &rec.label, &rec.uuid)?
                };
                let (nonce, ct) = encrypt_bytes(&self.key, b"", resolved_label.as_bytes())?;
                conn.execute(
                    "UPDATE passwords
                     SET label = ?1,
                         secret_nonce = ?2,
                         secret_ct = ?3,
                         tags_json = '[]',
                         manual_priority = 0,
                         success_count = 0,
                         failure_count = 0,
                         last_success_unix = NULL,
                         deleted = 1,
                         updated_at = ?4,
                         updated_unix = ?4
                     WHERE id = ?5",
                    params![
                        resolved_label,
                        nonce.as_slice(),
                        ct.as_slice(),
                        rec.updated_at,
                        local.id
                    ],
                )
                .map_err(|e| SealBoxError::Vault(e.to_string()))?;

                return Ok(if local.deleted {
                    MergeAction::Unchanged
                } else {
                    MergeAction::TombstoneApplied
                });
            }

            let merged_success = local.success_count.max(rec.success_count);
            let merged_failure = local.failure_count.max(rec.failure_count);
            let merged_last_used = max_opt_i64(local.last_used_unix, rec.last_used_unix);
            let resolved_label = if rec.label == local.label {
                local.label.clone()
            } else {
                resolve_unique_label(&conn, &rec.label, &rec.uuid)?
            };
            let (nonce, ct) = encrypt_bytes(
                &self.key,
                rec.secret.expose().as_bytes(),
                resolved_label.as_bytes(),
            )?;
            let tags_json = serde_json::to_string(&rec.tags)
                .map_err(|e| SealBoxError::Vault(e.to_string()))?;

            conn.execute(
                "UPDATE passwords
                 SET label = ?1,
                     secret_nonce = ?2,
                     secret_ct = ?3,
                     tags_json = ?4,
                     manual_priority = ?5,
                     success_count = ?6,
                     failure_count = ?7,
                     last_success_unix = ?8,
                     updated_at = ?9,
                     updated_unix = ?9,
                     deleted = 0
                 WHERE id = ?10",
                params![
                    resolved_label,
                    nonce.as_slice(),
                    ct.as_slice(),
                    tags_json,
                    rec.manual_priority,
                    u64_to_sql_i64(merged_success),
                    u64_to_sql_i64(merged_failure),
                    merged_last_used,
                    rec.updated_at,
                    local.id,
                ],
            )
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;

            return Ok(MergeAction::Updated);
        }

        if rec.updated_at < local.updated_at {
            if !local.deleted && !rec.deleted {
                let merged_success = local.success_count.max(rec.success_count);
                let merged_failure = local.failure_count.max(rec.failure_count);
                let merged_last_used = max_opt_i64(local.last_used_unix, rec.last_used_unix);
                let counters_changed = merged_success != local.success_count
                    || merged_failure != local.failure_count
                    || merged_last_used != local.last_used_unix;

                if counters_changed {
                    conn.execute(
                        "UPDATE passwords
                         SET success_count = ?1,
                             failure_count = ?2,
                             last_success_unix = ?3
                         WHERE id = ?4",
                        params![
                            u64_to_sql_i64(merged_success),
                            u64_to_sql_i64(merged_failure),
                            merged_last_used,
                            local.id,
                        ],
                    )
                    .map_err(|e| SealBoxError::Vault(e.to_string()))?;
                    return Ok(MergeAction::Updated);
                }
            }
            return Ok(MergeAction::Unchanged);
        }

        // Exact timestamp tie (rec.updated_at == local.updated_at):
        // Deterministic, symmetric tie-breaker so merge(A, B) == merge(B, A).
        if local.deleted {
            return Ok(MergeAction::Unchanged);
        }
        if rec.deleted {
            let resolved_label = if rec.label == local.label {
                local.label.clone()
            } else {
                resolve_unique_label(&conn, &rec.label, &rec.uuid)?
            };
            let (nonce, ct) = encrypt_bytes(&self.key, b"", resolved_label.as_bytes())?;
            conn.execute(
                "UPDATE passwords
                 SET label = ?1,
                     secret_nonce = ?2,
                     secret_ct = ?3,
                     tags_json = '[]',
                     manual_priority = 0,
                     success_count = 0,
                     failure_count = 0,
                     last_success_unix = NULL,
                     deleted = 1
                 WHERE id = ?4",
                params![resolved_label, nonce.as_slice(), ct.as_slice(), local.id],
            )
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;
            return Ok(MergeAction::TombstoneApplied);
        }

        let local_secret =
            decrypt_secret(&self.key, &local.nonce, &local.ct, local.label.as_bytes())?;
        let local_tags: Vec<String> = serde_json::from_str(&local.tags_json).unwrap_or_default();

        let merged_success = local.success_count.max(rec.success_count);
        let merged_failure = local.failure_count.max(rec.failure_count);
        let merged_last_used = max_opt_i64(local.last_used_unix, rec.last_used_unix);
        let counters_changed = merged_success != local.success_count
            || merged_failure != local.failure_count
            || merged_last_used != local.last_used_unix;

        let remote_wins_tie = (
            rec.label.as_str(),
            rec.manual_priority,
            rec.tags.as_slice(),
            rec.secret.expose(),
        ) > (
            local.label.as_str(),
            local.manual_priority,
            local_tags.as_slice(),
            local_secret.expose(),
        );

        if remote_wins_tie {
            let resolved_label = if rec.label == local.label {
                local.label.clone()
            } else {
                resolve_unique_label(&conn, &rec.label, &rec.uuid)?
            };
            let (nonce, ct) = encrypt_bytes(
                &self.key,
                rec.secret.expose().as_bytes(),
                resolved_label.as_bytes(),
            )?;
            let tags_json = serde_json::to_string(&rec.tags)
                .map_err(|e| SealBoxError::Vault(e.to_string()))?;

            conn.execute(
                "UPDATE passwords
                 SET label = ?1,
                     secret_nonce = ?2,
                     secret_ct = ?3,
                     tags_json = ?4,
                     manual_priority = ?5,
                     success_count = ?6,
                     failure_count = ?7,
                     last_success_unix = ?8
                 WHERE id = ?9",
                params![
                    resolved_label,
                    nonce.as_slice(),
                    ct.as_slice(),
                    tags_json,
                    rec.manual_priority,
                    u64_to_sql_i64(merged_success),
                    u64_to_sql_i64(merged_failure),
                    merged_last_used,
                    local.id,
                ],
            )
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;
            return Ok(MergeAction::Updated);
        }

        if counters_changed {
            conn.execute(
                "UPDATE passwords
                 SET success_count = ?1,
                     failure_count = ?2,
                     last_success_unix = ?3
                 WHERE id = ?4",
                params![
                    u64_to_sql_i64(merged_success),
                    u64_to_sql_i64(merged_failure),
                    merged_last_used,
                    local.id,
                ],
            )
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;
            return Ok(MergeAction::Updated);
        }

        Ok(MergeAction::Unchanged)
    }

    /// Atomically synchronizes this vault to match a canonically resolved record set.
    ///
    /// Expects `records` to have already undergone per-UUID LWW/counter merging and global
    /// cross-UUID label collision resolution (all labels in `records` must be unique).
    /// Runs inside a single SQLite transaction and temporarily parks changing labels so
    /// renames, swaps, and collision disambiguations never hit transient `UNIQUE(label)` errors.
    pub(crate) fn apply_canonical_sync_records(
        &self,
        records: &BTreeMap<String, SyncableRecord>,
    ) -> Result<BTreeMap<String, MergeAction>> {
        let mut target_labels: HashSet<&str> = HashSet::with_capacity(records.len());
        for (uuid, rec) in records {
            if uuid.trim().is_empty() || rec.uuid != *uuid {
                return Err(SealBoxError::Vault(
                    "canonical sync record uuid is empty or mismatched".into(),
                ));
            }
            if !target_labels.insert(rec.label.as_str()) {
                return Err(SealBoxError::Vault(format!(
                    "canonical sync snapshot contains duplicate label '{}'",
                    rec.label
                )));
            }
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| SealBoxError::Vault(format!("failed to begin sync tx: {e}")))?;

        let mut existing_by_uuid: HashMap<String, LocalSyncRow> = HashMap::new();
        let mut existing_labels: HashSet<String> = HashSet::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT id, uuid, label, secret_nonce, secret_ct, tags_json, manual_priority,
                            success_count, failure_count, last_success_unix, updated_at, deleted
                     FROM passwords",
                )
                .map_err(|e| SealBoxError::Vault(e.to_string()))?;

            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(1)?,
                        LocalSyncRow {
                            id: row.get(0)?,
                            label: row.get(2)?,
                            nonce: row.get(3)?,
                            ct: row.get(4)?,
                            tags_json: row.get(5)?,
                            manual_priority: row.get(6)?,
                            success_count: row.get::<_, i64>(7)?.max(0) as u64,
                            failure_count: row.get::<_, i64>(8)?.max(0) as u64,
                            last_used_unix: row.get(9)?,
                            updated_at: row.get(10)?,
                            deleted: row.get::<_, i64>(11)? != 0,
                        },
                    ))
                })
                .map_err(|e| SealBoxError::Vault(e.to_string()))?;

            for row in rows {
                let (uuid, local) = row.map_err(|e| SealBoxError::Vault(e.to_string()))?;
                existing_labels.insert(local.label.clone());
                existing_by_uuid.insert(uuid, local);
            }
        }

        enum CanonicalOp<'a> {
            UpdateTombstone {
                id: i64,
                label_changed: bool,
                target: &'a SyncableRecord,
            },
            UpdateFull {
                id: i64,
                label_changed: bool,
                target: &'a SyncableRecord,
            },
            UpdateCounters {
                id: i64,
                target: &'a SyncableRecord,
            },
            Insert {
                target: &'a SyncableRecord,
            },
        }

        let mut actions: BTreeMap<String, MergeAction> = BTreeMap::new();
        let mut ops: Vec<CanonicalOp<'_>> = Vec::new();

        for (uuid, target) in records {
            let Some(local) = existing_by_uuid.get(uuid) else {
                ops.push(CanonicalOp::Insert { target });
                actions.insert(
                    uuid.clone(),
                    if target.deleted {
                        MergeAction::TombstoneApplied
                    } else {
                        MergeAction::Inserted
                    },
                );
                continue;
            };

            if target.deleted {
                let identical_tombstone = local.deleted
                    && local.label == target.label
                    && local.updated_at == target.updated_at
                    && local.tags_json == "[]"
                    && local.manual_priority == 0
                    && local.success_count == 0
                    && local.failure_count == 0
                    && local.last_used_unix.is_none();
                if identical_tombstone {
                    actions.insert(uuid.clone(), MergeAction::Unchanged);
                } else {
                    ops.push(CanonicalOp::UpdateTombstone {
                        id: local.id,
                        label_changed: local.label != target.label,
                        target,
                    });
                    actions.insert(
                        uuid.clone(),
                        if local.deleted {
                            MergeAction::Updated
                        } else {
                            MergeAction::TombstoneApplied
                        },
                    );
                }
                continue;
            }

            if local.deleted {
                ops.push(CanonicalOp::UpdateFull {
                    id: local.id,
                    label_changed: local.label != target.label,
                    target,
                });
                actions.insert(uuid.clone(), MergeAction::Updated);
                continue;
            }

            let local_secret =
                decrypt_secret(&self.key, &local.nonce, &local.ct, local.label.as_bytes())?;
            let local_tags: Vec<String> =
                serde_json::from_str(&local.tags_json).unwrap_or_default();

            let payload_changed = local.label != target.label
                || local.updated_at != target.updated_at
                || local.manual_priority != target.manual_priority
                || local_tags != target.tags
                || local_secret.expose() != target.secret.expose();
            let counters_changed = local.success_count != target.success_count
                || local.failure_count != target.failure_count
                || local.last_used_unix != target.last_used_unix;

            if !payload_changed && !counters_changed {
                actions.insert(uuid.clone(), MergeAction::Unchanged);
            } else if !payload_changed {
                ops.push(CanonicalOp::UpdateCounters {
                    id: local.id,
                    target,
                });
                actions.insert(uuid.clone(), MergeAction::Updated);
            } else {
                ops.push(CanonicalOp::UpdateFull {
                    id: local.id,
                    label_changed: local.label != target.label,
                    target,
                });
                actions.insert(uuid.clone(), MergeAction::Updated);
            }
        }

        if ops.is_empty() {
            return Ok(actions);
        }

        // Step 1: Temporarily park any existing row whose label is changing so final writes
        // can never collide transiently on SQLite's `UNIQUE(label)` constraint (e.g. label swaps
        // or cross-UUID collision disambiguations).
        let mut forbidden_labels: HashSet<String> = existing_labels;
        for rec in records.values() {
            forbidden_labels.insert(rec.label.clone());
        }

        for op in &ops {
            let park_id = match op {
                CanonicalOp::UpdateTombstone {
                    id,
                    label_changed: true,
                    ..
                }
                | CanonicalOp::UpdateFull {
                    id,
                    label_changed: true,
                    ..
                } => Some(*id),
                _ => None,
            };
            if let Some(id) = park_id {
                let mut seq = 0u64;
                let parked = loop {
                    let cand = format!("__sealbox_sync_tmp_{id}_{seq}");
                    if !forbidden_labels.contains(&cand) {
                        break cand;
                    }
                    seq += 1;
                };
                forbidden_labels.insert(parked.clone());
                tx.execute(
                    "UPDATE passwords SET label = ?1 WHERE id = ?2",
                    params![parked, id],
                )
                .map_err(|e| SealBoxError::Vault(e.to_string()))?;
            }
        }

        // Step 2: Apply all final updates and inserts with AES-GCM AAD bound to the final label.
        for op in ops {
            match op {
                CanonicalOp::UpdateTombstone { id, target, .. } => {
                    let (nonce, ct) = encrypt_bytes(&self.key, b"", target.label.as_bytes())?;
                    tx.execute(
                        "UPDATE passwords
                         SET label = ?1,
                             secret_nonce = ?2,
                             secret_ct = ?3,
                             tags_json = '[]',
                             manual_priority = 0,
                             success_count = 0,
                             failure_count = 0,
                             last_success_unix = NULL,
                             deleted = 1,
                             updated_at = ?4,
                             updated_unix = ?4
                         WHERE id = ?5",
                        params![
                            target.label,
                            nonce.as_slice(),
                            ct.as_slice(),
                            target.updated_at,
                            id
                        ],
                    )
                    .map_err(|e| SealBoxError::Vault(e.to_string()))?;
                }
                CanonicalOp::UpdateFull { id, target, .. } => {
                    let (nonce, ct) = encrypt_bytes(
                        &self.key,
                        target.secret.expose().as_bytes(),
                        target.label.as_bytes(),
                    )?;
                    let tags_json = serde_json::to_string(&target.tags)
                        .map_err(|e| SealBoxError::Vault(e.to_string()))?;
                    tx.execute(
                        "UPDATE passwords
                         SET label = ?1,
                             secret_nonce = ?2,
                             secret_ct = ?3,
                             tags_json = ?4,
                             manual_priority = ?5,
                             success_count = ?6,
                             failure_count = ?7,
                             last_success_unix = ?8,
                             updated_at = ?9,
                             updated_unix = ?9,
                             deleted = 0
                         WHERE id = ?10",
                        params![
                            target.label,
                            nonce.as_slice(),
                            ct.as_slice(),
                            tags_json,
                            target.manual_priority,
                            u64_to_sql_i64(target.success_count),
                            u64_to_sql_i64(target.failure_count),
                            target.last_used_unix,
                            target.updated_at,
                            id,
                        ],
                    )
                    .map_err(|e| SealBoxError::Vault(e.to_string()))?;
                }
                CanonicalOp::UpdateCounters { id, target } => {
                    tx.execute(
                        "UPDATE passwords
                         SET success_count = ?1,
                             failure_count = ?2,
                             last_success_unix = ?3
                         WHERE id = ?4",
                        params![
                            u64_to_sql_i64(target.success_count),
                            u64_to_sql_i64(target.failure_count),
                            target.last_used_unix,
                            id,
                        ],
                    )
                    .map_err(|e| SealBoxError::Vault(e.to_string()))?;
                }
                CanonicalOp::Insert { target } => {
                    let plaintext: &[u8] = if target.deleted {
                        b""
                    } else {
                        target.secret.expose().as_bytes()
                    };
                    let (nonce, ct) =
                        encrypt_bytes(&self.key, plaintext, target.label.as_bytes())?;
                    let tags_json = if target.deleted {
                        "[]".to_string()
                    } else {
                        serde_json::to_string(&target.tags)
                            .map_err(|e| SealBoxError::Vault(e.to_string()))?
                    };
                    let (manual_priority, success_count, failure_count, last_used_unix) =
                        if target.deleted {
                            (0, 0, 0, None)
                        } else {
                            (
                                target.manual_priority,
                                u64_to_sql_i64(target.success_count),
                                u64_to_sql_i64(target.failure_count),
                                target.last_used_unix,
                            )
                        };

                    tx.execute(
                        "INSERT INTO passwords (
                             uuid, label, secret_nonce, secret_ct, tags_json, manual_priority,
                             success_count, failure_count, last_success_unix,
                             created_unix, updated_unix, updated_at, deleted
                         )
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?10, ?11)",
                        params![
                            target.uuid,
                            target.label,
                            nonce.as_slice(),
                            ct.as_slice(),
                            tags_json,
                            manual_priority,
                            success_count,
                            failure_count,
                            last_used_unix,
                            target.updated_at,
                            i32::from(target.deleted),
                        ],
                    )
                    .map_err(|e| SealBoxError::Vault(e.to_string()))?;
                }
            }
        }

        tx.commit()
            .map_err(|e| SealBoxError::Vault(format!("failed to commit sync tx: {e}")))?;
        Ok(actions)
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| SealBoxError::Vault("vault connection mutex poisoned".into()))
    }
}

impl PasswordVault for SqlitePasswordVault {
    fn list_records(&self) -> Result<Vec<PasswordRecord>> {
        let conn = self.lock_conn()?;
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
        let conn = self.lock_conn()?;
        let (label, nonce, ct): (String, Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT label, secret_nonce, secret_ct FROM passwords WHERE id = ?1 AND deleted = 0",
                params![id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|e| SealBoxError::Vault(format!("password id {id} not found: {e}")))?;

        decrypt_secret(&self.key, &nonce, &ct, label.as_bytes())
    }

    fn upsert_password(
        &self,
        label: &str,
        secret: &SecretPassword,
        tags: &[String],
        manual_priority: i32,
    ) -> Result<i64> {
        let conn = self.lock_conn()?;
        let now = now_unix_secs();
        let uuid = generate_uuid_v4();
        let tags_json =
            serde_json::to_string(tags).map_err(|e| SealBoxError::Vault(e.to_string()))?;
        let (nonce, ct) = encrypt_bytes(&self.key, secret.expose().as_bytes(), label.as_bytes())?;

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
        let conn = self.lock_conn()?;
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

const SQLITE_SIDECAR_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

fn is_special_sqlite_path(path: &Path) -> bool {
    let raw = path.as_os_str();
    raw.is_empty() || raw == ":memory:"
}

fn vault_sidecar_path(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}

fn reject_vault_file_if_unsafe(path: &Path) -> Result<()> {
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

fn reject_vault_and_sidecars_if_unsafe(path: &Path) -> Result<()> {
    reject_vault_file_if_unsafe(path)?;
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar = vault_sidecar_path(path, suffix);
        reject_vault_file_if_unsafe(&sidecar)?;
    }
    Ok(())
}

#[cfg(unix)]
fn precreate_vault_file_0600(path: &Path) -> Result<bool> {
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
fn set_mode_0600_if_present(path: &Path) -> Result<()> {
    crate::security::enforce_regular_file_mode_0600_if_present(path)
}

fn cleanup_newly_created_vault_files(path: &Path) {
    let _ = std::fs::remove_file(path);
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let _ = std::fs::remove_file(vault_sidecar_path(path, suffix));
    }
}

#[cfg(unix)]
fn enforce_vault_permissions(path: &Path) -> Result<()> {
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

fn read_schema_version(conn: &Connection) -> Result<Option<u32>> {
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

fn migrate_schema(conn: &mut Connection) -> Result<()> {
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

fn find_record_by_secret_conn(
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

fn resolve_discovered_label(conn: &Connection, suggested: &str) -> Result<String> {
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

fn resolve_unique_label(conn: &Connection, desired: &str, owner_uuid: &str) -> Result<String> {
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

fn generate_uuid_v4() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    // RFC 4122 version 4 and variant 10xx
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn max_opt_i64(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn u64_to_sql_i64(val: u64) -> i64 {
    val.min(i64::MAX as u64) as i64
}

fn derive_master_key(password: &[u8], salt: &[u8]) -> Result<MasterKey> {
    // Balanced Argon2id parameters: strong offline brute-force resistance while keeping unlock snappy (<150ms).
    let params = Params::new(32 * 1024, 2, 1, Some(32))
        .map_err(|e| SealBoxError::Vault(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut mk = MasterKey([0u8; 32]);
    if let Err(e) = argon2.hash_password_into(password, salt, &mut mk.0) {
        return Err(SealBoxError::Vault(format!(
            "argon2 key derivation failed: {e}"
        )));
    }
    Ok(mk)
}

fn encrypt_bytes(key: &MasterKey, plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let cipher = Aes256Gcm::new_from_slice(&key.0)
        .map_err(|e| SealBoxError::Vault(format!("cipher init failed: {e}")))?;
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| SealBoxError::Vault("encryption failed".into()))?;
    Ok((nonce.to_vec(), ct))
}

fn decrypt_bytes(key: &MasterKey, nonce_bytes: &[u8], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if nonce_bytes.len() != 12 {
        return Err(SealBoxError::Vault("invalid AES-GCM nonce length".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(&key.0)
        .map_err(|e| SealBoxError::Vault(format!("cipher init failed: {e}")))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| SealBoxError::Vault("decryption failed or data tampered".into()))
}

fn decrypt_secret(
    key: &MasterKey,
    nonce_bytes: &[u8],
    ct: &[u8],
    aad: &[u8],
) -> Result<SecretPassword> {
    let plain = decrypt_bytes(key, nonce_bytes, ct, aad)?;
    match String::from_utf8(plain) {
        Ok(text) => Ok(SecretPassword::new(text)),
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            Err(SealBoxError::Vault("corrupted utf8 secret".into()))
        }
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault_dir(prefix: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sealbox_{prefix}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            seq
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn vault_roundtrip_wrong_master_rejected_and_outcomes_tracked() {
        let dir = temp_vault_dir("vault_test");
        let db_path = dir.join("test.sbvault");

        let master = SecretPassword::new("Master#2026!");
        let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();
        let id = vault
            .upsert_password(
                "site-alpha",
                &SecretPassword::new("archive-pass-123"),
                &["alpha".into()],
                5,
            )
            .unwrap();
        vault.record_outcome(id, true, 1_765_000_000).unwrap();
        assert_eq!(vault.get_secret(id).unwrap().expose(), "archive-pass-123");
        drop(vault);

        // Wrong master password must fail immediately
        let wrong = SecretPassword::new("WrongPass");
        assert!(matches!(
            SqlitePasswordVault::open(&db_path, &wrong),
            Err(SealBoxError::InvalidPassword)
        ));

        // Re-opening with right master succeeds and preserves stats
        let reopened = SqlitePasswordVault::open(&db_path, &master).unwrap();
        let records = reopened.list_records().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].success_count, 1);
        assert_eq!(reopened.get_secret(id).unwrap().expose(), "archive-pass-123");
        drop(reopened);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v1_to_v2_auto_migration_backfills_uuids_and_is_idempotent() {
        let dir = temp_vault_dir("v1_migrate");
        let db_path = dir.join("legacy_v1.sbvault");
        let master = SecretPassword::new("LegacyMaster#1");

        // Build an authentic v1 database (without uuid, updated_at, or deleted columns).
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
                 CREATE TABLE passwords (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     label TEXT NOT NULL UNIQUE,
                     secret_nonce BLOB NOT NULL,
                     secret_ct BLOB NOT NULL,
                     tags_json TEXT NOT NULL,
                     manual_priority INTEGER NOT NULL DEFAULT 0,
                     success_count INTEGER NOT NULL DEFAULT 0,
                     failure_count INTEGER NOT NULL DEFAULT 0,
                     last_success_unix INTEGER,
                     created_unix INTEGER NOT NULL,
                     updated_unix INTEGER NOT NULL
                 );",
            )
            .unwrap();

            let salt = [7u8; 16];
            let key = derive_master_key(master.expose().as_bytes(), &salt).unwrap();
            let (v_nonce, v_ct) = encrypt_bytes(&key, VERIFIER_PLAINTEXT, b"vault_meta").unwrap();
            conn.execute(
                "INSERT INTO vault_meta (key, value) VALUES ('version', ?1)",
                params![1u32.to_le_bytes().as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO vault_meta (key, value) VALUES ('kdf_salt', ?1)",
                params![salt.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO vault_meta (key, value) VALUES ('verifier_nonce', ?1)",
                params![v_nonce.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO vault_meta (key, value) VALUES ('verifier_ct', ?1)",
                params![v_ct.as_slice()],
            )
            .unwrap();

            let (n1, c1) = encrypt_bytes(&key, b"legacy-pass-1", b"legacy-one").unwrap();
            let (n2, c2) = encrypt_bytes(&key, b"legacy-pass-2", b"legacy-two").unwrap();
            conn.execute(
                "INSERT INTO passwords (label, secret_nonce, secret_ct, tags_json, manual_priority, success_count, failure_count, last_success_unix, created_unix, updated_unix)
                 VALUES ('legacy-one', ?1, ?2, '[\"old\"]', 3, 4, 1, 1700000100, 1700000000, 1700000100)",
                params![n1.as_slice(), c1.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO passwords (label, secret_nonce, secret_ct, tags_json, manual_priority, success_count, failure_count, last_success_unix, created_unix, updated_unix)
                 VALUES ('legacy-two', ?1, ?2, '[]', 0, 0, 0, NULL, 1700000000, 1700000200)",
                params![n2.as_slice(), c2.as_slice()],
            )
            .unwrap();
        }

        // Wrong password must fail without migrating the v1 schema.
        assert!(matches!(
            SqlitePasswordVault::open(&db_path, &SecretPassword::new("BadPass")),
            Err(SealBoxError::InvalidPassword)
        ));
        {
            let conn = Connection::open(&db_path).unwrap();
            assert_eq!(read_schema_version(&conn).unwrap(), Some(1));
        }

        // Opening with correct password migrates v1 -> v2 and backfills unique UUID v4s.
        let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();
        assert_eq!(vault.schema_version().unwrap(), 2);

        let exported = vault.export_sync_records().unwrap();
        assert_eq!(exported.len(), 2);
        assert_ne!(exported[0].uuid, exported[1].uuid);
        for rec in &exported {
            assert_eq!(rec.uuid.len(), 36);
            assert_eq!(&rec.uuid[14..15], "4");
            assert!(!rec.deleted);
        }
        assert_eq!(exported[0].label, "legacy-one");
        assert_eq!(exported[0].secret.expose(), "legacy-pass-1");
        assert_eq!(exported[0].updated_at, 1_700_000_100);
        assert_eq!(exported[1].label, "legacy-two");
        assert_eq!(exported[1].secret.expose(), "legacy-pass-2");
        assert_eq!(exported[1].updated_at, 1_700_000_200);

        let uuids_first: Vec<String> = exported.iter().map(|r| r.uuid.clone()).collect();
        drop(vault);

        // Re-opening is idempotent and preserves backfilled UUIDs.
        let reopened = SqlitePasswordVault::open(&db_path, &master).unwrap();
        assert_eq!(reopened.schema_version().unwrap(), 2);
        let uuids_second: Vec<String> = reopened
            .export_sync_records()
            .unwrap()
            .into_iter()
            .map(|r| r.uuid)
            .collect();
        assert_eq!(uuids_first, uuids_second);
        drop(reopened);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn soft_delete_tombstone_excludes_from_list_and_probing_but_exports_for_sync() {
        let dir = temp_vault_dir("soft_delete");
        let db_path = dir.join("tombstone.sbvault");
        let master = SecretPassword::new("MasterKey#2");
        let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();

        let id1 = vault
            .upsert_password(
                "delete-me",
                &SecretPassword::new("secret-to-erase"),
                &["pack".into()],
                10,
            )
            .unwrap();
        let id2 = vault
            .upsert_password(
                "keep-me",
                &SecretPassword::new("secret-to-keep"),
                &["pack".into()],
                1,
            )
            .unwrap();

        assert!(vault.delete_password_by_id(id1, 2_000_000_123).unwrap());
        assert!(!vault.delete_password_by_id(id1, 2_000_000_200).unwrap());

        let listed = vault.list_records().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id2);
        assert_eq!(listed[0].label, "keep-me");

        let candidates = vault
            .ranked_probe_candidates(&RankingContext {
                archive_filename: "pack.7z".into(),
                source_hint: None,
                now_unix: 2_000_000_500,
            })
            .unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].record_id, id2);
        assert_eq!(candidates[0].secret.expose(), "secret-to-keep");

        assert!(vault.get_secret(id1).is_err());

        let exported = vault.export_sync_records().unwrap();
        assert_eq!(exported.len(), 2);
        let tomb = exported.iter().find(|r| r.label == "delete-me").unwrap();
        assert!(tomb.deleted);
        assert_eq!(tomb.updated_at, 2_000_000_123);
        assert!(tomb.secret.is_empty());
        drop(vault);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn syncable_record_debug_never_prints_plaintext_secret() {
        let rec = SyncableRecord {
            uuid: "11111111-1111-4111-8111-111111111111".into(),
            label: "private-archive".into(),
            secret: SecretPassword::new("ULTRA_SENSITIVE_PLAINTEXT_999"),
            tags: vec!["tag".into()],
            manual_priority: 5,
            success_count: 2,
            failure_count: 1,
            last_used_unix: Some(1_765_000_000),
            updated_at: 1_765_000_000,
            deleted: false,
        };
        let rendered = format!("{rec:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("ULTRA_SENSITIVE_PLAINTEXT_999"));
    }

    #[test]
    fn apply_sync_record_lww_monotonic_counters_and_label_collision() {
        let dir = temp_vault_dir("apply_sync");
        let db_path = dir.join("apply.sbvault");
        let master = SecretPassword::new("MasterKey#3");
        let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();

        let uuid_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string();
        let rec_v1 = SyncableRecord {
            uuid: uuid_a.clone(),
            label: "shared-label".into(),
            secret: SecretPassword::new("pass-v1"),
            tags: vec!["v1".into()],
            manual_priority: 1,
            success_count: 5,
            failure_count: 2,
            last_used_unix: Some(1_000),
            updated_at: 1_000,
            deleted: false,
        };
        assert_eq!(
            vault.apply_sync_record(&rec_v1).unwrap(),
            MergeAction::Inserted
        );

        // Older remote record with higher failure_count: keeps local payload, absorbs monotonic counter.
        let rec_older_higher_fail = SyncableRecord {
            uuid: uuid_a.clone(),
            label: "stale-label".into(),
            secret: SecretPassword::new("stale-pass"),
            tags: vec!["stale".into()],
            manual_priority: -5,
            success_count: 1,
            failure_count: 9,
            last_used_unix: Some(900),
            updated_at: 900,
            deleted: false,
        };
        assert_eq!(
            vault.apply_sync_record(&rec_older_higher_fail).unwrap(),
            MergeAction::Updated
        );
        let after_older = vault.export_sync_records().unwrap();
        assert_eq!(after_older[0].label, "shared-label");
        assert_eq!(after_older[0].secret.expose(), "pass-v1");
        assert_eq!(after_older[0].success_count, 5);
        assert_eq!(after_older[0].failure_count, 9);

        // Newer remote record with lower counters: updates payload, preserves max counters.
        let rec_v2 = SyncableRecord {
            uuid: uuid_a.clone(),
            label: "shared-label".into(),
            secret: SecretPassword::new("pass-v2"),
            tags: vec!["v2".into()],
            manual_priority: 7,
            success_count: 2,
            failure_count: 1,
            last_used_unix: Some(1_500),
            updated_at: 2_000,
            deleted: false,
        };
        assert_eq!(
            vault.apply_sync_record(&rec_v2).unwrap(),
            MergeAction::Updated
        );
        let after_v2 = vault.export_sync_records().unwrap();
        assert_eq!(after_v2[0].secret.expose(), "pass-v2");
        assert_eq!(after_v2[0].manual_priority, 7);
        assert_eq!(after_v2[0].success_count, 5);
        assert_eq!(after_v2[0].failure_count, 9);
        assert_eq!(after_v2[0].last_used_unix, Some(1_500));

        // Different UUID with colliding label must disambiguate cleanly without UNIQUE error.
        let rec_other = SyncableRecord {
            uuid: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into(),
            label: "shared-label".into(),
            secret: SecretPassword::new("other-pass"),
            tags: vec![],
            manual_priority: 0,
            success_count: 0,
            failure_count: 0,
            last_used_unix: None,
            updated_at: 2_100,
            deleted: false,
        };
        assert_eq!(
            vault.apply_sync_record(&rec_other).unwrap(),
            MergeAction::Inserted
        );
        assert_eq!(vault.list_records().unwrap().len(), 2);

        // Newer tombstone deletes uuid_a.
        let tomb = SyncableRecord {
            uuid: uuid_a,
            label: "shared-label".into(),
            secret: SecretPassword::new(""),
            tags: vec![],
            manual_priority: 0,
            success_count: 0,
            failure_count: 0,
            last_used_unix: None,
            updated_at: 3_000,
            deleted: true,
        };
        assert_eq!(
            vault.apply_sync_record(&tomb).unwrap(),
            MergeAction::TombstoneApplied
        );
        assert_eq!(vault.list_records().unwrap().len(), 1);
        drop(vault);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decrypt_secret_roundtrips_utf8_and_rejects_corrupted_non_utf8() {
        let key = MasterKey([0x42u8; 32]);
        let (nonce_ok, ct_ok) = encrypt_bytes(&key, "p@ssw0rd-秘密".as_bytes(), b"lbl").unwrap();
        let secret = decrypt_secret(&key, &nonce_ok, &ct_ok, b"lbl").unwrap();
        assert_eq!(secret.expose(), "p@ssw0rd-秘密");

        let invalid_utf8: &[u8] = &[0xFF, 0xFE, 0xFD, b'S', b'E', b'C', b'R', b'E', b'T'];
        let (nonce_bad, ct_bad) = encrypt_bytes(&key, invalid_utf8, b"lbl").unwrap();
        let err = decrypt_secret(&key, &nonce_bad, &ct_bad, b"lbl").unwrap_err();
        assert!(matches!(err, SealBoxError::Vault(_)));
        assert!(!err.to_string().contains("SECRET"));
    }

    #[cfg(unix)]
    #[test]
    fn vault_and_wal_sidecars_enforce_0600_permissions_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_vault_dir("unix_perms");
        let db_path = dir.join("private.sbvault");
        let master = SecretPassword::new("UnixPerms#2026");

        let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();
        vault
            .upsert_password(
                "secret-entry",
                &SecretPassword::new("top-secret-value"),
                &[],
                1,
            )
            .unwrap();

        let db_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            db_mode, 0o600,
            "newly created vault must be 0600, got {db_mode:04o}"
        );

        for suffix in ["-wal", "-shm"] {
            let mut sidecar_os = db_path.as_os_str().to_os_string();
            sidecar_os.push(suffix);
            let sidecar = std::path::PathBuf::from(sidecar_os);
            if sidecar.exists() {
                let mode = std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode, 0o600,
                    "SQLite sidecar {suffix} must be 0600, got {mode:04o}"
                );
            }
        }

        drop(vault);

        // Re-opening a pre-existing vault with overly permissive mode (0644) must tighten it to 0600.
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let reopened = SqlitePasswordVault::open(&db_path, &master).unwrap();
        let tightened_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            tightened_mode, 0o600,
            "reopened vault must tighten 0644 -> 0600, got {tightened_mode:04o}"
        );
        for suffix in ["-wal", "-shm"] {
            let mut sidecar_os = db_path.as_os_str().to_os_string();
            sidecar_os.push(suffix);
            let sidecar = std::path::PathBuf::from(sidecar_os);
            if sidecar.exists() {
                let mode = std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode, 0o600,
                    "reopened SQLite sidecar {suffix} must be 0600, got {mode:04o}"
                );
            }
        }
        drop(reopened);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_open_rejects_preexisting_sidecar_symlinks_or_reparse_points() {
        let dir = temp_vault_dir("sidecar_reparse_guard");
        let master = SecretPassword::new("SidecarGuard#2026");

        for suffix in ["-wal", "-shm", "-journal"] {
            let sub = dir.join(format!("case_{}", suffix.trim_start_matches('-')));
            std::fs::create_dir_all(&sub).unwrap();
            let db_path = sub.join("secret.sbvault");
            let sidecar = vault_sidecar_path(&db_path, suffix);
            let victim_file = sub.join("victim.txt");
            std::fs::write(&victim_file, b"VICTIM-UNTOUCHED").unwrap();

            #[cfg(unix)]
            std::os::unix::fs::symlink(&victim_file, &sidecar).unwrap();
            #[cfg(windows)]
            {
                let victim_dir = sub.join("victim_dir");
                std::fs::create_dir(&victim_dir).unwrap();
                let mk = std::process::Command::new("cmd")
                    .args([
                        "/C",
                        "mklink",
                        "/J",
                        &sidecar.to_string_lossy(),
                        &victim_dir.to_string_lossy(),
                    ])
                    .output()
                    .expect("spawn mklink /J");
                assert!(mk.status.success(), "mklink /J failed for {suffix}");
            }

            let res = SqlitePasswordVault::open(&db_path, &master);

            #[cfg(windows)]
            let _ = std::fs::remove_dir(&sidecar);
            #[cfg(unix)]
            let _ = std::fs::remove_file(&sidecar);

            let err = res.err();
            assert!(
                matches!(err, Some(SealBoxError::UnsafePath(_))),
                "SqlitePasswordVault::open MUST reject symlink/reparse sidecar {suffix} before open, got: {err:?}"
            );
            assert!(
                !db_path.exists(),
                "must reject sidecar {suffix} before creating vault file"
            );
            assert_eq!(std::fs::read(&victim_file).unwrap(), b"VICTIM-UNTOUCHED");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn vault_open_rejects_fifo_at_db_or_sidecar_without_blocking() {
        let dir = temp_vault_dir("fifo_guard");
        let master = SecretPassword::new("FifoGuard#2026");

        let fifo_db = dir.join("fifo.sbvault");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo_db)
                .status()
                .unwrap()
                .success()
        );
        assert!(matches!(
            SqlitePasswordVault::open(&fifo_db, &master),
            Err(SealBoxError::UnsafePath(_))
        ));

        let db_with_fifo_wal = dir.join("wal_fifo.sbvault");
        let wal_fifo = vault_sidecar_path(&db_with_fifo_wal, "-wal");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&wal_fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(matches!(
            SqlitePasswordVault::open(&db_with_fifo_wal, &master),
            Err(SealBoxError::UnsafePath(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_record_by_secret_matches_active_entries_and_ignores_soft_deleted() {
        let dir = temp_vault_dir("find_by_secret");
        let db_path = dir.join("find.sbvault");
        let master = SecretPassword::new("FindMaster#2026");
        let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();

        let id1 = vault
            .upsert_password(
                "alpha-archive",
                &SecretPassword::new("secret-alpha"),
                &["tag-a".into()],
                3,
            )
            .unwrap();
        let id2 = vault
            .upsert_password(
                "beta-archive",
                &SecretPassword::new("secret-beta"),
                &["tag-b".into()],
                1,
            )
            .unwrap();

        let found_alpha = vault
            .find_record_by_secret(&SecretPassword::new("secret-alpha"))
            .unwrap()
            .expect("must find active alpha secret");
        assert_eq!(found_alpha.id, id1);
        assert_eq!(found_alpha.label, "alpha-archive");
        assert_eq!(found_alpha.tags, vec!["tag-a".to_string()]);
        assert_eq!(found_alpha.manual_priority, 3);

        let found_beta = vault
            .find_record_by_secret(&SecretPassword::new("secret-beta"))
            .unwrap()
            .expect("must find active beta secret");
        assert_eq!(found_beta.id, id2);
        assert_eq!(found_beta.label, "beta-archive");

        assert!(
            vault
                .find_record_by_secret(&SecretPassword::new("not-in-vault"))
                .unwrap()
                .is_none()
        );

        // Soft-deleted records must not be returned by find_record_by_secret.
        assert!(vault.delete_password_by_id(id1, 1_765_000_000).unwrap());
        assert!(
            vault
                .find_record_by_secret(&SecretPassword::new("secret-alpha"))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            vault
                .find_record_by_secret(&SecretPassword::new("secret-beta"))
                .unwrap()
                .expect("beta must remain searchable")
                .id,
            id2
        );

        drop(vault);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_discovered_password_deduplicates_secrets_and_never_overwrites_same_label() {
        let dir = temp_vault_dir("save_discovered");
        let db_path = dir.join("discovered.sbvault");
        let master = SecretPassword::new("DiscoverMaster#2026");
        let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();

        let pass_one = SecretPassword::new("ArchivePass#One!");
        let pass_two = SecretPassword::new("ArchivePass#Two!");
        let pass_three = SecretPassword::new("ArchivePass#Three!");

        // Seed an existing entry under "release.7z".
        let id1 = vault
            .upsert_password("release.7z", &pass_one, &["seed".into()], 5)
            .unwrap();

        // Saving the same secret under a different suggested label must deduplicate (despite
        // random AES-GCM nonces) and return the original record ID with inserted == false.
        let (dedup_id, inserted) = vault
            .save_discovered_password("completely-different.7z", &pass_one, &["auto".into()])
            .unwrap();
        assert_eq!(dedup_id, id1);
        assert!(!inserted);
        assert_eq!(vault.list_records().unwrap().len(), 1);

        // Saving a DIFFERENT secret with the SAME suggested label "release.7z" must NOT overwrite
        // the existing entry; it must allocate "release.7z (2)".
        let (id2, inserted2) = vault
            .save_discovered_password("release.7z", &pass_two, &["discovered".into()])
            .unwrap();
        assert!(inserted2);
        assert_ne!(id2, id1);

        // A third distinct secret sharing "release.7z" must allocate "release.7z (3)".
        let (id3, inserted3) = vault
            .save_discovered_password("release.7z", &pass_three, &[])
            .unwrap();
        assert!(inserted3);
        assert_ne!(id3, id1);
        assert_ne!(id3, id2);

        // Re-discovering pass_two under any label deduplicates back to id2.
        let (dedup2, inserted_again) = vault
            .save_discovered_password("release.7z", &pass_two, &[])
            .unwrap();
        assert_eq!(dedup2, id2);
        assert!(!inserted_again);

        let records = vault.list_records().unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].label, "release.7z");
        assert_eq!(records[1].label, "release.7z (2)");
        assert_eq!(records[1].tags, vec!["discovered".to_string()]);
        assert_eq!(records[2].label, "release.7z (3)");

        // All three secrets must remain intact and decrypt cleanly under their disambiguated AAD labels.
        assert_eq!(vault.get_secret(id1).unwrap().expose(), pass_one.expose());
        assert_eq!(vault.get_secret(id2).unwrap().expose(), pass_two.expose());
        assert_eq!(vault.get_secret(id3).unwrap().expose(), pass_three.expose());

        // Soft-deleting id1 leaves a tombstone on "release.7z"; saving a new secret with
        // suggested_label "release.7z" must avoid the tombstone label cleanly ("release.7z (4)").
        assert!(vault.delete_password_by_id(id1, 1_765_000_500).unwrap());
        let pass_four = SecretPassword::new("ArchivePass#Four!");
        let (id4, inserted4) = vault
            .save_discovered_password("release.7z", &pass_four, &[])
            .unwrap();
        assert!(inserted4);
        let rec4 = vault
            .list_records()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id4)
            .expect("inserted record must exist");
        assert_eq!(rec4.label, "release.7z (4)");
        assert_eq!(vault.get_secret(id4).unwrap().expose(), pass_four.expose());

        // Blank suggested label falls back cleanly and disambiguates on subsequent distinct secrets.
        let (blank_id1, blank_ins1) = vault
            .save_discovered_password("   ", &SecretPassword::new("BlankPass#1"), &[])
            .unwrap();
        let (blank_id2, blank_ins2) = vault
            .save_discovered_password("", &SecretPassword::new("BlankPass#2"), &[])
            .unwrap();
        assert!(blank_ins1);
        assert!(blank_ins2);
        let active = vault.list_records().unwrap();
        assert_eq!(
            active.iter().find(|r| r.id == blank_id1).unwrap().label,
            "discovered"
        );
        assert_eq!(
            active.iter().find(|r| r.id == blank_id2).unwrap().label,
            "discovered (2)"
        );

        drop(vault);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
