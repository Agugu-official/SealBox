use std::collections::{BTreeMap, HashMap, HashSet};

use rusqlite::{OptionalExtension, params};

use crate::{Result, SealBoxError, password::SecretPassword};

use super::crypto::{decrypt_secret, encrypt_bytes, max_opt_i64, u64_to_sql_i64};
use super::store::{SqlitePasswordVault, VaultState, resolve_unique_label};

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


impl SqlitePasswordVault {
    /// Exports all records (including soft-delete tombstones) for cross-device sync.
    pub fn export_sync_records(&self) -> Result<Vec<SyncableRecord>> {
        let state = self.lock_state()?;
        let VaultState { conn, key } = &*state;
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
                decrypt_secret(key, &nonce, &ct, label.as_bytes())?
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

        let state = self.lock_state()?;
        let VaultState { conn, key } = &*state;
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
            let resolved_label = resolve_unique_label(conn, &rec.label, &rec.uuid)?;
            let plaintext: &[u8] = if rec.deleted {
                b""
            } else {
                rec.secret.expose().as_bytes()
            };
            let (nonce, ct) = encrypt_bytes(key, plaintext, resolved_label.as_bytes())?;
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
                    resolve_unique_label(conn, &rec.label, &rec.uuid)?
                };
                let (nonce, ct) = encrypt_bytes(key, b"", resolved_label.as_bytes())?;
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
                resolve_unique_label(conn, &rec.label, &rec.uuid)?
            };
            let (nonce, ct) = encrypt_bytes(
                key,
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
                resolve_unique_label(conn, &rec.label, &rec.uuid)?
            };
            let (nonce, ct) = encrypt_bytes(key, b"", resolved_label.as_bytes())?;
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

        let local_secret = decrypt_secret(key, &local.nonce, &local.ct, local.label.as_bytes())?;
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
                resolve_unique_label(conn, &rec.label, &rec.uuid)?
            };
            let (nonce, ct) = encrypt_bytes(
                key,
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

        let mut state = self.lock_state()?;
        let VaultState { conn, key } = &mut *state;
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
                decrypt_secret(key, &local.nonce, &local.ct, local.label.as_bytes())?;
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
                    let (nonce, ct) = encrypt_bytes(key, b"", target.label.as_bytes())?;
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
                        key,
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
                    let (nonce, ct) = encrypt_bytes(key, plaintext, target.label.as_bytes())?;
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

}
