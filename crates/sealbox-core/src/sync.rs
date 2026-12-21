//! Cross-device encrypted vault synchronization and OS keyring abstractions.
//!
//! All vault payloads remain end-to-end encrypted inside `.sbvault` SQLite files using
//! Argon2id + AES-256-GCM; transport backends (local cloud-synced folders, WebDAV adapters)
//! only ever observe encrypted database bytes.

use std::cmp::{Ordering as CmpOrdering, Reverse};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::{
    Result, SealBoxError,
    password::SecretPassword,
    security::{
        SecureTempDir, create_exclusive_temp_sibling, open_regular_file_read_no_follow,
        reject_if_symlink_or_reparse, sanitize_archive_path,
    },
    vault::{MergeAction, SqlitePasswordVault, SyncableRecord},
};

/// Platform-agnostic abstraction over OS-native secret storage
/// (Windows Credential Manager, macOS Keychain, Linux Secret Service, Android Keystore).
pub trait KeyringProvider: Send + Sync {
    /// Persists the master password associated with `vault_id`.
    fn store_master_key(&self, vault_id: &str, secret: &SecretPassword) -> Result<()>;

    /// Loads the stored master password for `vault_id`, or `Ok(None)` if absent.
    fn load_master_key(&self, vault_id: &str) -> Result<Option<SecretPassword>>;

    /// Deletes any stored master password for `vault_id` (idempotent).
    fn delete_master_key(&self, vault_id: &str) -> Result<()>;
}

/// Thread-safe in-memory [`KeyringProvider`] intended for unit/integration tests.
#[derive(Default)]
pub struct InMemoryKeyring {
    entries: Mutex<HashMap<String, SecretPassword>>,
}

impl InMemoryKeyring {
    pub fn new() -> Self {
        Self::default()
    }
}

impl std::fmt::Debug for InMemoryKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.entries.lock().map_or(0, |m| m.len());
        f.debug_struct("InMemoryKeyring")
            .field("entry_count", &count)
            .finish()
    }
}

impl KeyringProvider for InMemoryKeyring {
    fn store_master_key(&self, vault_id: &str, secret: &SecretPassword) -> Result<()> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| SealBoxError::Vault("in-memory keyring mutex poisoned".into()))?;
        map.insert(vault_id.to_string(), secret.clone());
        Ok(())
    }

    fn load_master_key(&self, vault_id: &str) -> Result<Option<SecretPassword>> {
        let map = self
            .entries
            .lock()
            .map_err(|_| SealBoxError::Vault("in-memory keyring mutex poisoned".into()))?;
        Ok(map.get(vault_id).cloned())
    }

    fn delete_master_key(&self, vault_id: &str) -> Result<()> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| SealBoxError::Vault("in-memory keyring mutex poisoned".into()))?;
        map.remove(vault_id);
        Ok(())
    }
}

/// Fallback [`KeyringProvider`] for headless environments without OS secret storage.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopKeyring;

impl KeyringProvider for NoopKeyring {
    fn store_master_key(&self, _vault_id: &str, _secret: &SecretPassword) -> Result<()> {
        Ok(())
    }

    fn load_master_key(&self, _vault_id: &str) -> Result<Option<SecretPassword>> {
        Ok(None)
    }

    fn delete_master_key(&self, _vault_id: &str) -> Result<()> {
        Ok(())
    }
}

/// Summary counters produced by [`merge_vaults`] and [`sync_vault_with_transport`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeStats {
    pub inserted: usize,
    pub updated_local: usize,
    pub updated_remote: usize,
    pub unchanged: usize,
    pub tombstones_applied: usize,
}

/// Performs a deterministic bidirectional merge between two unlocked `.sbvault` databases.
///
/// Both `local` and `remote` converge to the exact same record set (including soft-delete
/// tombstones, monotonically merged usage counters, and deterministically disambiguated
/// cross-UUID label collisions). The merge is commutative (`merge(A, B) == merge(B, A)`)
/// and running `merge_vaults` again immediately afterward is idempotent
/// (`unchanged == total_records`, all other counters `0`).
pub fn merge_vaults(
    local: &SqlitePasswordVault,
    remote: &SqlitePasswordVault,
) -> Result<MergeStats> {
    let local_map: BTreeMap<String, SyncableRecord> = local
        .export_sync_records()?
        .into_iter()
        .map(|rec| (rec.uuid.clone(), rec))
        .collect();
    let remote_map: BTreeMap<String, SyncableRecord> = remote
        .export_sync_records()?
        .into_iter()
        .map(|rec| (rec.uuid.clone(), rec))
        .collect();

    let all_uuids: BTreeSet<String> = local_map
        .keys()
        .chain(remote_map.keys())
        .cloned()
        .collect();

    // Phase 1: Per-UUID commutative LWW + monotonic counter resolution.
    let mut canonical: BTreeMap<String, SyncableRecord> = BTreeMap::new();
    for uuid in &all_uuids {
        let merged = match (local_map.get(uuid), remote_map.get(uuid)) {
            (Some(l), Some(r)) => merge_sync_record_pair(l, r),
            (Some(l), None) => normalize_sync_record(l),
            (None, Some(r)) => normalize_sync_record(r),
            (None, None) => continue,
        };
        canonical.insert(uuid.clone(), merged);
    }

    // Phase 2: Resolve cross-UUID label collisions deterministically across the merged union
    // before mutating either vault, guaranteeing order-independent convergence and idempotency.
    resolve_merged_label_collisions(&mut canonical)?;

    // Phase 3: Apply the identical canonical record set atomically to both vaults.
    let local_actions = local.apply_canonical_sync_records(&canonical)?;
    let remote_actions = remote.apply_canonical_sync_records(&canonical)?;

    let mut stats = MergeStats::default();
    for uuid in &all_uuids {
        let local_action = local_actions
            .get(uuid)
            .copied()
            .unwrap_or(MergeAction::Unchanged);
        let remote_action = remote_actions
            .get(uuid)
            .copied()
            .unwrap_or(MergeAction::Unchanged);

        match local_action {
            MergeAction::Inserted => stats.inserted += 1,
            MergeAction::Updated => stats.updated_local += 1,
            MergeAction::TombstoneApplied => stats.tombstones_applied += 1,
            MergeAction::Unchanged => {}
        }
        match remote_action {
            MergeAction::Inserted => stats.inserted += 1,
            MergeAction::Updated => stats.updated_remote += 1,
            MergeAction::TombstoneApplied => stats.tombstones_applied += 1,
            MergeAction::Unchanged => {}
        }
        if local_action == MergeAction::Unchanged && remote_action == MergeAction::Unchanged {
            stats.unchanged += 1;
        }
    }

    Ok(stats)
}

fn normalize_sync_record(rec: &SyncableRecord) -> SyncableRecord {
    if rec.deleted {
        SyncableRecord {
            uuid: rec.uuid.clone(),
            label: rec.label.clone(),
            secret: SecretPassword::new(""),
            tags: Vec::new(),
            manual_priority: 0,
            success_count: 0,
            failure_count: 0,
            last_used_unix: None,
            updated_at: rec.updated_at,
            deleted: true,
        }
    } else {
        rec.clone()
    }
}

fn max_opt_i64(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// Commutatively merges two versions of the same UUID (`merge(a, b) == merge(b, a)`).
fn merge_sync_record_pair(a: &SyncableRecord, b: &SyncableRecord) -> SyncableRecord {
    let a = normalize_sync_record(a);
    let b = normalize_sync_record(b);

    let merge_live_counters = |winner: SyncableRecord, loser: &SyncableRecord| -> SyncableRecord {
        if loser.deleted {
            winner
        } else {
            SyncableRecord {
                success_count: winner.success_count.max(loser.success_count),
                failure_count: winner.failure_count.max(loser.failure_count),
                last_used_unix: max_opt_i64(winner.last_used_unix, loser.last_used_unix),
                ..winner
            }
        }
    };

    match a.updated_at.cmp(&b.updated_at) {
        CmpOrdering::Greater => {
            if a.deleted {
                a
            } else {
                merge_live_counters(a, &b)
            }
        }
        CmpOrdering::Less => {
            if b.deleted {
                b
            } else {
                merge_live_counters(b, &a)
            }
        }
        CmpOrdering::Equal => match (a.deleted, b.deleted) {
            (true, true) => {
                // Both are tombstones at the same timestamp; pick lexicographically larger label
                // so disambiguated labels ("label (<short>)") beat original "label" symmetrically.
                if a.label >= b.label { a } else { b }
            }
            (true, false) => a,
            (false, true) => b,
            (false, false) => {
                let a_wins = (
                    a.label.as_str(),
                    a.manual_priority,
                    a.tags.as_slice(),
                    a.secret.expose(),
                ) >= (
                    b.label.as_str(),
                    b.manual_priority,
                    b.tags.as_slice(),
                    b.secret.expose(),
                );
                if a_wins {
                    merge_live_counters(a, &b)
                } else {
                    merge_live_counters(b, &a)
                }
            }
        },
    }
}

/// Resolves cross-UUID `label` collisions deterministically over the merged record union.
///
/// Priority order for retaining the unadorned label:
/// 1. Live record beats soft-deleted tombstone (`deleted == false` before `true`)
/// 2. Newer `updated_at` wins (`updated_at DESC`)
/// 3. Lexicographically smaller `uuid` breaks ties (`uuid ASC`)
///
/// Records whose labels are already unique in the union are never renamed. Colliding losers
/// are disambiguated in the same canonical order via `"<label> (<uuid[..8]>)"` (with `-2`, `-3`, ...
/// fallback if that candidate is already reserved).
fn resolve_merged_label_collisions(merged: &mut BTreeMap<String, SyncableRecord>) -> Result<()> {
    let mut by_label: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (uuid, rec) in merged.iter() {
        by_label
            .entry(rec.label.clone())
            .or_default()
            .push(uuid.clone());
    }

    let priority_key = |uuid: &str, map: &BTreeMap<String, SyncableRecord>| {
        let rec = &map[uuid];
        (rec.deleted, Reverse(rec.updated_at), uuid.to_string())
    };

    let mut used_labels: HashSet<String> = HashSet::with_capacity(merged.len());
    let mut losers: Vec<String> = Vec::new();

    for (label, mut uuids) in by_label {
        if uuids.len() == 1 {
            used_labels.insert(label);
            continue;
        }
        uuids.sort_by_key(|a| priority_key(a, merged));
        used_labels.insert(label);
        losers.extend(uuids.into_iter().skip(1));
    }

    if losers.is_empty() {
        return Ok(());
    }

    losers.sort_by_key(|a| priority_key(a, merged));

    for uuid in losers {
        let desired = merged[&uuid].label.clone();
        let short_uuid: String = uuid.chars().take(8).collect();
        let base = format!("{desired} ({short_uuid})");
        let resolved = if !used_labels.contains(&base) {
            base
        } else {
            let mut allocated = None;
            for suffix in 2u32..=10_000 {
                let candidate = format!("{base}-{suffix}");
                if !used_labels.contains(&candidate) {
                    allocated = Some(candidate);
                    break;
                }
            }
            allocated.ok_or_else(|| {
                SealBoxError::Vault(format!("unable to allocate unique label for '{desired}'"))
            })?
        };

        used_labels.insert(resolved.clone());
        if let Some(rec) = merged.get_mut(&uuid) {
            rec.label = resolved;
        }
    }

    Ok(())
}

/// Transport backend responsible for transferring encrypted `.sbvault` files to/from remote storage.
pub trait SyncTransport: Send + Sync {
    /// Copies the remote encrypted vault file into `dest`.
    ///
    /// Returns `Ok(true)` if a remote vault existed and was copied into `dest`,
    /// or `Ok(false)` if no remote vault has been published yet.
    fn pull_remote_copy(&self, dest: &Path) -> Result<bool>;

    /// Publishes the merged encrypted vault file at `src` to the remote backend.
    fn push_merged_copy(&self, src: &Path) -> Result<()>;
}

/// Sync transport backed by a local cloud-synced folder (OneDrive, iCloud Drive, Dropbox, Syncthing).
///
/// Writes go to a sibling temporary file with `sync_all()` followed by an atomic rename so
/// cloud sync daemons never observe half-written SQLite files.
#[derive(Debug, Clone)]
pub struct LocalFolderSyncTransport {
    sync_dir: PathBuf,
    vault_filename: String,
}

impl LocalFolderSyncTransport {
    /// Creates a transport targeting `sync_dir / vault_filename`.
    pub fn new(sync_dir: impl Into<PathBuf>, vault_filename: impl Into<String>) -> Self {
        Self {
            sync_dir: sync_dir.into(),
            vault_filename: vault_filename.into(),
        }
    }

    /// Returns the destination path of the remote vault file inside `sync_dir`.
    pub fn remote_path(&self) -> PathBuf {
        self.sync_dir.join(&self.vault_filename)
    }

    fn validated_target_path(&self) -> Result<PathBuf> {
        validate_single_filename(&self.vault_filename)?;
        Ok(self.sync_dir.join(&self.vault_filename))
    }
}

impl SyncTransport for LocalFolderSyncTransport {
    fn pull_remote_copy(&self, dest: &Path) -> Result<bool> {
        let remote = self.validated_target_path()?;
        reject_if_symlink_or_reparse(&remote)?;
        let mut reader = match open_regular_file_read_no_follow(&remote) {
            Ok(file) => file,
            Err(SealBoxError::NotFound(_)) => return Ok(false),
            Err(err) => return Err(err),
        };

        reject_if_symlink_or_reparse(dest)?;
        ensure_parent_dir(dest)?;

        let (temp_path, mut writer) = create_exclusive_temp_sibling(dest, "syncpull", true)?;
        let copy_res = copy_and_sync_0600(&mut reader, &mut writer);
        drop(writer);
        if let Err(err) = copy_res {
            let _ = fs::remove_file(&temp_path);
            return Err(err.into());
        }

        if let Err(err) = reject_if_symlink_or_reparse(dest) {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&temp_path, dest) {
            let _ = fs::remove_file(&temp_path);
            return Err(err.into());
        }
        Ok(true)
    }

    fn push_merged_copy(&self, src: &Path) -> Result<()> {
        let target = self.validated_target_path()?;
        fs::create_dir_all(&self.sync_dir)?;
        reject_if_symlink_or_reparse(&target)?;

        let mut reader = open_regular_file_read_no_follow(src)?;
        let (temp_path, mut writer) = create_exclusive_temp_sibling(&target, "syncpush", true)?;

        let copy_res = copy_and_sync_0600(&mut reader, &mut writer);
        drop(writer);
        if let Err(err) = copy_res {
            let _ = fs::remove_file(&temp_path);
            return Err(err.into());
        }

        if let Err(err) = reject_if_symlink_or_reparse(&target) {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&temp_path, &target) {
            let _ = fs::remove_file(&temp_path);
            return Err(err.into());
        }

        Ok(())
    }
}

fn copy_and_sync_0600(reader: &mut fs::File, writer: &mut fs::File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        writer.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    std::io::copy(reader, writer)?;
    writer.sync_all()
}

/// Configuration for WebDAV-backed encrypted vault sync, consumed by desktop/mobile HTTP adapters.
///
/// Credentials (WebDAV password or bearer token) are intentionally excluded from this struct
/// and should be stored via a [`KeyringProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebDavSyncConfig {
    pub endpoint_url: String,
    pub username: String,
    pub remote_path: String,
}

impl WebDavSyncConfig {
    /// Validates that `endpoint_url` uses HTTP(S) and `remote_path` has no traversal segments.
    pub fn validate(&self) -> Result<()> {
        let url = self.endpoint_url.trim();
        if !(url.starts_with("https://") || url.starts_with("http://"))
            || url.chars().any(char::is_whitespace)
        {
            return Err(SealBoxError::Vault(
                "WebDAV endpoint_url must be a valid http:// or https:// URL".into(),
            ));
        }

        let trimmed_path = self.remote_path.trim();
        if trimmed_path.is_empty() || trimmed_path.contains('\0') {
            return Err(SealBoxError::UnsafePath(self.remote_path.clone()));
        }
        for segment in trimmed_path.split(['/', '\\']) {
            if segment == ".." {
                return Err(SealBoxError::UnsafePath(self.remote_path.clone()));
            }
        }

        Ok(())
    }

    /// Combines `endpoint_url` and `remote_path` into a normalized target WebDAV URL.
    pub fn full_url(&self) -> Result<String> {
        self.validate()?;
        let base = self.endpoint_url.trim().trim_end_matches('/');
        let rel = self
            .remote_path
            .trim()
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        if rel.is_empty() {
            return Err(SealBoxError::UnsafePath(self.remote_path.clone()));
        }
        Ok(format!("{base}/{rel}"))
    }
}

/// Synchronizes a local encrypted vault at `local_path` with a remote [`SyncTransport`].
///
/// Workflow:
/// 1. Pulls a temporary staging copy of the remote vault (if present).
/// 2. Unlocks and merges local + remote vaults deterministically via [`merge_vaults`].
/// 3. Checkpoints the local SQLite WAL and closes handles so the single `.sbvault` file
///    contains all committed data.
/// 4. Atomically publishes the merged `.sbvault` back through `transport`.
pub fn sync_vault_with_transport(
    local_path: &Path,
    master_password: &SecretPassword,
    transport: &dyn SyncTransport,
) -> Result<MergeStats> {
    let staging_dir = SecureTempDir::with_prefix("sync")?;
    let staging_vault_path = staging_dir.path().join("remote.sbvault");
    let has_remote = transport.pull_remote_copy(&staging_vault_path)?;

    if !has_remote {
        ensure_parent_dir(local_path)?;
        let local = SqlitePasswordVault::open(local_path, master_password)?;
        let records = local.export_sync_records()?;
        let mut stats = MergeStats::default();
        for rec in &records {
            if rec.deleted {
                stats.tombstones_applied += 1;
            } else {
                stats.inserted += 1;
            }
        }
        let _ = local.checkpoint();
        let upload_snapshot = staging_dir.path().join("merged_upload.sbvault");
        local.export_snapshot_to(&upload_snapshot)?;
        drop(local);

        transport.push_merged_copy(&upload_snapshot)?;
        return Ok(stats);
    }

    // Unlock remote first so an invalid master password fails fast before creating/modifying local_path.
    let remote = SqlitePasswordVault::open(&staging_vault_path, master_password)?;
    ensure_parent_dir(local_path)?;
    let local = SqlitePasswordVault::open(local_path, master_password)?;

    let stats = merge_vaults(&local, &remote)?;

    let _ = local.checkpoint();
    let upload_snapshot = staging_dir.path().join("merged_upload.sbvault");
    local.export_snapshot_to(&upload_snapshot)?;
    drop(remote);
    drop(local);

    transport.push_merged_copy(&upload_snapshot)?;
    Ok(stats)
}

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn validate_single_filename(name: &str) -> Result<()> {
    if name.contains('/') || name.contains('\\') {
        return Err(SealBoxError::UnsafePath(name.to_string()));
    }
    let sanitized = sanitize_archive_path(name)?;
    let mut comps = sanitized.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(part)), None) if part.to_str() == Some(name) => Ok(()),
        _ => Err(SealBoxError::UnsafePath(name.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::password::PasswordVault;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_sync_dir(prefix: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sealbox_sync_{prefix}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn keyring_in_memory_and_noop_behavior() {
        let keyring = InMemoryKeyring::new();
        let secret = SecretPassword::new("TOP_SECRET_MASTER_KEY_777");

        assert!(keyring.load_master_key("default").unwrap().is_none());
        keyring.store_master_key("default", &secret).unwrap();

        let debug_repr = format!("{keyring:?}");
        assert!(!debug_repr.contains("TOP_SECRET_MASTER_KEY_777"));
        assert!(debug_repr.contains("entry_count: 1"));

        let loaded = keyring.load_master_key("default").unwrap().unwrap();
        assert_eq!(loaded.expose(), "TOP_SECRET_MASTER_KEY_777");

        keyring.delete_master_key("default").unwrap();
        assert!(keyring.load_master_key("default").unwrap().is_none());

        let noop = NoopKeyring;
        noop.store_master_key("default", &secret).unwrap();
        assert!(noop.load_master_key("default").unwrap().is_none());
        noop.delete_master_key("default").unwrap();
    }

    #[test]
    fn merge_vaults_bidirectional_conflict_resolution_and_idempotency() {
        let dir = temp_sync_dir("bidir");
        let master = SecretPassword::new("SharedMaster#2026");
        let local = SqlitePasswordVault::open(dir.join("local.sbvault"), &master).unwrap();
        let remote = SqlitePasswordVault::open(dir.join("remote.sbvault"), &master).unwrap();

        // 1. Shared UUID where remote is newer, but local has higher success_count.
        let u_remote_wins = "11111111-1111-4111-8111-111111111111".to_string();
        local
            .apply_sync_record(&SyncableRecord {
                uuid: u_remote_wins.clone(),
                label: "archive-a".into(),
                secret: SecretPassword::new("old-local-pass"),
                tags: vec!["local".into()],
                manual_priority: 1,
                success_count: 8,
                failure_count: 1,
                last_used_unix: Some(1_000),
                updated_at: 1_000,
                deleted: false,
            })
            .unwrap();
        remote
            .apply_sync_record(&SyncableRecord {
                uuid: u_remote_wins.clone(),
                label: "archive-a".into(),
                secret: SecretPassword::new("new-remote-pass"),
                tags: vec!["remote".into()],
                manual_priority: 9,
                success_count: 3,
                failure_count: 4,
                last_used_unix: Some(1_900),
                updated_at: 2_000,
                deleted: false,
            })
            .unwrap();

        // 2. Shared UUID where local is newer, but remote has higher counters.
        let u_local_wins = "22222222-2222-4222-8222-222222222222".to_string();
        local
            .apply_sync_record(&SyncableRecord {
                uuid: u_local_wins.clone(),
                label: "archive-b".into(),
                secret: SecretPassword::new("new-local-pass"),
                tags: vec!["fresh".into()],
                manual_priority: 5,
                success_count: 2,
                failure_count: 0,
                last_used_unix: Some(2_900),
                updated_at: 3_000,
                deleted: false,
            })
            .unwrap();
        remote
            .apply_sync_record(&SyncableRecord {
                uuid: u_local_wins.clone(),
                label: "archive-b".into(),
                secret: SecretPassword::new("old-remote-pass"),
                tags: vec!["stale".into()],
                manual_priority: 0,
                success_count: 11,
                failure_count: 6,
                last_used_unix: Some(1_500),
                updated_at: 1_500,
                deleted: false,
            })
            .unwrap();

        // 3. Shared UUID tombstoned locally at newer timestamp.
        let u_deleted = "33333333-3333-4333-8333-333333333333".to_string();
        local
            .apply_sync_record(&SyncableRecord {
                uuid: u_deleted.clone(),
                label: "archive-c".into(),
                secret: SecretPassword::new(""),
                tags: vec![],
                manual_priority: 0,
                success_count: 0,
                failure_count: 0,
                last_used_unix: None,
                updated_at: 4_000,
                deleted: true,
            })
            .unwrap();
        remote
            .apply_sync_record(&SyncableRecord {
                uuid: u_deleted.clone(),
                label: "archive-c".into(),
                secret: SecretPassword::new("should-be-erased"),
                tags: vec![],
                manual_priority: 0,
                success_count: 1,
                failure_count: 0,
                last_used_unix: Some(1_000),
                updated_at: 1_000,
                deleted: false,
            })
            .unwrap();

        // 4. Local-only and remote-only entries.
        let u_local_only = "44444444-4444-4444-8444-444444444444".to_string();
        local
            .apply_sync_record(&SyncableRecord {
                uuid: u_local_only.clone(),
                label: "only-local".into(),
                secret: SecretPassword::new("pass-local-only"),
                tags: vec![],
                manual_priority: 0,
                success_count: 1,
                failure_count: 0,
                last_used_unix: Some(500),
                updated_at: 500,
                deleted: false,
            })
            .unwrap();
        let u_remote_only = "55555555-5555-4555-8555-555555555555".to_string();
        remote
            .apply_sync_record(&SyncableRecord {
                uuid: u_remote_only.clone(),
                label: "only-remote".into(),
                secret: SecretPassword::new("pass-remote-only"),
                tags: vec![],
                manual_priority: 0,
                success_count: 2,
                failure_count: 0,
                last_used_unix: Some(600),
                updated_at: 600,
                deleted: false,
            })
            .unwrap();

        let stats = merge_vaults(&local, &remote).unwrap();
        assert_eq!(stats.inserted, 2);
        assert_eq!(stats.updated_local, 2);
        assert_eq!(stats.updated_remote, 2);
        assert_eq!(stats.tombstones_applied, 1);
        assert_eq!(stats.unchanged, 0);

        // Both vaults must have converged to identical live records and counters.
        assert_eq!(local.list_records().unwrap().len(), 4);
        assert_eq!(remote.list_records().unwrap().len(), 4);

        let local_all: BTreeMap<String, SyncableRecord> = local
            .export_sync_records()
            .unwrap()
            .into_iter()
            .map(|r| (r.uuid.clone(), r))
            .collect();
        let remote_all: BTreeMap<String, SyncableRecord> = remote
            .export_sync_records()
            .unwrap()
            .into_iter()
            .map(|r| (r.uuid.clone(), r))
            .collect();

        for uuid in [
            &u_remote_wins,
            &u_local_wins,
            &u_deleted,
            &u_local_only,
            &u_remote_only,
        ] {
            let l = &local_all[uuid];
            let r = &remote_all[uuid];
            assert_eq!(l.label, r.label);
            assert_eq!(l.secret.expose(), r.secret.expose());
            assert_eq!(l.tags, r.tags);
            assert_eq!(l.manual_priority, r.manual_priority);
            assert_eq!(l.success_count, r.success_count);
            assert_eq!(l.failure_count, r.failure_count);
            assert_eq!(l.last_used_unix, r.last_used_unix);
            assert_eq!(l.updated_at, r.updated_at);
            assert_eq!(l.deleted, r.deleted);
        }

        assert_eq!(local_all[&u_remote_wins].secret.expose(), "new-remote-pass");
        assert_eq!(local_all[&u_remote_wins].success_count, 8);
        assert_eq!(local_all[&u_remote_wins].failure_count, 4);

        assert_eq!(local_all[&u_local_wins].secret.expose(), "new-local-pass");
        assert_eq!(local_all[&u_local_wins].success_count, 11);
        assert_eq!(local_all[&u_local_wins].failure_count, 6);

        assert!(local_all[&u_deleted].deleted);
        assert!(local_all[&u_deleted].secret.is_empty());

        // Second merge must be a complete no-op.
        let second = merge_vaults(&local, &remote).unwrap();
        assert_eq!(
            second,
            MergeStats {
                inserted: 0,
                updated_local: 0,
                updated_remote: 0,
                unchanged: 5,
                tombstones_applied: 0,
            }
        );

        drop(local);
        drop(remote);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_folder_sync_transport_roundtrip_multi_device() {
        let dir = temp_sync_dir("folder_roundtrip");
        let sync_folder = dir.join("cloud_sync");
        let dev_a_path = dir.join("device_a").join("vault.sbvault");
        let dev_b_path = dir.join("device_b").join("vault.sbvault");
        let master = SecretPassword::new("SyncMaster#2026!");
        let transport = LocalFolderSyncTransport::new(&sync_folder, "sealbox.sbvault");

        // Device A initializes vault and pushes to empty cloud folder.
        fs::create_dir_all(dev_a_path.parent().unwrap()).unwrap();
        {
            let dev_a = SqlitePasswordVault::open(&dev_a_path, &master).unwrap();
            dev_a
                .upsert_password(
                    "alpha",
                    &SecretPassword::new("alpha-secret"),
                    &["team".into()],
                    5,
                )
                .unwrap();
        }
        let push_stats = sync_vault_with_transport(&dev_a_path, &master, &transport).unwrap();
        assert_eq!(push_stats.inserted, 1);
        assert!(transport.remote_path().exists());

        // Device B (fresh machine) syncs and receives "alpha".
        let b_pull_stats = sync_vault_with_transport(&dev_b_path, &master, &transport).unwrap();
        assert_eq!(b_pull_stats.inserted, 1);

        // Device B adds "beta" and soft-deletes "alpha" with a newer timestamp, then syncs.
        {
            let dev_b = SqlitePasswordVault::open(&dev_b_path, &master).unwrap();
            let alpha_id = dev_b
                .list_records()
                .unwrap()
                .into_iter()
                .find(|r| r.label == "alpha")
                .unwrap()
                .id;
            assert!(dev_b.delete_password_by_id(alpha_id, i64::MAX / 2).unwrap());
            dev_b
                .upsert_password("beta", &SecretPassword::new("beta-secret"), &[], 2)
                .unwrap();
        }
        sync_vault_with_transport(&dev_b_path, &master, &transport).unwrap();

        // Device A adds "gamma" offline, then syncs (receives "beta" + tombstone for "alpha", pushes "gamma").
        {
            let dev_a = SqlitePasswordVault::open(&dev_a_path, &master).unwrap();
            dev_a
                .upsert_password("gamma", &SecretPassword::new("gamma-secret"), &[], 3)
                .unwrap();
        }
        let a_merge = sync_vault_with_transport(&dev_a_path, &master, &transport).unwrap();
        assert_eq!(a_merge.inserted, 2); // beta into A, gamma into remote
        assert_eq!(a_merge.tombstones_applied, 1); // alpha deleted in A

        // Device B syncs again to pick up "gamma".
        let b_final = sync_vault_with_transport(&dev_b_path, &master, &transport).unwrap();
        assert_eq!(b_final.inserted, 1);

        // No leftover temp or WAL sidecar files in sync folder.
        let sync_entries: Vec<String> = fs::read_dir(&sync_folder)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(sync_entries, vec!["sealbox.sbvault".to_string()]);

        // Verify Device A, Device B, and the published cloud file all agree on ["beta", "gamma"].
        let remote_vault_path = transport.remote_path();
        for path in [&dev_a_path, &dev_b_path, &remote_vault_path] {
            let v = SqlitePasswordVault::open(path, &master).unwrap();
            let labels: Vec<String> = v.list_records().unwrap().into_iter().map(|r| r.label).collect();
            assert_eq!(labels.len(), 2);
            assert!(labels.contains(&"beta".to_string()));
            assert!(labels.contains(&"gamma".to_string()));
            drop(v);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_rejects_wrong_master_password_and_unsafe_transport_filename() {
        let dir = temp_sync_dir("security");
        let sync_folder = dir.join("cloud");
        let dev_a_path = dir.join("a.sbvault");
        let dev_b_path = dir.join("b.sbvault");
        let master = SecretPassword::new("CorrectMaster#1");
        let wrong = SecretPassword::new("WrongMaster#2");

        let transport = LocalFolderSyncTransport::new(&sync_folder, "vault.sbvault");
        {
            let v = SqlitePasswordVault::open(&dev_a_path, &master).unwrap();
            v.upsert_password("k1", &SecretPassword::new("s1"), &[], 0)
                .unwrap();
        }
        sync_vault_with_transport(&dev_a_path, &master, &transport).unwrap();

        // Wrong master password on fresh device B must fail fast without creating dev_b_path.
        assert!(matches!(
            sync_vault_with_transport(&dev_b_path, &wrong, &transport),
            Err(SealBoxError::InvalidPassword)
        ));
        assert!(!dev_b_path.exists());

        // Path traversal filename must be rejected.
        let unsafe_transport = LocalFolderSyncTransport::new(&sync_folder, "../escape.sbvault");
        assert!(matches!(
            unsafe_transport.pull_remote_copy(&dev_b_path),
            Err(SealBoxError::UnsafePath(_))
        ));
        assert!(matches!(
            unsafe_transport.push_merged_copy(&dev_a_path),
            Err(SealBoxError::UnsafePath(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn webdav_sync_config_validation_and_url_building() {
        let cfg = WebDavSyncConfig {
            endpoint_url: "https://dav.example.com/remote.php/dav/files/alice/".into(),
            username: "alice".into(),
            remote_path: "/SealBox/vault.sbvault".into(),
        };
        assert_eq!(
            cfg.full_url().unwrap(),
            "https://dav.example.com/remote.php/dav/files/alice/SealBox/vault.sbvault"
        );

        let bad_scheme = WebDavSyncConfig {
            endpoint_url: "ftp://example.com".into(),
            username: "alice".into(),
            remote_path: "vault.sbvault".into(),
        };
        assert!(bad_scheme.validate().is_err());

        let traversal = WebDavSyncConfig {
            endpoint_url: "https://dav.example.com".into(),
            username: "alice".into(),
            remote_path: "../etc/passwd".into(),
        };
        assert!(matches!(
            traversal.validate(),
            Err(SealBoxError::UnsafePath(_))
        ));
    }

    fn export_by_uuid(vault: &SqlitePasswordVault) -> BTreeMap<String, SyncableRecord> {
        vault
            .export_sync_records()
            .unwrap()
            .into_iter()
            .map(|r| (r.uuid.clone(), r))
            .collect()
    }

    fn assert_vault_maps_equal(
        left: &BTreeMap<String, SyncableRecord>,
        right: &BTreeMap<String, SyncableRecord>,
    ) {
        assert_eq!(left.len(), right.len());
        for (uuid, l) in left {
            let r = right.get(uuid).expect("missing uuid in compared vault");
            assert_eq!(l.label, r.label);
            assert_eq!(l.secret.expose(), r.secret.expose());
            assert_eq!(l.tags, r.tags);
            assert_eq!(l.manual_priority, r.manual_priority);
            assert_eq!(l.success_count, r.success_count);
            assert_eq!(l.failure_count, r.failure_count);
            assert_eq!(l.last_used_unix, r.last_used_unix);
            assert_eq!(l.updated_at, r.updated_at);
            assert_eq!(l.deleted, r.deleted);
        }
    }

    #[test]
    fn merge_vaults_cross_uuid_label_collision_converges_commutatively_and_is_idempotent() {
        let dir = temp_sync_dir("label_collision");
        let master = SecretPassword::new("CollisionMaster#2026");

        let u1 = "11111111-1111-4111-8111-111111111111".to_string();
        let u2 = "22222222-2222-4222-8222-222222222222".to_string();
        let u3 = "33333333-3333-4333-8333-333333333333".to_string();
        let u4 = "44444444-4444-4444-8444-444444444444".to_string();

        let seed_pair = |tag: &str| {
            let va = SqlitePasswordVault::open(dir.join(format!("{tag}_a.sbvault")), &master)
                .unwrap();
            let vb = SqlitePasswordVault::open(dir.join(format!("{tag}_b.sbvault")), &master)
                .unwrap();

            // Collision 1: different timestamps (u2 newer than u1 -> u2 keeps "shared-entry").
            va.apply_sync_record(&SyncableRecord {
                uuid: u1.clone(),
                label: "shared-entry".into(),
                secret: SecretPassword::new("secret-from-a"),
                tags: vec!["a".into()],
                manual_priority: 1,
                success_count: 2,
                failure_count: 0,
                last_used_unix: Some(1_000),
                updated_at: 1_000,
                deleted: false,
            })
            .unwrap();
            vb.apply_sync_record(&SyncableRecord {
                uuid: u2.clone(),
                label: "shared-entry".into(),
                secret: SecretPassword::new("secret-from-b"),
                tags: vec!["b".into()],
                manual_priority: 2,
                success_count: 5,
                failure_count: 1,
                last_used_unix: Some(2_000),
                updated_at: 2_000,
                deleted: false,
            })
            .unwrap();

            // Collision 2: exact equal timestamp (u3 < u4 -> u3 keeps "same-ts").
            va.apply_sync_record(&SyncableRecord {
                uuid: u4.clone(),
                label: "same-ts".into(),
                secret: SecretPassword::new("secret-u4"),
                tags: vec![],
                manual_priority: 0,
                success_count: 0,
                failure_count: 0,
                last_used_unix: None,
                updated_at: 3_000,
                deleted: false,
            })
            .unwrap();
            vb.apply_sync_record(&SyncableRecord {
                uuid: u3.clone(),
                label: "same-ts".into(),
                secret: SecretPassword::new("secret-u3"),
                tags: vec![],
                manual_priority: 0,
                success_count: 0,
                failure_count: 0,
                last_used_unix: None,
                updated_at: 3_000,
                deleted: false,
            })
            .unwrap();

            (va, vb)
        };

        // Merge in forward order: merge(A, B)
        let (a_fwd, b_fwd) = seed_pair("fwd");
        let stats_fwd = merge_vaults(&a_fwd, &b_fwd).unwrap();
        assert_eq!(stats_fwd.inserted, 4);
        assert_eq!(stats_fwd.updated_local, 2); // u1 and u4 renamed in A
        assert_eq!(stats_fwd.updated_remote, 0);
        assert_eq!(stats_fwd.tombstones_applied, 0);
        assert_eq!(stats_fwd.unchanged, 0);

        let map_a_fwd = export_by_uuid(&a_fwd);
        let map_b_fwd = export_by_uuid(&b_fwd);
        assert_vault_maps_equal(&map_a_fwd, &map_b_fwd);

        // Verify canonical winners and disambiguated losers.
        assert_eq!(map_a_fwd[&u2].label, "shared-entry");
        assert_eq!(map_a_fwd[&u1].label, "shared-entry (11111111)");
        assert_eq!(map_a_fwd[&u3].label, "same-ts");
        assert_eq!(map_a_fwd[&u4].label, "same-ts (44444444)");

        // Verify AES-GCM AAD was re-encrypted cleanly for renamed entries on both vaults.
        for vault in [&a_fwd, &b_fwd] {
            for rec in vault.list_records().unwrap() {
                let secret = vault.get_secret(rec.id).unwrap();
                assert!(!secret.is_empty());
            }
        }

        // Second immediate merge must be strictly idempotent (zero mutations).
        let second_fwd = merge_vaults(&a_fwd, &b_fwd).unwrap();
        assert_eq!(
            second_fwd,
            MergeStats {
                inserted: 0,
                updated_local: 0,
                updated_remote: 0,
                unchanged: 4,
                tombstones_applied: 0,
            }
        );
        assert_vault_maps_equal(&export_by_uuid(&a_fwd), &map_a_fwd);
        assert_vault_maps_equal(&export_by_uuid(&b_fwd), &map_b_fwd);

        // Merge in reversed order: merge(B, A) must yield the exact same canonical state.
        let (a_rev, b_rev) = seed_pair("rev");
        let stats_rev = merge_vaults(&b_rev, &a_rev).unwrap();
        assert_eq!(stats_rev.inserted, 4);
        assert_eq!(stats_rev.updated_local, 0);
        assert_eq!(stats_rev.updated_remote, 2); // u1 and u4 renamed in A
        assert_eq!(stats_rev.tombstones_applied, 0);
        assert_eq!(stats_rev.unchanged, 0);

        let map_a_rev = export_by_uuid(&a_rev);
        let map_b_rev = export_by_uuid(&b_rev);
        assert_vault_maps_equal(&map_a_rev, &map_b_rev);
        assert_vault_maps_equal(&map_a_fwd, &map_a_rev);

        drop(a_fwd);
        drop(b_fwd);
        drop(a_rev);
        drop(b_rev);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_vault_with_transport_label_collision_is_order_independent() {
        let dir = temp_sync_dir("transport_collision");
        let master = SecretPassword::new("TransportCollision#2026");
        let u_a = "aaaaaaaa-1111-4111-8111-111111111111".to_string();
        let u_b = "bbbbbbbb-2222-4222-8222-222222222222".to_string();

        let run_scenario = |scenario: &str, a_first: bool| {
            let root = dir.join(scenario);
            fs::create_dir_all(&root).unwrap();
            let cloud = root.join("cloud");
            let path_a = root.join("dev_a.sbvault");
            let path_b = root.join("dev_b.sbvault");
            let transport = LocalFolderSyncTransport::new(&cloud, "vault.sbvault");

            {
                let va = SqlitePasswordVault::open(&path_a, &master).unwrap();
                va.apply_sync_record(&SyncableRecord {
                    uuid: u_a.clone(),
                    label: "bank-archive".into(),
                    secret: SecretPassword::new("pass-device-a"),
                    tags: vec!["dev-a".into()],
                    manual_priority: 1,
                    success_count: 1,
                    failure_count: 0,
                    last_used_unix: Some(1_000),
                    updated_at: 1_000,
                    deleted: false,
                })
                .unwrap();
                let vb = SqlitePasswordVault::open(&path_b, &master).unwrap();
                vb.apply_sync_record(&SyncableRecord {
                    uuid: u_b.clone(),
                    label: "bank-archive".into(),
                    secret: SecretPassword::new("pass-device-b"),
                    tags: vec!["dev-b".into()],
                    manual_priority: 2,
                    success_count: 3,
                    failure_count: 0,
                    last_used_unix: Some(2_000),
                    updated_at: 2_000,
                    deleted: false,
                })
                .unwrap();
            }

            if a_first {
                sync_vault_with_transport(&path_a, &master, &transport).unwrap();
                sync_vault_with_transport(&path_b, &master, &transport).unwrap();
                sync_vault_with_transport(&path_a, &master, &transport).unwrap();
            } else {
                sync_vault_with_transport(&path_b, &master, &transport).unwrap();
                sync_vault_with_transport(&path_a, &master, &transport).unwrap();
                sync_vault_with_transport(&path_b, &master, &transport).unwrap();
            }

            // Extra sync on either device must be a complete no-op.
            let noop_a = sync_vault_with_transport(&path_a, &master, &transport).unwrap();
            assert_eq!(
                noop_a,
                MergeStats {
                    inserted: 0,
                    updated_local: 0,
                    updated_remote: 0,
                    unchanged: 2,
                    tombstones_applied: 0,
                }
            );
            let noop_b = sync_vault_with_transport(&path_b, &master, &transport).unwrap();
            assert_eq!(noop_b, noop_a);

            let va = SqlitePasswordVault::open(&path_a, &master).unwrap();
            let vb = SqlitePasswordVault::open(&path_b, &master).unwrap();
            let vc = SqlitePasswordVault::open(transport.remote_path(), &master).unwrap();
            let ma = export_by_uuid(&va);
            let mb = export_by_uuid(&vb);
            let mc = export_by_uuid(&vc);
            assert_vault_maps_equal(&ma, &mb);
            assert_vault_maps_equal(&ma, &mc);
            ma
        };

        let state_a_first = run_scenario("a_first", true);
        let state_b_first = run_scenario("b_first", false);
        assert_vault_maps_equal(&state_a_first, &state_b_first);
        assert_eq!(state_a_first[&u_b].label, "bank-archive");
        assert_eq!(state_a_first[&u_a].label, "bank-archive (aaaaaaaa)");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_vaults_live_beats_tombstone_cyclic_swap_and_suffix_fallback() {
        let dir = temp_sync_dir("edge_collisions");
        let master = SecretPassword::new("EdgeCases#2026");
        let local = SqlitePasswordVault::open(dir.join("local.sbvault"), &master).unwrap();
        let remote = SqlitePasswordVault::open(dir.join("remote.sbvault"), &master).unwrap();

        // 1. Live record collides with a newer tombstone under a different UUID:
        //    live record keeps unadorned label; tombstone gets disambiguated.
        let u_tomb = "11111111-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string();
        let u_live = "22222222-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string();
        local
            .apply_sync_record(&SyncableRecord {
                uuid: u_tomb.clone(),
                label: "reused-label".into(),
                secret: SecretPassword::new(""),
                tags: vec![],
                manual_priority: 0,
                success_count: 0,
                failure_count: 0,
                last_used_unix: None,
                updated_at: 9_000,
                deleted: true,
            })
            .unwrap();
        remote
            .apply_sync_record(&SyncableRecord {
                uuid: u_live.clone(),
                label: "reused-label".into(),
                secret: SecretPassword::new("live-secret"),
                tags: vec!["active".into()],
                manual_priority: 3,
                success_count: 1,
                failure_count: 0,
                last_used_unix: Some(1_000),
                updated_at: 1_000,
                deleted: false,
            })
            .unwrap();

        // 2. Cyclic label swap across two vaults without UNIQUE constraint failure.
        let u_swap1 = "33333333-cccc-4ccc-8ccc-cccccccccccc".to_string();
        let u_swap2 = "44444444-dddd-4ddd-8ddd-dddddddddddd".to_string();
        local
            .apply_sync_record(&SyncableRecord {
                uuid: u_swap1.clone(),
                label: "swap-a".into(),
                secret: SecretPassword::new("s1-old"),
                tags: vec![],
                manual_priority: 0,
                success_count: 0,
                failure_count: 0,
                last_used_unix: None,
                updated_at: 100,
                deleted: false,
            })
            .unwrap();
        local
            .apply_sync_record(&SyncableRecord {
                uuid: u_swap2.clone(),
                label: "swap-b".into(),
                secret: SecretPassword::new("s2-old"),
                tags: vec![],
                manual_priority: 0,
                success_count: 0,
                failure_count: 0,
                last_used_unix: None,
                updated_at: 100,
                deleted: false,
            })
            .unwrap();
        remote
            .apply_sync_record(&SyncableRecord {
                uuid: u_swap1.clone(),
                label: "swap-b".into(),
                secret: SecretPassword::new("s1-new"),
                tags: vec![],
                manual_priority: 0,
                success_count: 0,
                failure_count: 0,
                last_used_unix: None,
                updated_at: 200,
                deleted: false,
            })
            .unwrap();
        remote
            .apply_sync_record(&SyncableRecord {
                uuid: u_swap2.clone(),
                label: "swap-a".into(),
                secret: SecretPassword::new("s2-new"),
                tags: vec![],
                manual_priority: 0,
                success_count: 0,
                failure_count: 0,
                last_used_unix: None,
                updated_at: 200,
                deleted: false,
            })
            .unwrap();

        // 3. Pre-existing record already owns `"dup (bbbbbbbb)"` so loser falls back to `"-2"`
        //    without bumping the unrelated owner.
        let u_dup_win = "aaaaaaaa-0000-4000-8000-000000000000".to_string();
        let u_dup_lose = "bbbbbbbb-0000-4000-8000-000000000000".to_string();
        let u_preexist = "cccccccc-0000-4000-8000-000000000000".to_string();
        local
            .apply_sync_record(&SyncableRecord {
                uuid: u_dup_win.clone(),
                label: "dup".into(),
                secret: SecretPassword::new("dup-win"),
                tags: vec![],
                manual_priority: 0,
                success_count: 0,
                failure_count: 0,
                last_used_unix: None,
                updated_at: 500,
                deleted: false,
            })
            .unwrap();
        local
            .apply_sync_record(&SyncableRecord {
                uuid: u_preexist.clone(),
                label: "dup (bbbbbbbb)".into(),
                secret: SecretPassword::new("preexist"),
                tags: vec![],
                manual_priority: 0,
                success_count: 0,
                failure_count: 0,
                last_used_unix: None,
                updated_at: 50,
                deleted: false,
            })
            .unwrap();
        remote
            .apply_sync_record(&SyncableRecord {
                uuid: u_dup_lose.clone(),
                label: "dup".into(),
                secret: SecretPassword::new("dup-lose"),
                tags: vec![],
                manual_priority: 0,
                success_count: 0,
                failure_count: 0,
                last_used_unix: None,
                updated_at: 400,
                deleted: false,
            })
            .unwrap();

        merge_vaults(&local, &remote).unwrap();

        let ml = export_by_uuid(&local);
        let mr = export_by_uuid(&remote);
        assert_vault_maps_equal(&ml, &mr);

        assert_eq!(ml[&u_live].label, "reused-label");
        assert!(!ml[&u_live].deleted);
        assert_eq!(ml[&u_tomb].label, "reused-label (11111111)");
        assert!(ml[&u_tomb].deleted);

        assert_eq!(ml[&u_swap1].label, "swap-b");
        assert_eq!(ml[&u_swap1].secret.expose(), "s1-new");
        assert_eq!(ml[&u_swap2].label, "swap-a");
        assert_eq!(ml[&u_swap2].secret.expose(), "s2-new");

        assert_eq!(ml[&u_dup_win].label, "dup");
        assert_eq!(ml[&u_preexist].label, "dup (bbbbbbbb)");
        assert_eq!(ml[&u_dup_lose].label, "dup (bbbbbbbb)-2");

        // Second merge must be completely idempotent.
        let second = merge_vaults(&local, &remote).unwrap();
        assert_eq!(
            second,
            MergeStats {
                inserted: 0,
                updated_local: 0,
                updated_remote: 0,
                unchanged: 7,
                tombstones_applied: 0,
            }
        );

        drop(local);
        drop(remote);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_single_filename_rejects_traversal_devices_ads_trailing_and_bidi() {
        for valid in [
            "sealbox.sbvault",
            "vault-2026_v2.sbvault",
            ".hidden.sbvault",
            "密码本.sbvault",
        ] {
            assert!(
                validate_single_filename(valid).is_ok(),
                "expected valid filename '{valid}' to pass"
            );
        }

        let unsafe_names = [
            "",
            ".",
            "..",
            "../escape.sbvault",
            "sub/vault.sbvault",
            "sub\\vault.sbvault",
            "./vault.sbvault",
            ".\\vault.sbvault",
            "vault.sbvault/",
            "vault.sbvault\\",
            "vault\0.sbvault",
            "vault\n.sbvault",
            "vault\x1f.sbvault",
            // Win32 reserved device names
            "CON",
            "con.sbvault",
            "PRN.sbvault",
            "AUX",
            "NUL.sbvault",
            "COM1.sbvault",
            "LPT9.sbvault",
            "CONIN$",
            "CONOUT$",
            "CON .sbvault",
            // NTFS ADS and Windows drive colon
            "vault.sbvault:evil",
            "vault.sbvault:$DATA",
            "C:vault.sbvault",
            // Trailing space, dot, or Unicode whitespace
            "vault.sbvault ",
            "vault.sbvault.",
            "vault.sbvault\u{00A0}",
            "vault.sbvault\u{3000}",
            // Unicode Bidi spoofing controls
            "vault\u{202E}txt.sbvault",
            "\u{202A}vault.sbvault",
            "vault\u{2066}.sbvault",
            "vault\u{200F}.sbvault",
            // Win32 illegal filename characters
            "vault<1>.sbvault",
            "vault|bad.sbvault",
            "vault?.sbvault",
            "vault*.sbvault",
        ];

        let dir = temp_sync_dir("unsafe_filenames");
        let sync_folder = dir.join("cloud");
        let dummy_src = dir.join("dummy.sbvault");
        let dummy_dest = dir.join("dest.sbvault");
        fs::write(&dummy_src, b"dummy").unwrap();

        for name in unsafe_names {
            assert!(
                matches!(
                    validate_single_filename(name),
                    Err(SealBoxError::UnsafePath(_))
                ),
                "expected unsafe filename {name:?} to be rejected"
            );
            let transport = LocalFolderSyncTransport::new(&sync_folder, name);
            assert!(
                matches!(
                    transport.push_merged_copy(&dummy_src),
                    Err(SealBoxError::UnsafePath(_))
                ),
                "push_merged_copy must reject unsafe filename {name:?}"
            );
            assert!(
                matches!(
                    transport.pull_remote_copy(&dummy_dest),
                    Err(SealBoxError::UnsafePath(_))
                ),
                "pull_remote_copy must reject unsafe filename {name:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_vault_with_transport_stages_inside_secure_temp_dir_and_cleans_up() {
        struct RecordingTransport {
            inner: LocalFolderSyncTransport,
            pulled_paths: Mutex<Vec<PathBuf>>,
        }

        impl SyncTransport for RecordingTransport {
            fn pull_remote_copy(&self, dest: &Path) -> Result<bool> {
                self.pulled_paths.lock().unwrap().push(dest.to_path_buf());
                self.inner.pull_remote_copy(dest)
            }

            fn push_merged_copy(&self, src: &Path) -> Result<()> {
                self.inner.push_merged_copy(src)
            }
        }

        let dir = temp_sync_dir("secure_staging");
        let sync_folder = dir.join("cloud");
        let dev_a_path = dir.join("a.sbvault");
        let dev_b_path = dir.join("b.sbvault");
        let master = SecretPassword::new("StagingMaster#2026");

        {
            let va = SqlitePasswordVault::open(&dev_a_path, &master).unwrap();
            va.upsert_password("entry-1", &SecretPassword::new("val-1"), &[], 1)
                .unwrap();
        }

        let transport = RecordingTransport {
            inner: LocalFolderSyncTransport::new(&sync_folder, "vault.sbvault"),
            pulled_paths: Mutex::new(Vec::new()),
        };

        // Initial push + pull + wrong-password failure must all stage inside `sealbox-tmp-*`
        // and shred/remove the staging directory upon return.
        sync_vault_with_transport(&dev_a_path, &master, &transport).unwrap();
        sync_vault_with_transport(&dev_b_path, &master, &transport).unwrap();
        assert!(matches!(
            sync_vault_with_transport(&dev_b_path, &SecretPassword::new("WrongPass"), &transport),
            Err(SealBoxError::InvalidPassword)
        ));

        let pulled_paths = transport.pulled_paths.lock().unwrap().clone();
        assert_eq!(pulled_paths.len(), 3);
        for staged in pulled_paths {
            let staged_dir = staged
                .parent()
                .expect("staged file must live in staging dir");
            let dir_name = staged_dir
                .file_name()
                .and_then(|n| n.to_str())
                .expect("utf8 staging dir name");
            assert!(
                dir_name.starts_with("sync-"),
                "expected SecureTempDir prefix 'sync-', got {dir_name}"
            );
            let pid_dir_name = staged_dir
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .expect("utf8 pid temp dir name");
            assert!(
                pid_dir_name.starts_with(crate::security::TEMP_DIR_PREFIX),
                "expected staging dir inside {}, got {pid_dir_name}",
                crate::security::TEMP_DIR_PREFIX
            );
            assert!(
                !staged.exists() && !staged_dir.exists(),
                "SecureTempDir must shred and remove staging artifacts after sync returns"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn local_folder_sync_transport_enforces_0600_mode_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_sync_dir("unix_mode");
        let sync_folder = dir.join("cloud");
        let src_path = dir.join("source.sbvault");
        let pulled_path = dir.join("pulled.sbvault");

        fs::write(&src_path, b"encrypted-vault-bytes").unwrap();
        fs::set_permissions(&src_path, fs::Permissions::from_mode(0o644)).unwrap();

        let transport = LocalFolderSyncTransport::new(&sync_folder, "vault.sbvault");
        transport.push_merged_copy(&src_path).unwrap();

        let pushed_mode = fs::metadata(transport.remote_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            pushed_mode, 0o600,
            "synced vault copy must be 0600, got {pushed_mode:04o}"
        );

        fs::set_permissions(transport.remote_path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(transport.pull_remote_copy(&pulled_path).unwrap());
        let pulled_mode = fs::metadata(&pulled_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            pulled_mode, 0o600,
            "pulled vault copy must be 0600, got {pulled_mode:04o}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_folder_sync_transport_rejects_symlink_targets_and_leaves_no_temp_files() {
        let dir = temp_sync_dir("symlink_guard");
        let sync_folder = dir.join("cloud");
        let outside = dir.join("outside");
        fs::create_dir_all(&sync_folder).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let src_path = dir.join("local.sbvault");
        fs::write(&src_path, b"encrypted-vault-bytes").unwrap();

        // 1. Symlink/junction at remote target path must be refused on push and pull.
        let remote_link = sync_folder.join("vault.sbvault");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &remote_link).unwrap();
        #[cfg(windows)]
        {
            let mk = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &remote_link.to_string_lossy(),
                    &outside.to_string_lossy(),
                ])
                .output()
                .expect("spawn mklink /J");
            assert!(mk.status.success());
        }

        let transport = LocalFolderSyncTransport::new(&sync_folder, "vault.sbvault");
        let push_err = transport
            .push_merged_copy(&src_path)
            .expect_err("push must reject symlink/reparse target");
        assert!(matches!(push_err, SealBoxError::UnsafePath(_)));

        let pull_dest = dir.join("pulled.sbvault");
        let pull_err = transport
            .pull_remote_copy(&pull_dest)
            .expect_err("pull must reject symlink/reparse remote");
        assert!(matches!(pull_err, SealBoxError::UnsafePath(_)));

        #[cfg(windows)]
        let _ = fs::remove_dir(&remote_link);
        #[cfg(unix)]
        let _ = fs::remove_file(&remote_link);

        // 2. Clean push succeeds and leaves zero `.tmp` staging files in sync_folder.
        transport.push_merged_copy(&src_path).unwrap();
        let entries: Vec<String> = fs::read_dir(&sync_folder)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["vault.sbvault".to_string()]);

        // 3. Pulling onto a symlink/junction destination must be refused cleanly.
        let dest_link = dir.join("dest_link.sbvault");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &dest_link).unwrap();
        #[cfg(windows)]
        {
            let mk = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &dest_link.to_string_lossy(),
                    &outside.to_string_lossy(),
                ])
                .output()
                .expect("spawn mklink /J");
            assert!(mk.status.success());
        }
        let dest_err = transport
            .pull_remote_copy(&dest_link)
            .expect_err("pull must reject symlink/reparse destination");
        assert!(matches!(dest_err, SealBoxError::UnsafePath(_)));

        #[cfg(windows)]
        let _ = fs::remove_dir(&dest_link);
        #[cfg(unix)]
        let _ = fs::remove_file(&dest_link);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoint_detects_busy_wal_while_export_snapshot_remains_complete() {
        let dir = temp_sync_dir("wal_busy");
        let vault_path = dir.join("local.sbvault");
        let snap_path = dir.join("snapshot.sbvault");
        let master = SecretPassword::new("WalMaster#2026");

        let vault = SqlitePasswordVault::open(&vault_path, &master).unwrap();
        vault
            .upsert_password("rec-a", &SecretPassword::new("pw-a"), &[], 0)
            .unwrap();

        // Hold an active WAL read snapshot on a separate connection (simulating desktop holding
        // `existing_vault` / concurrent reader open while committing new writes).
        let reader = rusqlite::Connection::open(&vault_path).unwrap();
        reader.execute_batch("BEGIN DEFERRED;").unwrap();
        let seen_before: i64 = reader
            .query_row("SELECT count(*) FROM passwords", [], |row| row.get(0))
            .unwrap();
        assert_eq!(seen_before, 1);

        vault
            .upsert_password("rec-b", &SecretPassword::new("pw-b"), &[], 0)
            .unwrap();

        // Raw WAL truncation must report busy/incomplete instead of silently succeeding.
        let cp_err = vault
            .checkpoint()
            .expect_err("checkpoint must fail while WAL reader holds older snapshot");
        assert!(matches!(cp_err, SealBoxError::Vault(_)));

        // `VACUUM INTO` snapshot must still succeed and contain both committed rows.
        vault.export_snapshot_to(&snap_path).unwrap();
        let snap = SqlitePasswordVault::open(&snap_path, &master).unwrap();
        let labels: Vec<String> = snap
            .list_records()
            .unwrap()
            .into_iter()
            .map(|r| r.label)
            .collect();
        assert_eq!(labels.len(), 2);
        assert!(labels.contains(&"rec-a".to_string()));
        assert!(labels.contains(&"rec-b".to_string()));

        // Existing target must be rejected cleanly.
        assert!(matches!(
            vault.export_snapshot_to(&snap_path),
            Err(SealBoxError::Vault(_))
        ));

        drop(snap);
        let _ = reader.execute_batch("COMMIT;");
        drop(reader);
        drop(vault);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_vault_with_transport_succeeds_with_complete_data_while_reader_open() {
        let dir = temp_sync_dir("wal_sync_live");
        let dev_a_path = dir.join("dev_a.sbvault");
        let dev_b_path = dir.join("dev_b.sbvault");
        let cloud_dir = dir.join("cloud");
        let master = SecretPassword::new("WalSyncMaster#2026");

        let dev_a = SqlitePasswordVault::open(&dev_a_path, &master).unwrap();
        dev_a
            .upsert_password("initial", &SecretPassword::new("pw-1"), &[], 0)
            .unwrap();

        // Keep an active read transaction open across the entire sync operation.
        let reader = rusqlite::Connection::open(&dev_a_path).unwrap();
        reader.execute_batch("BEGIN DEFERRED;").unwrap();
        let _: i64 = reader
            .query_row("SELECT count(*) FROM passwords", [], |row| row.get(0))
            .unwrap();

        dev_a
            .upsert_password("after-reader", &SecretPassword::new("pw-2"), &[], 0)
            .unwrap();

        let transport = LocalFolderSyncTransport::new(&cloud_dir, "vault.sbvault");
        sync_vault_with_transport(&dev_a_path, &master, &transport).unwrap();
        sync_vault_with_transport(&dev_b_path, &master, &transport).unwrap();

        let dev_b = SqlitePasswordVault::open(&dev_b_path, &master).unwrap();
        let labels: Vec<String> = dev_b
            .list_records()
            .unwrap()
            .into_iter()
            .map(|r| r.label)
            .collect();
        assert_eq!(labels.len(), 2);
        assert!(labels.contains(&"initial".to_string()));
        assert!(labels.contains(&"after-reader".to_string()));

        drop(dev_b);
        let _ = reader.execute_batch("COMMIT;");
        drop(reader);
        drop(dev_a);
        let _ = fs::remove_dir_all(&dir);
    }
}
