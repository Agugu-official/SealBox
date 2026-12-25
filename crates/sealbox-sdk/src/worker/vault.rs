//! Background password vault and 2FA keyfile generation jobs.

use std::fs;
use std::sync::Arc;

use sealbox_core::keyfile::generate_keyfile;
use sealbox_core::password::{PasswordRecord, PasswordVault, SecretPassword};
use sealbox_core::sync::{LocalFolderSyncTransport, sync_vault_with_transport};
use sealbox_core::vault::SqlitePasswordVault;
use sealbox_core::vault_import::import_passwords_from_file;
use sealbox_core::{Result, SealBoxError};

use super::spawn_worker;
use super::types::{
    KeygenRequest, KeygenResult, VaultChangeMasterRequest, VaultImportRequest, VaultImportResult,
    VaultSaveDiscoveredRequest, VaultSaveDiscoveredResult, VaultSyncRequest, VaultSyncResult,
    VaultUnlockRequest, VaultUnlockResult,
};

/// Unlocks or initializes an encrypted `.sbvault` database off the UI thread (Argon2id KDF).
pub fn vault_unlock_job<F>(req: VaultUnlockRequest, on_complete: F)
where
    F: FnOnce(Result<VaultUnlockResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-unlock",
        move || vault_unlock_impl(req),
        on_complete,
    );
}

/// Synchronizes a local encrypted vault bidirectionally with a cloud-synced directory.
pub fn vault_sync_job<F>(
    existing_vault: Option<Arc<SqlitePasswordVault>>,
    req: VaultSyncRequest,
    on_complete: F,
) where
    F: FnOnce(Result<VaultSyncResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-sync",
        move || vault_sync_impl(existing_vault.as_deref(), req),
        on_complete,
    );
}

/// Saves a newly discovered manual password into an unlocked vault without duplicates.
pub fn vault_save_discovered_job<F>(
    vault: Arc<SqlitePasswordVault>,
    req: VaultSaveDiscoveredRequest,
    on_complete: F,
) where
    F: FnOnce(Result<VaultSaveDiscoveredResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-save",
        move || {
            let (record_id, inserted) =
                vault.save_discovered_password(&req.suggested_label, &req.secret, &req.tags)?;
            let records = vault.list_records()?;
            Ok(VaultSaveDiscoveredResult {
                record_id,
                inserted,
                records,
            })
        },
        on_complete,
    );
}

/// Lists all password metadata records from an unlocked vault off the UI thread.
pub fn vault_list_records_job<F>(vault: Arc<SqlitePasswordVault>, on_complete: F)
where
    F: FnOnce(Result<Vec<PasswordRecord>>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-list",
        move || vault.list_records(),
        on_complete,
    );
}

/// Encrypt and store a manual entry, returning only the refreshed metadata.
pub fn vault_upsert_job<F>(
    vault: Arc<SqlitePasswordVault>,
    label: String,
    secret: SecretPassword,
    tags: Vec<String>,
    priority: i32,
    on_complete: F,
) where
    F: FnOnce(Result<Vec<PasswordRecord>>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-add",
        move || {
            vault.upsert_password(&label, &secret, &tags, priority)?;
            vault.list_records()
        },
        on_complete,
    );
}

/// Remove an entry and return the refreshed metadata from the same vault.
pub fn vault_delete_job<F>(vault: Arc<SqlitePasswordVault>, id: i64, on_complete: F)
where
    F: FnOnce(Result<Vec<PasswordRecord>>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-del",
        move || {
            vault.delete_password(id)?;
            vault.list_records()
        },
        on_complete,
    );
}

/// Atomically rotates an unlocked vault's master password off the UI thread (Argon2id + full
/// AES-256-GCM re-encryption inside a single SQLite transaction).
pub fn vault_change_master_job<F>(
    vault: Arc<SqlitePasswordVault>,
    req: VaultChangeMasterRequest,
    on_complete: F,
) where
    F: FnOnce(Result<()>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-rekey",
        move || vault.change_master_password(&req.current_master, &req.new_master),
        on_complete,
    );
}

/// Batch-imports passwords from a `.txt`, `.csv`, or `.json` file into an unlocked vault off the
/// UI thread and returns only aggregate counts (zero secrets) plus the refreshed metadata list.
pub fn vault_import_job<F>(vault: Arc<SqlitePasswordVault>, req: VaultImportRequest, on_complete: F)
where
    F: FnOnce(Result<VaultImportResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-import",
        move || {
            let report = import_passwords_from_file(
                &vault,
                &req.file_path,
                req.format,
                req.default_tag.as_deref(),
            )?;
            let records = vault.list_records()?;
            Ok(VaultImportResult { report, records })
        },
        on_complete,
    );
}

/// Generates a cryptographically random 2FA keyfile on a background worker thread.
pub fn keygen_job<F>(req: KeygenRequest, on_complete: F)
where
    F: FnOnce(Result<KeygenResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-keygen",
        move || {
            let fingerprint = generate_keyfile(&req.output_path, req.size_bytes)?;
            Ok(KeygenResult {
                output_path: req.output_path,
                size_bytes: req.size_bytes,
                fingerprint,
            })
        },
        on_complete,
    );
}

fn vault_unlock_impl(req: VaultUnlockRequest) -> Result<VaultUnlockResult> {
    if req.master_password.is_empty() {
        return Err(SealBoxError::InvalidPassword);
    }
    {
        let path_str = req.vault_path.to_string_lossy();
        let parent_to_create = if path_str != ":memory:" && !path_str.starts_with("file:") {
            req.vault_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
        } else {
            None
        };
        if let Some(parent) = parent_to_create {
            fs::create_dir_all(parent)?;
        }
    }

    let vault = Arc::new(SqlitePasswordVault::open(
        &req.vault_path,
        &req.master_password,
    )?);
    let records = vault.list_records()?;
    Ok(VaultUnlockResult {
        vault_path: req.vault_path,
        vault,
        records,
    })
}

fn vault_sync_impl(
    existing_vault: Option<&SqlitePasswordVault>,
    req: VaultSyncRequest,
) -> Result<VaultSyncResult> {
    if req.master_password.is_empty() {
        return Err(SealBoxError::InvalidPassword);
    }
    let remote_filename = req
        .remote_filename
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            req.local_vault_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "default.sbvault".to_string());

    let transport = LocalFolderSyncTransport::new(&req.remote_dir, remote_filename);
    let remote_path = transport.remote_path();
    let stats = sync_vault_with_transport(&req.local_vault_path, &req.master_password, &transport)?;
    let refreshed_records = match existing_vault {
        Some(v) => Some(v.list_records()?),
        None => None,
    };

    Ok(VaultSyncResult {
        stats,
        remote_path,
        refreshed_records,
    })
}
