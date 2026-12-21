use std::fmt;
use std::sync::Arc;

use sealbox_core::{
    password::{PasswordVault, SecretPassword},
    vault::SqlitePasswordVault,
};

use crate::{
    error::FfiError,
    types::{FfiPasswordRecord, FfiSavedPasswordResult, encode_secret_bytes_as_hex},
};

/// UniFFI handle to an unlocked local encrypted `.sbvault` database.
#[derive(uniffi::Object)]
pub struct FfiPasswordVault {
    inner: SqlitePasswordVault,
}

impl fmt::Debug for FfiPasswordVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPasswordVault").finish_non_exhaustive()
    }
}

impl FfiPasswordVault {
    pub(crate) fn inner(&self) -> &SqlitePasswordVault {
        &self.inner
    }
}

#[uniffi::export]
impl FfiPasswordVault {
    #[uniffi::constructor]
    pub fn open(path: String, master_password: String) -> Result<Arc<Self>, FfiError> {
        if path.trim().is_empty() {
            return Err(FfiError::Vault {
                message: "vault path must not be empty".to_string(),
            });
        }
        if master_password.is_empty() {
            return Err(FfiError::Vault {
                message: "master password must not be empty".to_string(),
            });
        }
        let secret = SecretPassword::new(master_password);
        let vault = SqlitePasswordVault::open(&path, &secret)?;
        Ok(Arc::new(Self { inner: vault }))
    }

    /// Opens an encrypted vault using raw key bytes (e.g. unwrapped from Android Keystore /
    /// BiometricPrompt). Encodes non-empty bytes to hex inside a `ZeroizeOnDrop` secret and
    /// immediately wipes the incoming byte buffer.
    #[uniffi::constructor]
    pub fn open_with_key_bytes(path: String, key_bytes: Vec<u8>) -> Result<Arc<Self>, FfiError> {
        if path.trim().is_empty() {
            return Err(FfiError::Vault {
                message: "vault path must not be empty".to_string(),
            });
        }
        let secret = encode_secret_bytes_as_hex(key_bytes)?;
        let vault = SqlitePasswordVault::open(&path, &secret)?;
        Ok(Arc::new(Self { inner: vault }))
    }

    pub fn schema_version(&self) -> Result<u32, FfiError> {
        Ok(self.inner.schema_version()?)
    }

    pub fn list_records(&self) -> Result<Vec<FfiPasswordRecord>, FfiError> {
        let records = self.inner.list_records()?;
        Ok(records.into_iter().map(Into::into).collect())
    }

    pub fn upsert_password(
        &self,
        label: String,
        secret: String,
        tags: Vec<String>,
        manual_priority: i32,
    ) -> Result<i64, FfiError> {
        let secret = SecretPassword::new(secret);
        Ok(self
            .inner
            .upsert_password(&label, &secret, &tags, manual_priority)?)
    }

    pub fn save_discovered_password(
        &self,
        suggested_label: String,
        secret: String,
        tags: Vec<String>,
    ) -> Result<FfiSavedPasswordResult, FfiError> {
        let secret = SecretPassword::new(secret);
        let (record_id, inserted) =
            self.inner
                .save_discovered_password(&suggested_label, &secret, &tags)?;
        Ok(FfiSavedPasswordResult {
            record_id,
            inserted,
        })
    }

    pub fn delete_password(&self, id: i64) -> Result<(), FfiError> {
        Ok(self.inner.delete_password(id)?)
    }

    pub fn delete_password_soft(&self, id: i64, now_unix: i64) -> Result<bool, FfiError> {
        Ok(self.inner.delete_password_by_id(id, now_unix)?)
    }

    pub fn record_outcome(&self, id: i64, succeeded: bool, unix_ts: i64) -> Result<(), FfiError> {
        Ok(self.inner.record_outcome(id, succeeded, unix_ts)?)
    }

    pub fn checkpoint(&self) -> Result<(), FfiError> {
        Ok(self.inner.checkpoint()?)
    }

    /// Atomically rotates the vault's master password, re-encrypting all stored entries
    /// (including soft-delete tombstones) under a fresh Argon2id salt and fresh AES-256-GCM nonces.
    pub fn change_master_password(
        &self,
        current_master: String,
        new_master: String,
    ) -> Result<(), FfiError> {
        let current_secret = SecretPassword::new(current_master);
        let new_secret = SecretPassword::new(new_master);
        if new_secret.is_empty() {
            return Err(FfiError::Vault {
                message: "new master password must not be empty".to_string(),
            });
        }
        Ok(self
            .inner
            .change_master_password(&current_secret, &new_secret)?)
    }

    /// Reveals a stored secret for explicit user-initiated copy/view (never logged by Rust).
    pub fn reveal_secret(&self, id: i64) -> Result<String, FfiError> {
        let secret = self.inner.get_secret(id)?;
        Ok(secret.expose().to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct VaultTestDir(PathBuf);

    impl VaultTestDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "sealbox-ffi-vault-{}-{label}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for VaultTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn change_master_password_rotates_reopens_and_never_leaks_secrets() {
        let dir = VaultTestDir::new("rekey");
        let vault_path = dir.0.join("rekey.sbvault");
        let path_str = vault_path.to_string_lossy().into_owned();

        let old_master = "FfiOldMaster#Canary11";
        let new_master = "FfiNewMaster#Canary22";
        let wrong_master = "FfiWrongMaster#Canary33";
        let stored_secret = "FfiEntrySecret#Canary44";
        let post_rekey_secret = "FfiPostRekeySecret#Canary55";

        let vault = FfiPasswordVault::open(path_str.clone(), old_master.into())
            .expect("open initial vault");
        let id1 = vault
            .upsert_password(
                "primary".into(),
                stored_secret.into(),
                vec!["work".into()],
                7,
            )
            .unwrap();
        let id_tomb = vault
            .upsert_password("deleted-one".into(), "TombstoneSecret#66".into(), vec![], 0)
            .unwrap();
        assert!(vault.delete_password_soft(id_tomb, 1_700_000_000).unwrap());

        // Empty new master password is rejected cleanly without mutating vault state.
        let empty_err = vault
            .change_master_password(old_master.into(), String::new())
            .expect_err("empty new master must fail");
        assert!(matches!(empty_err, FfiError::Vault { .. }));
        let empty_msg = format!("{empty_err}");
        assert!(!empty_msg.contains(old_master));
        assert!(!empty_msg.contains(stored_secret));

        // Wrong current master password is rejected with InvalidPassword and zero secret leakage.
        let wrong_err = vault
            .change_master_password(wrong_master.into(), new_master.into())
            .expect_err("wrong current master must fail");
        assert_eq!(wrong_err, FfiError::InvalidPassword);
        let wrong_msg = format!("{wrong_err}");
        assert!(!wrong_msg.contains(wrong_master));
        assert!(!wrong_msg.contains(new_master));
        assert!(!wrong_msg.contains(old_master));

        // Valid rotation succeeds and keeps the live handle operational under the new key.
        vault
            .change_master_password(old_master.into(), new_master.into())
            .expect("change_master_password should succeed");
        assert_eq!(vault.reveal_secret(id1).unwrap(), stored_secret);
        let id2 = vault
            .upsert_password("after-rekey".into(), post_rekey_secret.into(), vec![], 3)
            .unwrap();
        assert_eq!(vault.reveal_secret(id2).unwrap(), post_rekey_secret);
        vault.checkpoint().unwrap();
        drop(vault);

        // Old master password can no longer open the rotated vault.
        let old_open_err = FfiPasswordVault::open(path_str.clone(), old_master.into())
            .expect_err("old master must fail after rotation");
        assert_eq!(old_open_err, FfiError::InvalidPassword);

        // New master password opens the vault and decrypts all entries intact.
        let reopened = FfiPasswordVault::open(path_str, new_master.into())
            .expect("new master must open rotated vault");
        assert_eq!(reopened.list_records().unwrap().len(), 2);
        assert_eq!(reopened.reveal_secret(id1).unwrap(), stored_secret);
        assert_eq!(reopened.reveal_secret(id2).unwrap(), post_rekey_secret);
    }
}
