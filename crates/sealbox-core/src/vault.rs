use std::path::Path;
use std::sync::Mutex;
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

const VAULT_SCHEMA_VERSION: u32 = 1;
const VERIFIER_PLAINTEXT: &[u8] = b"SEALBOX_VAULT_V1_OK";

#[derive(Zeroize, ZeroizeOnDrop)]
struct MasterKey([u8; 32]);

/// Local encrypted password vault backed by bundled SQLite + Argon2id + AES-256-GCM.
///
/// Zero external OpenSSL dependency: compiles cleanly across Windows, macOS, Linux, and Android NDK.
pub struct SqlitePasswordVault {
    conn: Mutex<Connection>,
    key: MasterKey,
}

impl SqlitePasswordVault {
    /// Opens an existing encrypted vault or initializes a new one with the provided master password.
    pub fn open(path: impl AsRef<Path>, master_password: &SecretPassword) -> Result<Self> {
        let conn = Connection::open(path.as_ref())
            .map_err(|e| SealBoxError::Vault(format!("failed to open sqlite db: {e}")))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS vault_meta (
                 key TEXT PRIMARY KEY,
                 value BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS passwords (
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
        .map_err(|e| SealBoxError::Vault(format!("failed to init vault schema: {e}")))?;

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

                let plain = decrypt_bytes(&derived, &verifier_nonce, &verifier_ct, b"vault_meta")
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
                let (v_nonce, v_ct) = encrypt_bytes(&derived, VERIFIER_PLAINTEXT, b"vault_meta")?;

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

        Ok(Self {
            conn: Mutex::new(conn),
            key,
        })
    }

    /// Returns all candidate passwords sorted by multi-factor score (highest probability first).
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
}

impl PasswordVault for SqlitePasswordVault {
    fn list_records(&self) -> Result<Vec<PasswordRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, label, tags_json, manual_priority, success_count, failure_count, last_success_unix
                 FROM passwords ORDER BY id ASC",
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
        let conn = self.conn.lock().unwrap();
        let (label, nonce, ct): (String, Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT label, secret_nonce, secret_ct FROM passwords WHERE id = ?1",
                params![id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|e| SealBoxError::Vault(format!("password id {id} not found: {e}")))?;

        let mut plain = decrypt_bytes(&self.key, &nonce, &ct, label.as_bytes())?;
        let text = String::from_utf8(plain.clone())
            .map_err(|_| SealBoxError::Vault("corrupted utf8 secret".into()))?;
        plain.zeroize();
        Ok(SecretPassword::new(text))
    }

    fn upsert_password(
        &self,
        label: &str,
        secret: &SecretPassword,
        tags: &[String],
        manual_priority: i32,
    ) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let now = now_unix_secs();
        let tags_json =
            serde_json::to_string(tags).map_err(|e| SealBoxError::Vault(e.to_string()))?;
        let (nonce, ct) = encrypt_bytes(&self.key, secret.expose().as_bytes(), label.as_bytes())?;

        conn.execute(
            "INSERT INTO passwords (label, secret_nonce, secret_ct, tags_json, manual_priority, created_unix, updated_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
             ON CONFLICT(label) DO UPDATE SET
               secret_nonce = excluded.secret_nonce,
               secret_ct = excluded.secret_ct,
               tags_json = excluded.tags_json,
               manual_priority = excluded.manual_priority,
               updated_unix = excluded.updated_unix",
            params![label, nonce.as_slice(), ct.as_slice(), tags_json, manual_priority, now],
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
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM passwords WHERE id = ?1", params![id])
            .map_err(|e| SealBoxError::Vault(e.to_string()))?;
        Ok(())
    }

    fn record_outcome(&self, id: i64, succeeded: bool, unix_ts: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        if succeeded {
            conn.execute(
                "UPDATE passwords
                 SET success_count = success_count + 1,
                     last_success_unix = ?2,
                     updated_unix = ?2
                 WHERE id = ?1",
                params![id, unix_ts],
            )
        } else {
            conn.execute(
                "UPDATE passwords
                 SET failure_count = failure_count + 1,
                     updated_unix = ?2
                 WHERE id = ?1",
                params![id, unix_ts],
            )
        }
        .map_err(|e| SealBoxError::Vault(e.to_string()))?;
        Ok(())
    }
}

fn derive_master_key(password: &[u8], salt: &[u8]) -> Result<MasterKey> {
    // Balanced Argon2id parameters: strong offline brute-force resistance while keeping unlock snappy (<150ms).
    let params = Params::new(32 * 1024, 2, 1, Some(32))
        .map_err(|e| SealBoxError::Vault(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|e| SealBoxError::Vault(format!("argon2 key derivation failed: {e}")))?;
    Ok(MasterKey(key))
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

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_roundtrip_wrong_master_rejected_and_outcomes_tracked() {
        let dir = std::env::temp_dir().join(format!(
            "sealbox_vault_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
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

        let _ = std::fs::remove_dir_all(&dir);
    }
}
