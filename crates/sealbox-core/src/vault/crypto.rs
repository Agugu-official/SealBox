use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, AeadCore, OsRng, Payload, rand_core::RngCore},
};
use argon2::{Algorithm, Argon2, Params, Version};
use rusqlite::Connection;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Result, SealBoxError, password::SecretPassword};

pub(super) const VERIFIER_PLAINTEXT: &[u8] = b"SEALBOX_VAULT_V1_OK";

#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct MasterKey(pub(super) [u8; 32]);


pub(super) struct VaultMetaCrypto {
    pub(super) salt: Vec<u8>,
    pub(super) verifier_nonce: Vec<u8>,
    pub(super) verifier_ct: Vec<u8>,
}

pub(super) fn read_vault_meta_crypto(conn: &Connection) -> Result<VaultMetaCrypto> {
    let salt: Vec<u8> = conn
        .query_row(
            "SELECT value FROM vault_meta WHERE key = 'kdf_salt'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| SealBoxError::Vault(format!("missing kdf_salt: {e}")))?;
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
    Ok(VaultMetaCrypto {
        salt,
        verifier_nonce,
        verifier_ct,
    })
}

pub(super) fn verify_master_password_against_meta(
    master_password: &SecretPassword,
    meta: &VaultMetaCrypto,
) -> Result<MasterKey> {
    let derived = derive_master_key(master_password.expose().as_bytes(), &meta.salt)?;
    let plain = decrypt_bytes(
        &derived,
        &meta.verifier_nonce,
        &meta.verifier_ct,
        b"vault_meta",
    )
    .map_err(|_| SealBoxError::InvalidPassword)?;
    if plain.as_slice() != VERIFIER_PLAINTEXT {
        return Err(SealBoxError::InvalidPassword);
    }
    Ok(derived)
}


pub(super) fn generate_uuid_v4() -> String {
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

pub(super) fn max_opt_i64(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

pub(super) fn u64_to_sql_i64(val: u64) -> i64 {
    val.min(i64::MAX as u64) as i64
}

pub(super) fn derive_master_key(password: &[u8], salt: &[u8]) -> Result<MasterKey> {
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

pub(super) fn encrypt_bytes(key: &MasterKey, plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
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

pub(super) fn decrypt_bytes(
    key: &MasterKey,
    nonce_bytes: &[u8],
    ct: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if nonce_bytes.len() != 12 {
        return Err(SealBoxError::Vault("invalid AES-GCM nonce length".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(&key.0)
        .map_err(|e| SealBoxError::Vault(format!("cipher init failed: {e}")))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| SealBoxError::Vault("decryption failed or data tampered".into()))
}

pub(super) fn decrypt_secret(
    key: &MasterKey,
    nonce_bytes: &[u8],
    ct: &[u8],
    aad: &[u8],
) -> Result<SecretPassword> {
    let mut plain = decrypt_bytes(key, nonce_bytes, ct, aad)?;
    match String::from_utf8(std::mem::take(&mut *plain)) {
        Ok(text) => Ok(SecretPassword::new(text)),
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            Err(SealBoxError::Vault("corrupted utf8 secret".into()))
        }
    }
}

pub(super) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
