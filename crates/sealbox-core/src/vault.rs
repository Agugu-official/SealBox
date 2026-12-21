//! Encrypted local SQLite password vault (`Argon2id` + `AES-256-GCM`) with schema
//! migration, safe sidecar handling, and LWW cross-device sync.

mod crypto;
mod schema;
mod store;
mod sync;

#[cfg(test)]
mod tests;

pub use store::SqlitePasswordVault;
pub use sync::{MergeAction, SyncableRecord};
