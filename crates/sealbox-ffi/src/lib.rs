//! UniFFI bindings crate for Android (Kotlin) native UI integration.
//!
//! All heavy archive state (virtual trees, vault connections, probe pools) stays inside Rust
//! behind UniFFI Objects so Kotlin stays thin, fast, and low-memory.

uniffi::setup_scaffolding!();

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDirItem {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub packed_bytes: u64,
    pub is_encrypted: bool,
}

#[uniffi::export]
pub fn sealbox_core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[uniffi::export]
pub fn sanitize_entry_path(raw: String) -> Option<String> {
    sealbox_core::security::sanitize_archive_path(&raw)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}
