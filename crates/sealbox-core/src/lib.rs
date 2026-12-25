//! Core engine and business logic for SealBox.
//!
//! This crate owns all non-UI responsibilities so desktop (Slint), Android (Kotlin via UniFFI),
//! and CLI frontends remain ultra-thin presentation shells.

pub mod archive;
pub mod batch;
pub mod bench;
pub mod classifier;
pub mod diff;
pub mod encoding;
pub mod engine;
pub mod error;
pub mod filter;
mod fs_meta;
pub mod grep;
pub mod hash;
pub mod keyfile;
pub mod nested;
pub mod par2;
pub mod password;
pub mod preview;
pub mod prober;
pub mod recovery;
pub mod recursive;
pub mod repair;
pub mod reproducible;
pub mod security;
#[cfg(feature = "native-7z")]
pub mod sevenzip;
pub mod sfx;
pub mod smart_extract;
pub mod sync;
pub mod task;
pub mod tree;
pub mod vault;
pub mod vault_import;

pub use error::{Result, SealBoxError};
pub use zeroize::Zeroizing;

/// The active codec set. Cargo may unify a dependency's features across
/// workspace targets, so also verify the adapter in mixed-package builds.
pub const FOSS: bool = cfg!(feature = "foss");
#[cfg(feature = "native-7z")]
const _: () = assert!(
    FOSS == sealbox_7z_sys::FOSS,
    "core and the native adapter must use the same foss feature"
);

/// Serializes any `sealbox-core` report or data structure into pretty-printed JSON.
pub fn to_json_pretty<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_string_pretty(value).map_err(|err| {
        SealBoxError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("failed to serialize JSON output: {err}"),
        ))
    })
}

/// Deserializes a JSON string into any `sealbox-core` report or data structure.
pub fn from_json_str<T: serde::de::DeserializeOwned>(input: &str) -> Result<T> {
    serde_json::from_str(input).map_err(|err| {
        SealBoxError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("failed to parse JSON payload: {err}"),
        ))
    })
}
