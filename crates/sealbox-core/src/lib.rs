//! Core engine and business logic for SealBox.
//!
//! This crate owns all non-UI responsibilities so desktop (Slint), Android (Kotlin via UniFFI),
//! and CLI frontends remain ultra-thin presentation shells.

pub mod archive;
pub mod batch;
pub mod classifier;
pub mod encoding;
pub mod engine;
pub mod error;
pub mod filter;
pub mod hash;
pub mod keyfile;
pub mod nested;
pub mod par2;
pub mod password;
pub mod preview;
pub mod prober;
pub mod recovery;
pub mod repair;
pub mod security;
#[cfg(feature = "native-7z")]
pub mod sevenzip;
pub mod sfx;
pub mod smart_extract;
pub mod sync;
pub mod task;
pub mod tree;
pub mod vault;
pub mod view_state;

pub use error::{Result, SealBoxError};
