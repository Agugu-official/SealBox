//! Core engine and business logic for SealBox.
//!
//! This crate owns all non-UI responsibilities so desktop (Slint), Android (Kotlin via UniFFI),
//! and CLI frontends remain ultra-thin presentation shells.

pub mod archive;
pub mod encoding;
pub mod engine;
pub mod error;
pub mod password;
pub mod prober;
pub mod security;
pub mod tree;
pub mod view_state;

pub use error::{Result, SealBoxError};
