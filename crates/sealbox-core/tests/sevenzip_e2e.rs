#![cfg(all(feature = "native-7z", target_os = "windows"))]

//! Native `7z.dll` end-to-end integration test suite.
//!
//! Run with:
//! `cargo test -p sealbox-core --test sevenzip_e2e -- --nocapture`

#[path = "sevenzip_e2e/common.rs"]
mod common;
#[path = "sevenzip_e2e/core_roundtrip.rs"]
mod core_roundtrip;
#[path = "sevenzip_e2e/extract_and_volumes.rs"]
mod extract_and_volumes;
#[path = "sevenzip_e2e/recovery_and_tools.rs"]
mod recovery_and_tools;
#[path = "sevenzip_e2e/security.rs"]
mod security;
