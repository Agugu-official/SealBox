//! Windows Shell & OS file-manager integration: CLI argument parsing, `HKCU` registry/DLL
//! staging, and desktop/headless command dispatch.

pub(crate) mod cli;
pub(crate) mod integration;
pub(crate) mod registry;
#[cfg(windows)]
mod registry_win32;
