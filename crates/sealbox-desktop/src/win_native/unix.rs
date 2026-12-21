//! Portable non-Windows fallbacks (`open` / `xdg-open`, clipboard utilities, `NoopKeyring`).

use std::path::Path;
use std::process::Command;

use sealbox_core::Result as CoreResult;
use sealbox_core::password::SecretPassword;
use sealbox_core::sync::{KeyringProvider, NoopKeyring};

use super::{DragOutAsyncHooks, DragOutItem, DragOutOutcome};

pub(super) fn store_master_key(vault_id: &str, secret: &SecretPassword) -> CoreResult<()> {
    NoopKeyring.store_master_key(vault_id, secret)
}

pub(super) fn load_master_key(vault_id: &str) -> CoreResult<Option<SecretPassword>> {
    NoopKeyring.load_master_key(vault_id)
}

pub(super) fn delete_master_key(vault_id: &str) -> CoreResult<()> {
    NoopKeyring.delete_master_key(vault_id)
}

#[cfg(test)]
pub(super) fn apply_window_dark_mode(_hwnd: isize, _dark: bool) {}

pub(super) fn shell_open_path(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|err| format!("failed to launch open: {err}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Command::new("xdg-open")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|err| format!("failed to launch xdg-open: {err}"))
    }
}

pub(super) fn reveal_in_explorer(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|err| format!("failed to launch Finder via open -R: {err}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let target_dir = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        Command::new("xdg-open")
            .arg(target_dir)
            .spawn()
            .map(|_| ())
            .map_err(|err| format!("failed to launch xdg-open: {err}"))
    }
}

pub(super) fn start_fast_drag_out(
    _items: Vec<DragOutItem>,
    _hooks: DragOutAsyncHooks,
) -> Result<DragOutOutcome, String> {
    Err("Fast OLE drag-out is Windows-only".into())
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn copy_virtual_entries_to_clipboard(
    _items: Vec<DragOutItem>,
    _hooks: DragOutAsyncHooks,
) -> Result<(), String> {
    Err("Virtual file clipboard copy is Windows-only".into())
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn clear_virtual_clipboard_on_exit() {}

pub(super) fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;

    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("pbcopy", &[])];
    #[cfg(not(target_os = "macos"))]
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];

    for (bin, args) in candidates {
        if let Ok(mut child) = Command::new(bin)
            .args(*args)
            .stdin(Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            if child.wait().is_ok_and(|s| s.success()) {
                return Ok(());
            }
        }
    }
    Err("no clipboard utility available on this platform".into())
}
