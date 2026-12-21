use std::fs;
use std::io::{self, BufRead, IsTerminal};
use std::path::{Path, PathBuf};
use std::time::Instant;

use sealbox_core::{
    Result, SealBoxError, Zeroizing,
    archive::CancelToken,
    engine::{ArchiveEngine, ArchiveSource},
    keyfile::{derive_2fa_password, generate_keyfile},
    password::{PasswordVault, RankingContext, SecretPassword},
    prober::{
        CandidateSource, ProbeCandidate, append_ephemeral_hints, pick_fastest_probe_entry,
        probe_passwords_parallel,
    },
    security::{
        is_symlink_or_reparse, read_regular_file_to_string_bounded, sanitize_for_terminal,
    },
    sync::{LocalFolderSyncTransport, sync_vault_with_transport},
    vault::SqlitePasswordVault,
    vault_import::{VaultImportFormat, import_passwords_from_file},
};

use crate::cli::{VaultAction, VaultArgs};
use crate::helpers::now_unix_secs;

pub(crate) const ENV_PASSWORD: &str = "SEALBOX_PASSWORD";
pub(crate) const ENV_MASTER_PASSWORD: &str = "SEALBOX_MASTER_PASSWORD";
const ENV_NEW_MASTER_PASSWORD: &str = "SEALBOX_NEW_MASTER_PASSWORD";
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Reads a single password line from `reader` into a zeroizing [`SecretPassword`],
/// stripping trailing CR/LF line endings and immediately zeroizing the temporary line buffer.
pub(crate) fn read_secret_line_from_reader<R: BufRead>(reader: R, label: &str) -> Result<SecretPassword> {
    SecretPassword::read_line_from(reader, label)
}

fn read_secret_from_env(env_var: &str) -> Option<SecretPassword> {
    match std::env::var(env_var) {
        Ok(val) => {
            let secret = SecretPassword::new(val);
            if secret.is_empty() {
                None
            } else {
                Some(secret)
            }
        }
        Err(_) => None,
    }
}

pub(crate) fn read_required_secret_from_env(var_name: &str, label: &str) -> Result<SecretPassword> {
    let trimmed = var_name.trim();
    if trimmed.is_empty() {
        return Err(SealBoxError::Vault(format!(
            "environment variable name for {label} must not be empty"
        )));
    }
    match std::env::var(trimmed) {
        Ok(val) => {
            let secret = SecretPassword::new(val);
            if secret.is_empty() {
                return Err(SealBoxError::Vault(format!(
                    "{label} environment variable '{}' is empty",
                    sanitize_for_terminal(trimmed)
                )));
            }
            Ok(secret)
        }
        Err(_) => Err(SealBoxError::Vault(format!(
            "{label} environment variable '{}' is not set",
            sanitize_for_terminal(trimmed)
        ))),
    }
}

/// Reads a bounded regular UTF-8 secret file (rejecting symlinks/reparse points and oversized files)
/// into a zeroizing buffer, trims trailing CR/LF line endings, and rejects empty secrets.
pub(crate) fn read_secret_from_file(path: &Path, label: &str) -> Result<SecretPassword> {
    let mut raw = Zeroizing::new(read_regular_file_to_string_bounded(
        path,
        MAX_SECRET_FILE_BYTES,
    )?);
    while raw.ends_with(['\r', '\n']) {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(SealBoxError::Vault(format!("{label} file is empty")));
    }
    Ok(SecretPassword::new(std::mem::take(&mut *raw)))
}

#[cfg(windows)]
fn prompt_masked_secret(prompt: &str, label: &str) -> Result<SecretPassword> {
    use std::io::Write as _;

    const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    unsafe extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut std::ffi::c_void;
        fn GetConsoleMode(h_console_handle: *mut std::ffi::c_void, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console_handle: *mut std::ffi::c_void, dw_mode: u32) -> i32;
    }

    struct ConsoleEchoGuard {
        handle: *mut std::ffi::c_void,
        original_mode: u32,
    }

    impl Drop for ConsoleEchoGuard {
        fn drop(&mut self) {
            // SAFETY: `handle` and `original_mode` were obtained from `GetStdHandle` + `GetConsoleMode`.
            unsafe {
                let _ = SetConsoleMode(self.handle, self.original_mode);
            }
        }
    }

    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;

    // SAFETY: Standard Win32 console handle query on the process's stdin handle.
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let invalid_handle = std::ptr::without_provenance_mut::<std::ffi::c_void>(usize::MAX);
    let mut mode: u32 = 0;
    if handle.is_null()
        || handle == invalid_handle
        || unsafe { GetConsoleMode(handle, &mut mode) } == 0
    {
        return Err(SealBoxError::Vault(
            "interactive password prompt requires a console terminal".into(),
        ));
    }
    if unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) } == 0 {
        return Err(SealBoxError::Vault(
            "failed to disable terminal echo for password prompt".into(),
        ));
    }
    let _guard = ConsoleEchoGuard {
        handle,
        original_mode: mode,
    };

    let stdin = io::stdin();
    let res = read_secret_line_from_reader(stdin.lock(), label);
    drop(_guard);
    let _ = writeln!(io::stderr());
    res
}

#[cfg(not(windows))]
fn prompt_masked_secret(prompt: &str, label: &str) -> Result<SecretPassword> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    struct UnixEchoGuard;

    impl Drop for UnixEchoGuard {
        fn drop(&mut self) {
            let _ = Command::new("stty")
                .arg("echo")
                .stdin(Stdio::inherit())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;

    let status = Command::new("stty")
        .arg("-echo")
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| SealBoxError::Vault(format!("failed to disable terminal echo: {e}")))?;
    if !status.success() {
        return Err(SealBoxError::Vault(
            "failed to disable terminal echo for password prompt".into(),
        ));
    }
    let _guard = UnixEchoGuard;

    let stdin = io::stdin();
    let res = read_secret_line_from_reader(stdin.lock(), label);
    drop(_guard);
    let _ = writeln!(io::stderr());
    res
}

pub(crate) fn ensure_existing_vault_path(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(SealBoxError::UnsafePath(path.display().to_string()));
            }
            if !meta.is_file() {
                return Err(SealBoxError::Vault(format!(
                    "vault path is not a regular file: {}",
                    sanitize_for_terminal(&path.display().to_string())
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(SealBoxError::NotFound(format!(
            "vault file not found: {}",
            sanitize_for_terminal(&path.display().to_string())
        ))),
        Err(err) => Err(SealBoxError::Io(err)),
    }
}

/// Resolves an optional secret from CLI flag, stdin line, or environment variable (in that order).
pub(crate) fn resolve_secret_input_with_reader<R: BufRead>(
    cli_value: Option<String>,
    from_stdin: bool,
    env_var: &str,
    label: &str,
    reader: R,
) -> Result<Option<SecretPassword>> {
    if cli_value.is_some() && from_stdin {
        return Err(SealBoxError::UnsupportedFormat(format!(
            "cannot specify both explicit {label} flag and stdin {label} flag"
        )));
    }
    if let Some(raw) = cli_value {
        return Ok(Some(SecretPassword::new(raw)));
    }
    if from_stdin {
        return Ok(Some(read_secret_line_from_reader(reader, label)?));
    }
    Ok(read_secret_from_env(env_var))
}

pub(crate) fn resolve_secret_input(
    cli_value: Option<String>,
    from_stdin: bool,
    env_var: &str,
    label: &str,
) -> Result<Option<SecretPassword>> {
    if from_stdin && cli_value.is_none() {
        let stdin = io::stdin();
        return resolve_secret_input_with_reader(None, true, env_var, label, stdin.lock());
    }
    resolve_secret_input_with_reader(cli_value, from_stdin, env_var, label, io::empty())
}

/// Resolves an explicit CLI/stdin/env password and/or 2FA keyfile into a zeroizing [`SecretPassword`].
///
/// Never logs or embeds raw secret material in error messages.
pub(crate) fn resolve_explicit_password(
    password: Option<String>,
    password_stdin: bool,
    keyfile: Option<&Path>,
) -> Result<Option<SecretPassword>> {
    let user_secret = resolve_secret_input(password, password_stdin, ENV_PASSWORD, "password")?;
    match keyfile {
        Some(kf_path) => {
            let derived = derive_2fa_password(user_secret.as_ref(), kf_path)?;
            Ok(Some(derived.derived_password))
        }
        None => Ok(user_secret),
    }
}

/// Resolves an effective read password from explicit credentials (CLI/stdin/env), a 2FA keyfile,
/// or an encrypted vault.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_read_password(
    engine: &dyn ArchiveEngine,
    src: &ArchiveSource,
    archive_name: &str,
    password: Option<String>,
    password_stdin: bool,
    keyfile: Option<&Path>,
    vault: Option<PathBuf>,
    master_password: Option<String>,
    master_password_stdin: bool,
    threads: u32,
    cancel: &CancelToken,
) -> Result<Option<SecretPassword>> {
    let user_secret = resolve_secret_input(password, password_stdin, ENV_PASSWORD, "password")?;
    if let Some(secret) = user_secret {
        return match keyfile {
            Some(kf_path) => Ok(Some(
                derive_2fa_password(Some(&secret), kf_path)?.derived_password,
            )),
            None => Ok(Some(secret)),
        };
    }

    match vault {
        Some(vault_path) => {
            let master_secret = resolve_secret_input(
                master_password,
                master_password_stdin,
                ENV_MASTER_PASSWORD,
                "master password",
            )?
            .ok_or_else(|| {
                SealBoxError::Vault(
                    "--master-password, --master-password-stdin, or SEALBOX_MASTER_PASSWORD is required when using --vault"
                        .into(),
                )
            })?;

            let start = Instant::now();
            let db = SqlitePasswordVault::open(&vault_path, &master_secret)?;
            let now_unix = now_unix_secs();
            let ctx = RankingContext {
                archive_filename: archive_name.to_string(),
                source_hint: None,
                now_unix,
            };
            let mut candidates = db.ranked_probe_candidates(&ctx)?;
            append_ephemeral_hints(&mut candidates, archive_name);

            if let Some(kf_path) = keyfile {
                let mut derived_candidates = Vec::with_capacity(candidates.len());
                for cand in candidates {
                    let derived = derive_2fa_password(Some(&cand.secret), kf_path)?;
                    derived_candidates.push(ProbeCandidate {
                        source: cand.source,
                        secret: derived.derived_password,
                    });
                }
                candidates = derived_candidates;
            }

            // If headers are not encrypted, pick the smallest encrypted entry for ultra-fast probing.
            let target_idx = engine
                .list_entries(src, None)
                .ok()
                .and_then(|entries| pick_fastest_probe_entry(&entries));

            let probe_threads = if threads == 0 {
                std::thread::available_parallelism()
                    .map(|n| n.get().min(8))
                    .unwrap_or(4)
            } else {
                threads as usize
            };

            let outcome = probe_passwords_parallel(
                engine,
                src,
                &candidates,
                target_idx,
                probe_threads,
                cancel,
            )?;

            if let (Some(matched_source), Some(secret)) =
                (outcome.matched_source, outcome.matched_secret)
            {
                match matched_source {
                    CandidateSource::Vault(rec_id) => {
                        let _ = db.record_outcome(rec_id, true, now_unix);
                        println!(
                            "Matched password from vault (record #{rec_id}, {} attempts in {:?})",
                            outcome.attempts,
                            start.elapsed()
                        );
                    }
                    CandidateSource::EphemeralHint => {
                        println!(
                            "Matched password from filename hint ({} attempts in {:?})",
                            outcome.attempts,
                            start.elapsed()
                        );
                    }
                }
                Ok(Some(secret))
            } else {
                Err(SealBoxError::InvalidPassword)
            }
        }
        None => {
            if master_password.is_some() || master_password_stdin {
                return Err(SealBoxError::Vault(
                    "--vault <PATH> is required when using --master-password or --master-password-stdin"
                        .into(),
                ));
            }
            match keyfile {
                Some(kf_path) => Ok(Some(derive_2fa_password(None, kf_path)?.derived_password)),
                None => Ok(None),
            }
        }
    }
}

pub(crate) fn cmd_vault(args: VaultArgs) -> Result<()> {
    if let VaultAction::Keygen { output, bytes } = args.action {
        if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let fingerprint = generate_keyfile(&output, bytes)?;
        println!(
            "Generated 2FA keyfile: {} ({bytes} bytes)",
            output.display()
        );
        println!("Keyfile fingerprint: {fingerprint}");
        return Ok(());
    }

    let vault_path = args.path.ok_or_else(|| {
        SealBoxError::Vault("--path <VAULT_PATH> is required for this vault command".into())
    })?;
    let allow_interactive_current = matches!(args.action, VaultAction::Rekey { .. });
    let master_secret = match resolve_secret_input(
        args.master_password,
        args.master_password_stdin,
        ENV_MASTER_PASSWORD,
        "master password",
    )? {
        Some(secret) => secret,
        None if allow_interactive_current && io::stdin().is_terminal() => {
            prompt_masked_secret("Current master password: ", "current master password")?
        }
        None => {
            return Err(SealBoxError::Vault(
                "--master-password, --master-password-stdin, or SEALBOX_MASTER_PASSWORD is required for this vault command"
                    .into(),
            ));
        }
    };

    match args.action {
        VaultAction::Add {
            label,
            password,
            password_stdin,
            priority,
            tag,
        } => {
            if args.master_password_stdin && password_stdin {
                return Err(SealBoxError::Vault(
                    "cannot specify both --master-password-stdin and --password-stdin on vault add"
                        .into(),
                ));
            }
            let secret = if password_stdin {
                let stdin = io::stdin();
                read_secret_line_from_reader(stdin.lock(), "vault entry password")?
            } else {
                let raw = password.ok_or_else(|| {
                    SealBoxError::Vault(
                        "vault add requires a password argument or --password-stdin".into(),
                    )
                })?;
                SecretPassword::new(raw)
            };
            let db = SqlitePasswordVault::open(&vault_path, &master_secret)?;
            let id = db.upsert_password(&label, &secret, &tag, priority)?;
            println!("Saved password entry #{id} ({})", sanitize_for_terminal(&label));
        }
        VaultAction::List => {
            let db = SqlitePasswordVault::open(&vault_path, &master_secret)?;
            let records = db.list_records()?;
            for r in records {
                let safe_label = sanitize_for_terminal(&r.label);
                let safe_tags: Vec<String> =
                    r.tags.iter().map(|t| sanitize_for_terminal(t)).collect();
                println!(
                    "#{:<3} {:<20} prio={:<3} ok={} fail={} tags={:?}",
                    r.id, safe_label, r.manual_priority, r.success_count, r.failure_count, safe_tags
                );
            }
        }
        VaultAction::Delete { id } => {
            let db = SqlitePasswordVault::open(&vault_path, &master_secret)?;
            let deleted = db.delete_password_by_id(id, now_unix_secs())?;
            if deleted {
                println!("Deleted password entry #{id}");
            } else {
                return Err(SealBoxError::NotFound(format!(
                    "vault password entry #{id} not found"
                )));
            }
        }
        VaultAction::Rekey {
            new_master_password,
            new_master_password_env,
            new_master_password_file,
            new_master_password_stdin,
            json,
        } => {
            if args.master_password_stdin && new_master_password_stdin {
                return Err(SealBoxError::Vault(
                    "cannot specify both --master-password-stdin and --new-master-password-stdin on vault rekey"
                        .into(),
                ));
            }
            ensure_existing_vault_path(&vault_path)?;

            let new_master_secret = if let Some(raw_pw) = new_master_password {
                let secret = SecretPassword::new(raw_pw);
                if secret.is_empty() {
                    return Err(SealBoxError::Vault(
                        "new master password must not be empty".into(),
                    ));
                }
                secret
            } else if let Some(var_name) = new_master_password_env {
                read_required_secret_from_env(&var_name, "new master password")?
            } else if let Some(file_path) = new_master_password_file {
                read_secret_from_file(&file_path, "new master password")?
            } else if new_master_password_stdin {
                let stdin = io::stdin();
                read_secret_line_from_reader(stdin.lock(), "new master password")?
            } else if let Some(env_secret) = read_secret_from_env(ENV_NEW_MASTER_PASSWORD) {
                env_secret
            } else if io::stdin().is_terminal() {
                let first =
                    prompt_masked_secret("New master password: ", "new master password")?;
                let confirm = prompt_masked_secret(
                    "Confirm new master password: ",
                    "new master password confirmation",
                )?;
                if first.expose() != confirm.expose() {
                    return Err(SealBoxError::Vault(
                        "new master passwords do not match".into(),
                    ));
                }
                first
            } else {
                return Err(SealBoxError::Vault(
                    "new master password is required: pass --new-master-password-env, --new-master-password-file, --new-master-password-stdin, --new-master-password, SEALBOX_NEW_MASTER_PASSWORD, or run interactively in a terminal"
                        .into(),
                ));
            };

            let db = SqlitePasswordVault::open(&vault_path, &master_secret)?;
            db.change_master_password(&master_secret, &new_master_secret)?;

            if json {
                let path_json = sealbox_core::to_json_pretty(&vault_path.display().to_string())?;
                println!("{{\n  \"rekeyed\": true,\n  \"vault_path\": {path_json}\n}}");
            } else {
                println!(
                    "Rotated master password for vault: {}",
                    sanitize_for_terminal(&vault_path.display().to_string())
                );
            }
        }
        VaultAction::Import {
            file,
            format,
            tag,
            json,
        } => {
            let db = SqlitePasswordVault::open(&vault_path, &master_secret)?;
            let report = import_passwords_from_file(
                &db,
                &file,
                VaultImportFormat::from(format),
                tag.as_deref(),
            )?;

            if json {
                println!("{}", sealbox_core::to_json_pretty(&report)?);
            } else {
                let fmt_label = match report.detected_format {
                    Some(VaultImportFormat::PlainTextLines) => "txt",
                    Some(VaultImportFormat::Csv) => "csv",
                    Some(VaultImportFormat::Json) => "json",
                    Some(VaultImportFormat::Auto) | None => "auto",
                };
                println!(
                    "Imported passwords from {} (format={fmt_label}): total_parsed={}, inserted={}, deduplicated={}, skipped={}, invalid_rows={}",
                    sanitize_for_terminal(&file.display().to_string()),
                    report.total_parsed,
                    report.inserted,
                    report.deduplicated,
                    report.skipped,
                    report.invalid_rows
                );
            }
        }
        VaultAction::Sync {
            remote_dir,
            remote_name,
        } => {
            let filename = remote_name.unwrap_or_else(|| {
                vault_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("vault.sbvault")
                    .to_string()
            });
            let transport = LocalFolderSyncTransport::new(&remote_dir, filename);
            let stats = sync_vault_with_transport(&vault_path, &master_secret, &transport)?;
            println!(
                "Synced vault {} <-> {}",
                vault_path.display(),
                transport.remote_path().display()
            );
            println!(
                "  inserted={} updated_local={} updated_remote={} tombstones={} unchanged={}",
                stats.inserted,
                stats.updated_local,
                stats.updated_remote,
                stats.tombstones_applied,
                stats.unchanged
            );
        }
        VaultAction::Keygen { .. } => unreachable!("handled above"),
    }

    Ok(())
}
