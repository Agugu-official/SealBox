use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sealbox_core::SealBoxError;
use sealbox_core::archive::{
    ArchiveEntry, ArchiveFormat, CompressOptions, ConflictPolicy, ExtractOptions, ProgressEvent,
    UpdateOperation,
};
use sealbox_core::encoding::CodepageId;
use sealbox_core::filter::FilterOptions;
use sealbox_core::hash::HashAlgorithm;
use sealbox_core::keyfile::generate_keyfile;
use sealbox_core::par2::Par2CreateOptions;
use sealbox_core::password::{PasswordVault, SecretPassword};
use sealbox_core::preview::{PreviewContent, PreviewLimits};
use sealbox_core::recovery::RecoveryConfig;
use sealbox_core::smart_extract::SmartExtractMode;
use sealbox_core::vault::SqlitePasswordVault;
use sealbox_core::vault_import::VaultImportFormat;

use super::archive::{
    build_update_operations, decode_preview_from_bytes, extract_impl, test_archive_impl,
};
use super::tools::password_recovery_impl;

use super::*;
use std::sync::mpsc;

use sealbox_core::archive::CompressItem;
use sealbox_core::hash::{ManifestVerifyStatus, format_manifest};
use sealbox_core::recovery::{RecoveryStrategy, RuleTransform};

struct TestSandbox(PathBuf);

impl TestSandbox {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "sealbox-sdk-worker-{label}-{}-{nanos:x}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create worker test sandbox");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct MockArchiveEngine {
    summary: ArchiveSummary,
    entries: Vec<ArchiveEntry>,
    extract_files: Vec<(String, Vec<u8>)>,
    expected_password: Option<String>,
}

impl ArchiveEngine for MockArchiveEngine {
    fn inspect(&self, _source: &ArchiveSource, password: Option<&str>) -> Result<ArchiveSummary> {
        if self.summary.has_encrypted_headers {
            match (&self.expected_password, password) {
                (Some(expected), Some(got)) if expected == got => {}
                (Some(_), Some(_)) => return Err(SealBoxError::InvalidPassword),
                (Some(_), None) => return Err(SealBoxError::PasswordRequired),
                _ => {}
            }
        }
        Ok(self.summary.clone())
    }

    fn list_entries(
        &self,
        _source: &ArchiveSource,
        password: Option<&str>,
    ) -> Result<Vec<ArchiveEntry>> {
        if self.summary.has_encrypted_headers {
            match (&self.expected_password, password) {
                (Some(expected), Some(got)) if expected == got => {}
                (Some(_), Some(_)) => return Err(SealBoxError::InvalidPassword),
                (Some(_), None) => return Err(SealBoxError::PasswordRequired),
                _ => {}
            }
        }
        Ok(self.entries.clone())
    }

    fn test_password(
        &self,
        _source: &ArchiveSource,
        password: &str,
        _target_entry_index: Option<u32>,
        cancel: &CancelToken,
    ) -> Result<bool> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }
        Ok(self.expected_password.as_deref() == Some(password))
    }

    fn extract(
        &self,
        _source: &ArchiveSource,
        password: Option<&str>,
        options: &ExtractOptions,
        cancel: &CancelToken,
        on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        if let Some(expected) = &self.expected_password {
            match password {
                Some(got) if got == expected => {}
                Some(_) => return Err(SealBoxError::InvalidPassword),
                None => return Err(SealBoxError::PasswordRequired),
            }
        }
        let mut completed = 0u64;
        let total: u64 = self.extract_files.iter().map(|(_, b)| b.len() as u64).sum();
        for (rel, data) in &self.extract_files {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            let out = Path::new(&options.output_dir).join(rel);
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out, data)?;
            completed = completed.saturating_add(data.len() as u64);
            on_progress(ProgressEvent {
                completed_bytes: completed,
                total_bytes: total,
                current_entry: rel.clone(),
            });
        }
        Ok(())
    }

    fn test_archive(
        &self,
        _source: &ArchiveSource,
        password: Option<&str>,
        _threads: u32,
        cancel: &CancelToken,
        _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }
        if let Some(expected) = &self.expected_password {
            match password {
                Some(got) if got == expected => {}
                Some(_) => return Err(SealBoxError::InvalidPassword),
                None => return Err(SealBoxError::PasswordRequired),
            }
        }
        Ok(())
    }

    fn compress(
        &self,
        output_archive: &Path,
        _items: &[CompressItem],
        _options: &CompressOptions,
        _cancel: &CancelToken,
        _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        fs::write(output_archive, b"MOCK_ARCHIVE")?;
        Ok(())
    }
}

fn make_entry(index: u32, path: &str, size: u64, is_dir: bool) -> ArchiveEntry {
    ArchiveEntry {
        index,
        path: path.to_string(),
        is_dir,
        size,
        packed_size: size,
        modified_unix_secs: None,
        crc32: None,
        is_encrypted: false,
        is_symlink: false,
    }
}

fn synthetic_4x4_bmp() -> Vec<u8> {
    let mut bmp = Vec::with_capacity(102);
    // BITMAPFILEHEADER (14 bytes)
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&102u32.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&54u32.to_le_bytes());
    // BITMAPINFOHEADER (40 bytes)
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&4i32.to_le_bytes());
    bmp.extend_from_slice(&4i32.to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&24u16.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&48u32.to_le_bytes());
    bmp.extend_from_slice(&2835u32.to_le_bytes());
    bmp.extend_from_slice(&2835u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    // 4x4 BGR pixels (each row = 12 bytes, already 4-byte aligned)
    for _ in 0..16 {
        bmp.extend_from_slice(&[0x40, 0x80, 0xC0]);
    }
    bmp
}

#[test]
fn should_prompt_save_password_checks_vault_membership() {
    let sandbox = TestSandbox::new("prompt-save");
    let master = SecretPassword::new("MasterKey#2026");
    let vault = SqlitePasswordVault::open(sandbox.path().join("v.sbvault"), &master).unwrap();
    let candidate = SecretPassword::new("ArchivePass!99");

    // Vault locked -> never prompt.
    assert!(!should_prompt_save_password(None, &candidate, true));
    // Non-manual (e.g. vault match / keyfile) -> never prompt.
    assert!(!should_prompt_save_password(
        Some(&vault),
        &candidate,
        false
    ));
    // Manual plain password unknown to unlocked vault -> prompt!
    assert!(should_prompt_save_password(Some(&vault), &candidate, true));

    // Once saved, prompt flips to false.
    let (_, inserted) = vault
        .save_discovered_password("sample.7z", &candidate, &[])
        .unwrap();
    assert!(inserted);
    assert!(!should_prompt_save_password(Some(&vault), &candidate, true));
}

#[test]
fn resolve_effective_password_handles_empty_and_2fa_keyfile() {
    let sandbox = TestSandbox::new("eff-pwd");
    let (none_pwd, none_fp) =
        resolve_effective_password(Some(SecretPassword::new("")), None).unwrap();
    assert!(none_pwd.is_none());
    assert!(none_fp.is_none());

    let kf_path = sandbox.path().join("secret.key");
    let expected_fp = generate_keyfile(&kf_path, 64).unwrap();

    let (derived_pwd, derived_fp) = resolve_effective_password(
        Some(SecretPassword::new("user-pass")),
        Some(kf_path.as_path()),
    )
    .unwrap();
    assert_eq!(derived_fp.as_deref(), Some(expected_fp.as_str()));
    assert_eq!(derived_pwd.as_ref().unwrap().expose().len(), 64);

    // Empty keyfile path is ignored cleanly.
    let (plain_pwd, plain_fp) =
        resolve_effective_password(Some(SecretPassword::new("only-pass")), Some(Path::new("")))
            .unwrap();
    assert_eq!(plain_pwd.as_ref().unwrap().expose(), "only-pass");
    assert!(plain_fp.is_none());
}

#[test]
fn request_debug_output_never_leaks_plaintext_passwords() {
    let secret_text = "ULTRA_SECRET_DO_NOT_LEAK_42";
    let open_req = OpenArchiveRequest {
        path: PathBuf::from("a.7z"),
        display_title: None,
        manual_password: Some(SecretPassword::new(secret_text)),
        keyfile_path: None,
        auto_unwrap_tar: true,
        probe_threads: 0,
    };
    let extract_req = ExtractRequest {
        archive_path: PathBuf::from("a.7z"),
        output_dir: PathBuf::from("out"),
        password: Some(SecretPassword::new(secret_text)),
        keyfile_path: None,
        selected_indices: Vec::new(),
        smart_extract: true,
        strip_single_redundant_dir: false,
        conflict_policy: ConflictPolicy::Overwrite,
        preserve_paths: true,
        threads: 0,
        max_total_uncompressed_bytes: None,
    };
    let compress_req = CompressRequest {
        output_path: PathBuf::from("out.7z"),
        inputs: vec![PathBuf::from("in.txt")],
        options: CompressOptions {
            password: Some(SecretPassword::new(secret_text)),
            ..CompressOptions::default()
        },
        filter: FilterOptions::default(),
        high_speed_mode: false,
        strip_metadata: false,
        deterministic: false,
        keyfile_path: None,
        sfx_flavor: None,
        sfx_stub_path: None,
        verify_sfx: true,
    };
    let vault_req = VaultUnlockRequest {
        vault_path: PathBuf::from("v.sbvault"),
        master_password: SecretPassword::new(secret_text),
    };
    let save_req = VaultSaveDiscoveredRequest {
        suggested_label: "lbl".into(),
        secret: SecretPassword::new(secret_text),
        tags: Vec::new(),
    };
    let rekey_req = VaultChangeMasterRequest {
        current_master: SecretPassword::new(secret_text),
        new_master: SecretPassword::new("NEW_ULTRA_SECRET_DO_NOT_LEAK_99"),
    };

    for rendered in [
        format!("{open_req:?}"),
        format!("{extract_req:?}"),
        format!("{compress_req:?}"),
        format!("{vault_req:?}"),
        format!("{save_req:?}"),
        format!("{rekey_req:?}"),
    ] {
        assert!(
            !rendered.contains(secret_text)
                && !rendered.contains("NEW_ULTRA_SECRET_DO_NOT_LEAK_99"),
            "Debug output leaked plaintext password: {rendered}"
        );
    }
}

#[test]
fn decode_preview_from_bytes_supports_text_hex_image_and_thumbnail() {
    let limits = PreviewLimits::default();

    // 1. Text preview
    let text_entry = make_entry(0, "notes/readme.txt", 13, false);
    let text_res = decode_preview_from_bytes(
        &text_entry,
        b"hello\nsealbox",
        CodepageId::Utf8,
        false,
        &limits,
        None,
    )
    .unwrap();
    match text_res {
        PreviewContent::Text(tp) => {
            assert_eq!(tp.content, "hello\nsealbox");
            assert_eq!(tp.line_count, 2);
            assert!(!tp.truncated);
        }
        other => panic!("expected Text preview, got {other:?}"),
    }

    // 2. Forced Hex preview
    let hex_res =
        decode_preview_from_bytes(&text_entry, b"ABCD", CodepageId::Auto, true, &limits, None)
            .unwrap();
    match hex_res {
        PreviewContent::Hex(hp) => {
            assert_eq!(hp.total_bytes_previewed, 4);
            assert_eq!(hp.lines.len(), 1);
            assert_eq!(hp.lines[0].ascii, "ABCD");
        }
        other => panic!("expected Hex preview, got {other:?}"),
    }

    // 3. Full image + downscaled thumbnail preview
    let bmp_bytes = synthetic_4x4_bmp();
    let img_entry = make_entry(1, "gallery/tile.bmp", bmp_bytes.len() as u64, false);
    let full = decode_preview_from_bytes(
        &img_entry,
        &bmp_bytes,
        CodepageId::Auto,
        false,
        &limits,
        None,
    )
    .unwrap();
    match full {
        PreviewContent::Image(img) => {
            assert_eq!(img.width, 4);
            assert_eq!(img.height, 4);
            assert_eq!(img.format_name, "BMP");
        }
        other => panic!("expected Image preview, got {other:?}"),
    }

    let thumb = decode_preview_from_bytes(
        &img_entry,
        &bmp_bytes,
        CodepageId::Auto,
        false,
        &limits,
        Some((2, 2)),
    )
    .unwrap();
    match thumb {
        PreviewContent::Image(img) => {
            assert_eq!(img.width, 2);
            assert_eq!(img.height, 2);
            assert_eq!(img.original_width, 4);
            assert_eq!(img.original_height, 4);
        }
        other => panic!("expected thumbnail Image preview, got {other:?}"),
    }

    // 4. External-only classification
    let bin_entry = make_entry(2, "installer/setup.exe", 999, false);
    let ext_only =
        decode_preview_from_bytes(&bin_entry, &[], CodepageId::Auto, false, &limits, None).unwrap();
    assert_eq!(
        ext_only,
        PreviewContent::ExternalOnly {
            extension: "exe".to_string(),
            size: 999,
        }
    );
}

#[test]
fn extract_strip_top_dir_and_bomb_guard_with_mock_engine() {
    let sandbox = TestSandbox::new("extract-mock");
    let out_dir = sandbox.path().join("extracted");

    let mock = MockArchiveEngine {
        summary: ArchiveSummary {
            format: ArchiveFormat::Zip,
            entry_count: 1,
            total_uncompressed_size: 11,
            total_packed_size: 11,
            has_encrypted_headers: false,
            has_encrypted_entries: false,
            is_solid: false,
        },
        entries: vec![make_entry(0, "project/hello.txt", 11, false)],
        extract_files: vec![("project/hello.txt".into(), b"hello world".to_vec())],
        expected_password: None,
    };

    let cancel = CancelToken::new();
    let req = ExtractRequest {
        archive_path: sandbox.path().join("project.zip"),
        output_dir: out_dir.clone(),
        password: None,
        keyfile_path: None,
        selected_indices: Vec::new(),
        smart_extract: true,
        strip_single_redundant_dir: true,
        conflict_policy: ConflictPolicy::Overwrite,
        preserve_paths: true,
        threads: 1,
        max_total_uncompressed_bytes: Some(1024),
    };
    let res = extract_impl(&mock, None, req, &cancel, &|_| {}).unwrap();
    assert!(!res.matched_from_vault);
    assert_eq!(
        res.smart_mode,
        Some(SmartExtractMode::ExtractAndStripTopDir {
            top_dir: "project".to_string()
        })
    );
    assert_eq!(fs::read(out_dir.join("hello.txt")).unwrap(), b"hello world");

    // Tight Zip-Bomb cap must reject with LimitExceeded.
    let bomb_req = ExtractRequest {
        archive_path: sandbox.path().join("project.zip"),
        output_dir: sandbox.path().join("bomb-out"),
        password: None,
        keyfile_path: None,
        selected_indices: Vec::new(),
        smart_extract: false,
        strip_single_redundant_dir: false,
        conflict_policy: ConflictPolicy::Overwrite,
        preserve_paths: true,
        threads: 1,
        max_total_uncompressed_bytes: Some(4),
    };
    assert!(matches!(
        extract_impl(&mock, None, bomb_req, &cancel, &|_| {}),
        Err(SealBoxError::LimitExceeded(_))
    ));
}

#[test]
fn extract_and_test_auto_probe_unlocked_vault() {
    let sandbox = TestSandbox::new("extract-test-vault");
    let vault_path = sandbox.path().join("probe.sbvault");
    let vault = SqlitePasswordVault::open(&vault_path, &SecretPassword::new("Master#2026"))
        .expect("open test vault");
    vault
        .upsert_password("wrong", &SecretPassword::new("nope-1"), &[], 0)
        .unwrap();
    vault
        .upsert_password("right", &SecretPassword::new("Secret-Vault-Pass!"), &[], 5)
        .unwrap();

    let mock = MockArchiveEngine {
        summary: ArchiveSummary {
            format: ArchiveFormat::SevenZip,
            entry_count: 1,
            total_uncompressed_size: 7,
            total_packed_size: 7,
            has_encrypted_headers: true,
            has_encrypted_entries: true,
            is_solid: false,
        },
        entries: vec![make_entry(0, "secret.txt", 7, false)],
        extract_files: vec![("secret.txt".into(), b"topsec!".to_vec())],
        expected_password: Some("Secret-Vault-Pass!".to_string()),
    };

    let cancel = CancelToken::new();
    let out_dir = sandbox.path().join("out");
    let req = ExtractRequest {
        archive_path: sandbox.path().join("locked.7z"),
        output_dir: out_dir.clone(),
        password: None,
        keyfile_path: None,
        selected_indices: Vec::new(),
        smart_extract: false,
        strip_single_redundant_dir: false,
        conflict_policy: ConflictPolicy::Overwrite,
        preserve_paths: true,
        threads: 1,
        max_total_uncompressed_bytes: None,
    };
    let ext_res = extract_impl(&mock, Some(&vault), req, &cancel, &|_| {}).unwrap();
    assert!(ext_res.matched_from_vault);
    assert_eq!(fs::read(out_dir.join("secret.txt")).unwrap(), b"topsec!");

    let test_res = test_archive_impl(
        &mock,
        Some(&vault),
        TestArchiveRequest {
            archive_path: sandbox.path().join("locked.7z"),
            password: None,
            keyfile_path: None,
            threads: 1,
        },
        &cancel,
        &|_| {},
    )
    .unwrap();
    assert!(test_res.matched_from_vault);

    // Without vault and without manual password -> PasswordRequired.
    let err = test_archive_impl(
        &mock,
        None,
        TestArchiveRequest {
            archive_path: sandbox.path().join("locked.7z"),
            password: None,
            keyfile_path: None,
            threads: 1,
        },
        &cancel,
        &|_| {},
    );
    assert!(matches!(err, Err(SealBoxError::PasswordRequired)));
}

#[test]
fn build_update_operations_validates_renames_and_prefix() {
    let sandbox = TestSandbox::new("update-ops");
    let add_file = sandbox.path().join("new.txt");
    fs::write(&add_file, b"abc").unwrap();

    let existing = vec![
        make_entry(0, "keep.txt", 4, false),
        make_entry(1, "old.txt", 4, false),
        make_entry(2, "drop.txt", 4, false),
    ];

    let planned = build_update_operations(
        &existing,
        std::slice::from_ref(&add_file),
        Some("docs/sub"),
        &[2],
        &[(1, "renamed.txt".to_string())],
        None,
    )
    .unwrap();
    assert_eq!(planned.kept, 1);
    assert_eq!(planned.renamed, 1);
    assert_eq!(planned.deleted, 1);
    assert_eq!(planned.added, 1);
    assert!(planned.ops.iter().any(|op| matches!(
        op,
        UpdateOperation::Add(item) if item.archive_path == "docs/sub/new.txt"
    )));

    // Zip-Slip rename target is rejected.
    assert!(matches!(
        build_update_operations(
            &existing,
            &[],
            None,
            &[],
            &[(1, "../escape.txt".to_string())],
            None
        ),
        Err(SealBoxError::UnsafePath(_))
    ));
}

#[test]
fn vault_hash_par2_and_recovery_helpers_work_off_thread() {
    let sandbox = TestSandbox::new("toolbox");
    let vault_path = sandbox.path().join("sub").join("user.sbvault");
    let remote_dir = sandbox.path().join("cloud");
    let master = SecretPassword::new("StrongMaster#2026");

    // 1. vault_unlock_job -> vault_save_discovered_job -> vault_sync_job
    let (tx, rx) = mpsc::channel();
    vault_unlock_job(
        VaultUnlockRequest {
            vault_path: vault_path.clone(),
            master_password: master.clone(),
        },
        move |res| {
            let _ = tx.send(res);
        },
    );
    let unlocked = rx.recv().unwrap().unwrap();
    assert!(unlocked.records.is_empty());

    let (tx, rx) = mpsc::channel();
    vault_save_discovered_job(
        Arc::clone(&unlocked.vault),
        VaultSaveDiscoveredRequest {
            suggested_label: "release.7z".into(),
            secret: SecretPassword::new("FoundPass!1"),
            tags: vec!["release".into()],
        },
        move |res| {
            let _ = tx.send(res);
        },
    );
    let saved = rx.recv().unwrap().unwrap();
    assert!(saved.inserted);
    assert_eq!(saved.records.len(), 1);

    let (tx, rx) = mpsc::channel();
    vault_sync_job(
        Some(Arc::clone(&unlocked.vault)),
        VaultSyncRequest {
            local_vault_path: vault_path,
            master_password: master,
            remote_dir: remote_dir.clone(),
            remote_filename: None,
        },
        move |res| {
            let _ = tx.send(res);
        },
    );
    let synced = rx.recv().unwrap().unwrap();
    assert!(synced.remote_path.is_file());
    assert_eq!(synced.refreshed_records.as_ref().map(Vec::len), Some(1));

    // 2. keygen_job
    let key_out = sandbox.path().join("my.key");
    let (tx, rx) = mpsc::channel();
    keygen_job(
        KeygenRequest {
            output_path: key_out.clone(),
            size_bytes: 128,
        },
        move |res| {
            let _ = tx.send(res);
        },
    );
    let kg = rx.recv().unwrap().unwrap();
    assert_eq!(kg.fingerprint.len(), 64);
    assert!(key_out.is_file());

    // 3. hash_file_job + verify_manifest_job
    let sample_file = sandbox.path().join("payload.bin");
    fs::write(&sample_file, b"sealbox-payload-12345").unwrap();
    let (tx, rx) = mpsc::channel();
    hash_file_job(
        HashFileRequest {
            path: sample_file.clone(),
            algorithms: vec![HashAlgorithm::Sha256, HashAlgorithm::Blake3],
        },
        CancelToken::new(),
        |_, _| {},
        move |res| {
            let _ = tx.send(res);
        },
    );
    let hash_report = rx.recv().unwrap().unwrap();
    let sha256 = hash_report
        .digest(HashAlgorithm::Sha256)
        .unwrap()
        .to_string();

    let manifest_path = sandbox.path().join("checksums.sha256");
    fs::write(
        &manifest_path,
        format_manifest(&[(sha256, "payload.bin".to_string())]),
    )
    .unwrap();
    let (tx, rx) = mpsc::channel();
    verify_manifest_job(
        VerifyManifestRequest {
            manifest_path,
            base_dir: None,
            algorithm: None,
        },
        CancelToken::new(),
        move |res| {
            let _ = tx.send(res);
        },
    );
    let verified = rx.recv().unwrap().unwrap();
    assert_eq!(verified.algorithm, HashAlgorithm::Sha256);
    assert_eq!(verified.items.len(), 1);
    assert_eq!(verified.items[0].status, ManifestVerifyStatus::Ok);

    // 4. par2_create_job + par2_verify_job + par2_repair_job
    let par2_index = sandbox.path().join("payload.bin.par2");
    let (tx, rx) = mpsc::channel();
    par2_create_job(
        Par2CreateRequest {
            input_files: vec![sample_file.clone()],
            output_index_path: par2_index.clone(),
            options: Par2CreateOptions::default(),
        },
        CancelToken::new(),
        move |res| {
            let _ = tx.send(res);
        },
    );
    let created = rx.recv().unwrap().unwrap();
    assert!(created.recovery_slices_created > 0);

    let (tx, rx) = mpsc::channel();
    par2_verify_job(par2_index.clone(), CancelToken::new(), move |res| {
        let _ = tx.send(res);
    });
    let par2_verify = rx.recv().unwrap().unwrap();
    assert!(par2_verify.all_intact);

    // Corrupt a single slice within the 10% recovery budget and verify par2_repair_job restores exact bytes.
    let mut corrupted = b"sealbox-payload-12345".to_vec();
    corrupted[0] ^= 0xFF;
    fs::write(&sample_file, &corrupted).unwrap();
    let (tx, rx) = mpsc::channel();
    par2_repair_job(par2_index, CancelToken::new(), move |res| {
        let _ = tx.send(res);
    });
    let repaired = rx.recv().unwrap().unwrap();
    assert!(repaired.verified_after_repair);
    assert_eq!(fs::read(&sample_file).unwrap(), b"sealbox-payload-12345");

    // 5. diagnose_7z_job
    let (tx, rx) = mpsc::channel();
    diagnose_7z_job(sample_file, move |res| {
        let _ = tx.send(res);
    });
    let diag = rx.recv().unwrap().unwrap();
    assert!(!diag.has_start_signature);

    // 6. password_recovery_impl with MockArchiveEngine
    let mock = MockArchiveEngine {
        summary: ArchiveSummary {
            format: ArchiveFormat::Zip,
            entry_count: 1,
            total_uncompressed_size: 8,
            total_packed_size: 8,
            has_encrypted_headers: false,
            has_encrypted_entries: true,
            is_solid: false,
        },
        entries: vec![ArchiveEntry {
            is_encrypted: true,
            ..make_entry(0, "secret.txt", 8, false)
        }],
        extract_files: Vec::new(),
        expected_password: Some("53cr3t".to_string()),
    };
    let recovery_req = PasswordRecoveryRequest {
        archive_path: sandbox.path().join("locked.zip"),
        config: RecoveryConfig::new(RecoveryStrategy::WordlistList {
            candidates: vec!["wrong".into(), "secret".into()],
            rules: vec![RuleTransform::AsIs, RuleTransform::LeetSpeak],
        }),
    };
    let outcome =
        password_recovery_impl(&mock, recovery_req, &CancelToken::new(), &|_| {}).unwrap();
    assert_eq!(
        outcome.found_password.as_ref().map(SecretPassword::expose),
        Some("53cr3t")
    );
    assert!(outcome.attempts >= 2);
}

#[test]
fn vault_change_master_and_import_jobs_work_off_thread_without_leaking_secrets() {
    let sandbox = TestSandbox::new("vault-rekey-import");
    let vault_path = sandbox.path().join("rotate.sbvault");
    let old_master = SecretPassword::new("OldMaster#2026");
    let new_master = SecretPassword::new("NewMaster#2027");

    let vault = Arc::new(SqlitePasswordVault::open(&vault_path, &old_master).unwrap());

    // 1. Batch import from CSV off-thread.
    let csv_path = sandbox.path().join("passwords.csv");
    fs::write(
        &csv_path,
        "label,password,tags,priority\nalpha,SecretAlpha!1,work,5\nbeta,SecretBeta!2,home,0\ndup_alpha,SecretAlpha!1,work,1\n",
    )
    .unwrap();

    let (tx, rx) = mpsc::channel();
    vault_import_job(
        Arc::clone(&vault),
        VaultImportRequest {
            file_path: csv_path,
            format: VaultImportFormat::Auto,
            default_tag: None,
        },
        move |res| {
            let _ = tx.send(res);
        },
    );
    let imported = rx.recv().unwrap().unwrap();
    assert_eq!(
        imported.report.detected_format,
        Some(VaultImportFormat::Csv)
    );
    assert_eq!(imported.report.inserted, 2);
    assert_eq!(imported.report.deduplicated, 1);
    assert_eq!(imported.report.invalid_rows, 0);
    assert_eq!(imported.records.len(), 2);
    let debug_rep = format!("{:?}", imported.report);
    assert!(!debug_rep.contains("SecretAlpha!1"));
    assert!(!debug_rep.contains("SecretBeta!2"));

    // 2. Wrong current master password is rejected without mutating vault.
    let (tx, rx) = mpsc::channel();
    vault_change_master_job(
        Arc::clone(&vault),
        VaultChangeMasterRequest {
            current_master: SecretPassword::new("WrongMaster"),
            new_master: new_master.clone(),
        },
        move |res| {
            let _ = tx.send(res);
        },
    );
    let bad_res = rx.recv().unwrap();
    assert!(matches!(bad_res, Err(SealBoxError::InvalidPassword)));

    // 3. Valid master password rotation succeeds off-thread.
    let (tx, rx) = mpsc::channel();
    vault_change_master_job(
        Arc::clone(&vault),
        VaultChangeMasterRequest {
            current_master: old_master.clone(),
            new_master: new_master.clone(),
        },
        move |res| {
            let _ = tx.send(res);
        },
    );
    rx.recv().unwrap().unwrap();

    // Live handle and reopened handle both decrypt preserved entries under new master only.
    assert_eq!(vault.list_records().unwrap().len(), 2);
    drop(vault);
    assert!(matches!(
        SqlitePasswordVault::open(&vault_path, &old_master),
        Err(SealBoxError::InvalidPassword)
    ));
    let reopened = SqlitePasswordVault::open(&vault_path, &new_master).unwrap();
    assert_eq!(reopened.list_records().unwrap().len(), 2);
    assert!(
        reopened
            .find_record_by_secret(&SecretPassword::new("SecretAlpha!1"))
            .unwrap()
            .is_some()
    );
}

fn await_job<T: Send + 'static>(
    start: impl FnOnce(Box<dyn FnOnce(Result<T>) + Send>),
) -> Result<T> {
    let (tx, rx) = mpsc::sync_channel(1);
    start(Box::new(move |outcome| {
        tx.send(outcome).expect("job receiver dropped");
    }));
    rx.recv_timeout(std::time::Duration::from_secs(30))
        .expect("job did not complete")
}

#[test]
fn manual_vault_jobs_round_trip_only_metadata() {
    let sandbox = TestSandbox::new("manual-record");
    let unlocked = await_job(|done| {
        vault_unlock_job(
            VaultUnlockRequest {
                vault_path: sandbox.path().join("test.sbvault"),
                master_password: SecretPassword::new("test-only master"),
            },
            done,
        )
    })
    .unwrap();
    let vault = unlocked.vault;
    let records = await_job(|done| {
        vault_upsert_job(
            vault.clone(),
            "sample".into(),
            SecretPassword::new("test-only value"),
            vec!["backup".into()],
            7,
            done,
        )
    })
    .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].label, "sample");
    assert_eq!(records[0].tags, ["backup"]);
    assert_eq!(records[0].manual_priority, 7);
    assert!(!format!("{records:?}").contains("test-only"));
    let remaining = await_job(|done| vault_delete_job(vault.clone(), records[0].id, done)).unwrap();
    assert!(remaining.is_empty());
    assert!(vault.list_records().unwrap().is_empty());
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod native_jobs {
    use super::*;
    use crate::{ArchiveDiffOptions, ExtractOptions, GrepPattern, SevenZipEngine};

    fn native_engine() -> Option<SevenZipEngine> {
        let dir = if crate::FOSS {
            "win-x64-foss"
        } else {
            "win-x64"
        };
        let dll = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../build/native")
            .join(dir)
            .join("7z.dll");
        if !dll.is_file() {
            eprintln!("Skipping SDK E2E: {} not found", dll.display());
            return None;
        }
        eprintln!("SDK E2E engine: {}", dll.display());
        Some(SevenZipEngine::load(&dll).expect("load SDK test engine"))
    }

    fn pack(engine: &SevenZipEngine, output_path: &Path, inputs: Vec<PathBuf>) -> CompressResult {
        let request = CompressRequest {
            output_path: output_path.to_owned(),
            inputs,
            options: CompressOptions::default(),
            filter: FilterOptions::default(),
            high_speed_mode: true,
            strip_metadata: true,
            deterministic: true,
            keyfile_path: None,
            sfx_flavor: None,
            sfx_stub_path: None,
            verify_sfx: false,
        };
        await_job(|done| compress_job(engine.clone(), request, CancelToken::new(), |_| {}, done))
            .unwrap()
    }

    #[test]
    fn deterministic_pack_diff_changed_extract_and_grep() {
        let Some(engine) = native_engine() else {
            return;
        };
        let sandbox = TestSandbox::new("diff");
        let dir = sandbox.path();
        let stable = dir.join("stable.txt");
        let revised = dir.join("notes.txt");
        let added = dir.join("new.txt");
        fs::write(&stable, "same").unwrap();
        fs::write(&revised, "original").unwrap();
        let left = dir.join("a.7z");
        let right = dir.join("b.7z");
        let repeated = dir.join("repeat.7z");
        let packed = pack(&engine, &left, vec![stable.clone(), revised.clone()]);
        assert_eq!(packed.repro_summary.unwrap().output_item_count, 2);
        assert_eq!(
            packed.total_output_bytes,
            fs::metadata(&left).unwrap().len()
        );
        pack(&engine, &repeated, vec![revised.clone(), stable.clone()]);
        assert_eq!(fs::read(&left).unwrap(), fs::read(repeated).unwrap());
        fs::write(&revised, "changed\nneedle\n").unwrap();
        fs::write(&added, "new").unwrap();
        pack(&engine, &right, vec![added, stable, revised]);
        let report = await_job(|done| {
            diff_job(
                engine.clone(),
                left,
                None,
                right.clone(),
                None,
                ArchiveDiffOptions {
                    ignore_timestamps: true,
                    ..Default::default()
                },
                done,
            )
        })
        .unwrap();
        assert_eq!((report.summary.added, report.summary.modified), (1, 1));
        let dest = dir.join("changes");
        let options = ExtractOptions {
            output_dir: dest.to_string_lossy().into_owned(),
            preserve_paths: true,
            ..Default::default()
        };
        let cancel = CancelToken::new();
        cancel.cancel();
        let cancelled = await_job(|done| {
            extract_changed_job(
                engine.clone(),
                right.clone(),
                None,
                report.clone(),
                options.clone(),
                cancel,
                done,
            )
        });
        assert!(matches!(cancelled, Err(SealBoxError::Cancelled)));
        assert!(!dest.exists());
        let extracted = await_job(|done| {
            extract_changed_job(
                engine.clone(),
                right.clone(),
                None,
                report,
                options,
                CancelToken::new(),
                done,
            )
        })
        .unwrap();
        assert_eq!(extracted.extracted_paths.len(), 2);
        assert!(!dest.join("stable.txt").exists());
        assert_eq!(
            fs::read(dest.join("notes.txt")).unwrap(),
            b"changed\nneedle\n"
        );
        assert_eq!(fs::read(dest.join("new.txt")).unwrap(), b"new");
        let found = await_job(|done| {
            grep_job(
                engine,
                right,
                None,
                GrepPattern::literal("needle", true),
                CancelToken::new(),
                |_| {},
                done,
            )
        })
        .unwrap();
        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.matches[0].entry_path, "notes.txt");
        assert_eq!(found.matches[0].line_number, 2);
    }

    #[test]
    fn thumbnail_stream_survives_bad_image_and_external_preview_is_scoped() {
        let Some(engine) = native_engine() else {
            return;
        };
        let sandbox = TestSandbox::new("preview");
        let dir = sandbox.path();
        let good = dir.join("good.bmp");
        let bad = dir.join("bad.bmp");
        fs::write(&good, synthetic_4x4_bmp()).unwrap();
        fs::write(&bad, b"not an image").unwrap();
        let archive = dir.join("images.7z");
        pack(&engine, &archive, vec![bad, good]);
        let opened = await_job(|done| {
            open_archive_job(
                engine.clone(),
                None,
                OpenArchiveRequest {
                    path: archive.clone(),
                    display_title: None,
                    manual_password: None,
                    keyfile_path: None,
                    auto_unwrap_tar: false,
                    probe_threads: 1,
                },
                CancelToken::new(),
                done,
            )
        })
        .unwrap();
        let good = opened
            .entries
            .iter()
            .find(|e| e.path == "good.bmp")
            .unwrap()
            .clone();
        let bad = opened.entries.iter().find(|e| e.path == "bad.bmp").unwrap();
        let mut indices = [bad.index, good.index].into_iter();
        let (tx, rx) = mpsc::channel();
        await_job(|done| {
            thumbnail_stream_job(
                opened.session,
                2,
                CancelToken::new(),
                move |_| indices.next(),
                move |index, decoded| {
                    tx.send((index, decoded.map(|f| (f.width, f.height))))
                        .unwrap()
                },
                done,
            )
        })
        .unwrap();
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            [(bad.index, None), (good.index, Some((2, 2)))]
        );
        let (guard, path) =
            await_job(|done| external_preview_job(engine, archive, None, good, done)).unwrap();
        assert!(path.starts_with(guard.path()));
        assert_eq!(fs::read(&path).unwrap(), synthetic_4x4_bmp());
        drop(guard);
        assert!(!path.exists());
    }
}
