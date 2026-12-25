//! UniFFI bindings crate for Android (Kotlin) native UI and other thin native shells.
//!
//! All heavy archive state (virtual trees, open sessions, vault connections, probe pools) stays
//! inside Rust behind UniFFI Objects so foreign UI layers stay thin, fast, and low-memory.
//! Password secrets are wrapped in `SecretPassword` (`ZeroizeOnDrop`) and are kept inside Rust
//! whenever vault-record APIs (`*_with_vault_record`, `probe_*_with_vault`) are used.

use std::path::Path;
use std::sync::Arc;

use sealbox_core::{
    hash::{self, HashAlgorithm},
    keyfile,
    password::SecretPassword,
    preview::{self, PreviewLimits},
    security,
    smart_extract::SmartExtractPolicy,
    sync::{self, LocalFolderSyncTransport, WebDavSyncConfig},
};

mod callbacks;
mod cancel_progress;
mod engine;
mod error;
mod tree;
mod types;
mod vault;

const _: () = assert!(
    cfg!(feature = "foss") == sealbox_core::FOSS,
    "sealbox-ffi and sealbox-core must use the same foss feature"
);

pub use callbacks::{FfiCancelToken, FfiProgressListener, FfiSyncTransport};
pub use engine::{FfiArchiveEngine, FfiArchiveSession};
pub use error::FfiError;
pub use tree::FfiVirtualTree;
pub use types::{
    FfiArchiveEntry, FfiArchiveSummary, FfiBreadcrumb, FfiCodepage, FfiConflictPolicy,
    FfiDecodedImage, FfiDirItem, FfiDirSidebarEntry, FfiExtractOptions, FfiFileHashReport,
    FfiHashAlgorithm, FfiHashDigest, FfiHexLine, FfiHexPreview, FfiKeyfileDerivation,
    FfiMergeStats, FfiPasswordRecord, FfiPreviewContent, FfiPreviewKind, FfiPreviewLimits,
    FfiProbeOutcome, FfiProgressEvent, FfiSavedPasswordResult, FfiSmartExtractMode,
    FfiSmartExtractPlan, FfiSmartExtractPolicy, FfiSortColumn, FfiSortOrder, FfiTextPreview,
    FfiWebDavSyncConfig,
};
pub use vault::FfiPasswordVault;

uniffi::setup_scaffolding!();

#[uniffi::export]
pub fn sealbox_core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[uniffi::export]
pub fn sanitize_entry_path(raw: String) -> Option<String> {
    security::sanitize_archive_path(&raw)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

#[uniffi::export]
pub fn default_preview_limits() -> FfiPreviewLimits {
    PreviewLimits::default().into()
}

#[uniffi::export]
pub fn default_smart_extract_policy() -> FfiSmartExtractPolicy {
    SmartExtractPolicy::default().into()
}

#[uniffi::export]
pub fn is_supported_image_ext(path: String) -> bool {
    preview::is_supported_image_ext(&path)
}

#[uniffi::export]
pub fn is_likely_text_ext(path: String) -> bool {
    preview::is_likely_text_ext(&path)
}

#[uniffi::export]
pub fn validate_webdav_config(config: FfiWebDavSyncConfig) -> Result<String, FfiError> {
    let core_cfg: WebDavSyncConfig = config.into();
    Ok(core_cfg.full_url()?)
}

#[uniffi::export]
pub fn sync_vault_with_folder(
    local_path: String,
    master_password: String,
    sync_dir: String,
    vault_filename: String,
) -> Result<FfiMergeStats, FfiError> {
    let secret = SecretPassword::new(master_password);
    let transport = LocalFolderSyncTransport::new(sync_dir, vault_filename);
    let stats = sync::sync_vault_with_transport(Path::new(&local_path), &secret, &transport)?;
    Ok(stats.into())
}

#[uniffi::export]
pub fn sync_vault_with_transport(
    local_path: String,
    master_password: String,
    transport: Arc<dyn FfiSyncTransport>,
) -> Result<FfiMergeStats, FfiError> {
    let secret = SecretPassword::new(master_password);
    let adapter = callbacks::SyncTransportAdapter(transport);
    let stats = sync::sync_vault_with_transport(Path::new(&local_path), &secret, &adapter)?;
    Ok(stats.into())
}

#[uniffi::export]
pub fn compute_file_hashes(
    path: String,
    algorithms: Vec<FfiHashAlgorithm>,
    cancel: Arc<FfiCancelToken>,
) -> Result<FfiFileHashReport, FfiError> {
    let core_algos: Vec<HashAlgorithm> = algorithms.into_iter().map(Into::into).collect();
    let noop = |_: u64, _: u64| {};
    let report = hash::compute_file_hashes(Path::new(&path), &core_algos, cancel.inner(), &noop)?;
    Ok(report.into())
}

#[uniffi::export]
pub fn fingerprint_keyfile(path: String) -> Result<String, FfiError> {
    Ok(keyfile::fingerprint_keyfile(Path::new(&path))?)
}

#[uniffi::export]
pub fn generate_keyfile(dest_path: String, size_bytes: u64) -> Result<String, FfiError> {
    let size = usize::try_from(size_bytes).map_err(|_| FfiError::LimitExceeded {
        message: format!("keyfile size {size_bytes} exceeds addressable memory"),
    })?;
    Ok(keyfile::generate_keyfile(Path::new(&dest_path), size)?)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;

    fn native_dll() -> PathBuf {
        let flavor = if cfg!(feature = "foss") { "win-x64-foss" } else { "win-x64" };
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../build/native")
            .join(flavor)
            .join("7z.dll")
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "sealbox-ffi-test-{}-{label}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct MockFfiTransport {
        remote_file: PathBuf,
        fail_pull: Option<FfiError>,
    }

    impl FfiSyncTransport for MockFfiTransport {
        fn pull_remote_copy(&self, dest_path: String) -> Result<bool, FfiError> {
            if let Some(err) = &self.fail_pull {
                return Err(err.clone());
            }
            if !self.remote_file.exists() {
                return Ok(false);
            }
            fs::copy(&self.remote_file, dest_path).map_err(|e| FfiError::Io {
                message: e.to_string(),
            })?;
            Ok(true)
        }

        fn push_merged_copy(&self, src_path: String) -> Result<(), FfiError> {
            if let Some(parent) = self.remote_file.parent() {
                fs::create_dir_all(parent).map_err(|e| FfiError::Io {
                    message: e.to_string(),
                })?;
            }
            fs::copy(src_path, &self.remote_file).map_err(|e| FfiError::Io {
                message: e.to_string(),
            })?;
            Ok(())
        }
    }

    struct RecordingProgress {
        calls: AtomicUsize,
        last_bytes: AtomicU64,
    }

    impl FfiProgressListener for RecordingProgress {
        fn on_progress(&self, event: FfiProgressEvent) {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.last_bytes
                .store(event.completed_bytes, Ordering::Relaxed);
        }
    }

    #[test]
    fn sanitize_entry_path_blocks_traversal_ads_and_reserved_names() {
        assert_eq!(sanitize_entry_path("../evil.txt".into()), None);
        assert_eq!(sanitize_entry_path("foo:ads".into()), None);
        assert_eq!(sanitize_entry_path("CON.txt".into()), None);
        let expected = PathBuf::from("docs")
            .join("readme.txt")
            .to_string_lossy()
            .into_owned();
        assert_eq!(sanitize_entry_path("docs/readme.txt".into()), Some(expected));
    }

    #[test]
    fn virtual_tree_paging_sort_sidebar_breadcrumbs_and_codepage() {
        let entries = vec![
            FfiArchiveEntry {
                index: 0,
                path: "docs/b.txt".into(),
                is_dir: false,
                size: 100,
                packed_size: 40,
                modified_unix_secs: Some(20),
                crc32: Some(0x22),
                is_encrypted: false,
                is_symlink: false,
            },
            FfiArchiveEntry {
                index: 1,
                path: "docs/a.png".into(),
                is_dir: false,
                size: 500,
                packed_size: 480,
                modified_unix_secs: Some(10),
                crc32: Some(0x11),
                is_encrypted: true,
                is_symlink: false,
            },
            FfiArchiveEntry {
                index: 2,
                path: "media/c.jpg".into(),
                is_dir: false,
                size: 300,
                packed_size: 290,
                modified_unix_secs: Some(30),
                crc32: Some(0x33),
                is_encrypted: false,
                is_symlink: false,
            },
        ];

        let tree = FfiVirtualTree::from_entries(entries);
        assert_eq!(tree.total_entries(), 3);
        assert_eq!(tree.dir_len("".into()), 2);
        assert_eq!(tree.dir_len("docs".into()), 2);

        let page1 = tree.list_dir_page("docs".into(), 0, 1);
        assert_eq!(page1.len(), 1);
        assert_eq!(page1[0].name, "a.png");
        assert!(page1[0].is_encrypted);
        assert_eq!(page1[0].entry_index, Some(1));

        let sorted = tree.list_dir_filtered_sorted_page(
            "docs".into(),
            "".into(),
            FfiSortColumn::Size,
            FfiSortOrder::Desc,
            false,
            0,
            10,
        );
        assert_eq!(sorted[0].name, "a.png");
        assert_eq!(sorted[1].name, "b.txt");

        assert_eq!(tree.list_dir_filtered_count("".into(), ".png".into(), true), 1);
        let global_hit = tree.list_dir_filtered_sorted_page(
            "".into(),
            ".png".into(),
            FfiSortColumn::Name,
            FfiSortOrder::Asc,
            true,
            0,
            10,
        );
        assert_eq!(global_hit.len(), 1);
        assert_eq!(global_hit[0].full_path, "docs/a.png");

        let sidebar = tree.list_dir_sidebar();
        assert_eq!(sidebar.len(), 3);
        assert_eq!(sidebar[0].path, "");

        let crumbs = tree.breadcrumbs("docs/nested".into());
        assert_eq!(crumbs.len(), 3);
        assert_eq!(crumbs[2].label, "nested");
        assert_eq!(crumbs[2].path, "docs/nested");

        assert_eq!(tree.image_entry_indices(), vec![1, 2]);
        tree.set_codepage(FfiCodepage::Utf8);
        assert_eq!(tree.total_entries(), 3);
    }

    #[test]
    fn vault_lifecycle_dedup_soft_delete_and_redaction() {
        let dir = TestDir::new("vault");
        let vault_path = dir.path().join("test.sbvault");
        let master = "Master#Pass!9981";
        let secret_val = "TOP_SECRET_ENTRY_VALUE_42";

        let vault = FfiPasswordVault::open(vault_path.to_string_lossy().into(), master.into())
            .expect("open new vault");
        assert_eq!(vault.schema_version().unwrap(), 2);

        let dbg = format!("{vault:?}");
        assert!(!dbg.contains(master));
        assert!(!dbg.contains(secret_val));

        let wrong_err =
            FfiPasswordVault::open(vault_path.to_string_lossy().into(), "wrong".into())
                .expect_err("wrong master must fail");
        assert_eq!(wrong_err, FfiError::InvalidPassword);
        assert!(!format!("{wrong_err}").contains("wrong"));

        let id1 = vault
            .upsert_password("archive-1".into(), secret_val.into(), vec!["game".into()], 5)
            .unwrap();
        let dedup = vault
            .save_discovered_password("archive-dup".into(), secret_val.into(), vec![])
            .unwrap();
        assert!(!dedup.inserted);
        assert_eq!(dedup.record_id, id1);

        let inserted = vault
            .save_discovered_password("archive-1".into(), "SECOND_SECRET".into(), vec![])
            .unwrap();
        assert!(inserted.inserted);
        assert_ne!(inserted.record_id, id1);

        assert_eq!(vault.reveal_secret(id1).unwrap(), secret_val);
        assert!(vault.delete_password_soft(inserted.record_id, 1_700_000_000).unwrap());
        assert_eq!(vault.list_records().unwrap().len(), 1);
    }

    #[test]
    fn sync_folder_and_foreign_transport_merge_and_error_propagation() {
        let dir = TestDir::new("sync");
        let dev_a = dir.path().join("a.sbvault");
        let dev_b = dir.path().join("b.sbvault");
        let sync_dir = dir.path().join("cloud");
        let master = "SharedMaster#2026";

        let va = FfiPasswordVault::open(dev_a.to_string_lossy().into(), master.into()).unwrap();
        va.upsert_password("from-a".into(), "pw-a".into(), vec![], 0)
            .unwrap();
        va.checkpoint().unwrap();
        drop(va);

        let vb = FfiPasswordVault::open(dev_b.to_string_lossy().into(), master.into()).unwrap();
        vb.upsert_password("from-b".into(), "pw-b".into(), vec![], 0)
            .unwrap();
        vb.checkpoint().unwrap();
        drop(vb);

        let first = sync_vault_with_folder(
            dev_a.to_string_lossy().into(),
            master.into(),
            sync_dir.to_string_lossy().into(),
            "vault.sbvault".into(),
        )
        .unwrap();
        assert_eq!(first.inserted, 1);

        let second = sync_vault_with_folder(
            dev_b.to_string_lossy().into(),
            master.into(),
            sync_dir.to_string_lossy().into(),
            "vault.sbvault".into(),
        )
        .unwrap();
        assert!(second.inserted >= 1);

        let dev_a_pull = sync_vault_with_folder(
            dev_a.to_string_lossy().into(),
            master.into(),
            sync_dir.to_string_lossy().into(),
            "vault.sbvault".into(),
        )
        .unwrap();
        assert_eq!(dev_a_pull.inserted, 1);

        // Verify foreign FfiSyncTransport roundtrip + idempotency.
        let remote_copy = dir.path().join("mock_remote").join("vault.sbvault");
        let transport: Arc<dyn FfiSyncTransport> = Arc::new(MockFfiTransport {
            remote_file: remote_copy.clone(),
            fail_pull: None,
        });
        let s1 = sync_vault_with_transport(
            dev_a.to_string_lossy().into(),
            master.into(),
            Arc::clone(&transport),
        )
        .unwrap();
        assert_eq!(s1.inserted, 2);
        let s2 = sync_vault_with_transport(
            dev_a.to_string_lossy().into(),
            master.into(),
            transport,
        )
        .unwrap();
        assert_eq!(s2.unchanged, 2);
        assert_eq!(s2.inserted, 0);

        // Verify foreign callback error propagation.
        let failing: Arc<dyn FfiSyncTransport> = Arc::new(MockFfiTransport {
            remote_file: remote_copy,
            fail_pull: Some(FfiError::Io {
                message: "simulated network down".into(),
            }),
        });
        let err = sync_vault_with_transport(dev_a.to_string_lossy().into(), master.into(), failing)
            .expect_err("failing transport must return error");
        assert!(matches!(err, FfiError::Io { message } if message.contains("simulated network down")));
    }

    #[test]
    fn hash_cancel_token_webdav_validation_and_keyfile() {
        let dir = TestDir::new("util");
        let payload = dir.path().join("sample.bin");
        fs::write(&payload, b"hello sealbox").unwrap();

        let token = FfiCancelToken::new();
        let report = compute_file_hashes(
            payload.to_string_lossy().into(),
            vec![FfiHashAlgorithm::Sha256, FfiHashAlgorithm::Crc32],
            Arc::clone(&token),
        )
        .unwrap();
        assert_eq!(report.bytes_hashed, 13);
        assert_eq!(report.digests.len(), 2);
        assert_eq!(report.digests[0].hex.len(), 64);
        assert_eq!(report.digests[1].hex.len(), 8);

        token.cancel();
        assert!(token.is_cancelled());
        let cancelled = compute_file_hashes(
            payload.to_string_lossy().into(),
            vec![FfiHashAlgorithm::Sha256],
            token,
        );
        assert_eq!(cancelled.unwrap_err(), FfiError::Cancelled);

        let url = validate_webdav_config(FfiWebDavSyncConfig {
            endpoint_url: "https://dav.example.com/root/".into(),
            username: "user".into(),
            remote_path: "/sealbox/default.sbvault".into(),
        })
        .unwrap();
        assert_eq!(url, "https://dav.example.com/root/sealbox/default.sbvault");

        let bad_url = validate_webdav_config(FfiWebDavSyncConfig {
            endpoint_url: "https://dav.example.com".into(),
            username: "user".into(),
            remote_path: "../escape.sbvault".into(),
        });
        assert!(matches!(bad_url, Err(FfiError::UnsafePath { .. })));

        let key_path = dir.path().join("test.key");
        let fp1 = generate_keyfile(key_path.to_string_lossy().into(), 64).unwrap();
        let fp2 = fingerprint_keyfile(key_path.to_string_lossy().into()).unwrap();
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 64);
    }

    #[test]
    fn ffi_engine_end_to_end_with_native_7z() {
        use sealbox_core::{
            archive::{CompressItem, CompressOptions, CompressionMethod},
            engine::ArchiveEngine,
            sevenzip::SevenZipEngine,
        };

        let dll_path = native_dll();
        if !dll_path.is_file() {
            println!("Skipping native 7z.dll FFI E2E: {} not found", dll_path.display());
            return;
        }

        eprintln!("FFI E2E engine: {}", dll_path.display());
        let dir = TestDir::new("native-e2e");
        let src_file = dir.path().join("note.txt");
        let src_bytes = b"SealBox FFI E2E secret payload!";
        fs::write(&src_file, src_bytes).unwrap();

        let archive_path = dir.path().join("secret.7z");
        let core_engine = SevenZipEngine::load(&dll_path).expect("load core 7z engine");
        let item = CompressItem {
            source_path: src_file.clone(),
            archive_path: "docs/note.txt".into(),
            size: src_bytes.len() as u64,
            modified_unix_secs: 1_700_000_000,
            is_dir: false,
        };
        let opts = CompressOptions {
            method: CompressionMethod::Lzma2,
            password: Some(SecretPassword::new("correct-horse-battery-staple")),
            encrypt_headers: true,
            ..CompressOptions::default()
        };
        let core_cancel = sealbox_core::archive::CancelToken::new();
        core_engine
            .compress(&archive_path, &[item], &opts, &core_cancel, &|_| {})
            .expect("create encrypted 7z");

        let vault_path = dir.path().join("vault.sbvault");
        let vault = FfiPasswordVault::open(vault_path.to_string_lossy().into(), "master-pw".into())
            .unwrap();
        let _wrong_id = vault
            .upsert_password("wrong".into(), "nope".into(), vec![], 0)
            .unwrap();
        let right_id = vault
            .upsert_password(
                "right".into(),
                "correct-horse-battery-staple".into(),
                vec!["secret".into()],
                10,
            )
            .unwrap();

        let ffi_engine = FfiArchiveEngine::load(dll_path.to_string_lossy().into()).unwrap();
        assert!(ffi_engine.format_count() > 0);

        let cancel = FfiCancelToken::new();
        let outcome = ffi_engine
            .probe_path_with_vault(
                archive_path.to_string_lossy().into(),
                Arc::clone(&vault),
                2,
                1_700_000_100,
                Arc::clone(&cancel),
            )
            .unwrap();
        assert!(outcome.matched);
        assert_eq!(outcome.matched_record_id, Some(right_id));
        assert!(!outcome.cancelled);

        let session = ffi_engine
            .open_path_with_vault_record(
                archive_path.to_string_lossy().into(),
                Arc::clone(&vault),
                right_id,
            )
            .unwrap();
        assert_eq!(session.total_entries(), 1);
        let root_page = session.list_dir_page("".into(), 0, 10);
        assert_eq!(root_page.len(), 1);
        assert_eq!(root_page[0].name, "docs");
        let docs_page = session.list_dir_page("docs".into(), 0, 10);
        assert_eq!(docs_page.len(), 1);
        let entry_idx = docs_page[0].entry_index.expect("entry index");

        let text_preview = session
            .preview_entry(
                entry_idx,
                FfiCodepage::Auto,
                false,
                default_preview_limits(),
                Arc::clone(&cancel),
            )
            .unwrap();
        match text_preview {
            FfiPreviewContent::Text { text } => {
                assert_eq!(text.content, "SealBox FFI E2E secret payload!");
                assert!(!text.truncated);
            }
            other => panic!("expected text preview, got {other:?}"),
        }

        let hex_preview = session
            .preview_entry(
                entry_idx,
                FfiCodepage::Auto,
                true,
                default_preview_limits(),
                Arc::clone(&cancel),
            )
            .unwrap();
        assert!(matches!(hex_preview, FfiPreviewContent::Hex { .. }));

        let out_dir = dir.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let progress = Arc::new(RecordingProgress {
            calls: AtomicUsize::new(0),
            last_bytes: AtomicU64::new(0),
        });
        let listener: Arc<dyn FfiProgressListener> = progress.clone();
        ffi_engine
            .extract_path_with_vault_record(
                archive_path.to_string_lossy().into(),
                Arc::clone(&vault),
                right_id,
                FfiExtractOptions {
                    output_dir: out_dir.to_string_lossy().into(),
                    selected_indices: vec![],
                    conflict_policy: FfiConflictPolicy::Overwrite,
                    preserve_paths: true,
                    threads: 0,
                    max_total_uncompressed_bytes: None,
                    filter_junk: false,
                },
                Arc::clone(&cancel),
                Some(listener),
            )
            .unwrap();
        assert!(progress.calls.load(Ordering::Relaxed) > 0);
        assert_eq!(
            fs::read(out_dir.join("docs").join("note.txt")).unwrap(),
            src_bytes
        );

        let test_progress = Arc::new(RecordingProgress {
            calls: AtomicUsize::new(0),
            last_bytes: AtomicU64::new(0),
        });
        ffi_engine
            .test_archive_path(
                archive_path.to_string_lossy().into(),
                Some("correct-horse-battery-staple".into()),
                0,
                cancel,
                Some(test_progress),
            )
            .unwrap();
    }

    #[test]
    fn extract_options_defaults_to_zip_bomb_cap_and_rejects_zero_or_ask() {
        let valid = FfiExtractOptions {
            output_dir: "out".into(),
            selected_indices: vec![],
            conflict_policy: FfiConflictPolicy::Overwrite,
            preserve_paths: true,
            threads: 0,
            max_total_uncompressed_bytes: None,
            filter_junk: false,
        }
        .into_validated_core_options()
        .unwrap();
        assert_eq!(
            valid.max_total_uncompressed_bytes,
            Some(sealbox_core::security::ZipBombPolicy::default().max_total_uncompressed_bytes)
        );

        let zero_cap = FfiExtractOptions {
            output_dir: "out".into(),
            selected_indices: vec![],
            conflict_policy: FfiConflictPolicy::Skip,
            preserve_paths: true,
            threads: 0,
            max_total_uncompressed_bytes: Some(0),
            filter_junk: false,
        }
        .into_validated_core_options();
        assert!(matches!(zero_cap, Err(FfiError::LimitExceeded { .. })));

        let ask_policy = FfiExtractOptions {
            output_dir: "out".into(),
            selected_indices: vec![],
            conflict_policy: FfiConflictPolicy::Ask,
            preserve_paths: true,
            threads: 0,
            max_total_uncompressed_bytes: Some(1024),
            filter_junk: false,
        }
        .into_validated_core_options();
        assert!(matches!(ask_policy, Err(FfiError::UnsupportedFormat { .. })));
    }

    #[test]
    fn vault_open_with_key_bytes_roundtrips_and_rejects_empty() {
        let dir = sealbox_core::security::SecureTempDir::new().unwrap();
        let vault_path = dir.path().join("keystore.sbvault");
        let path_str = vault_path.to_string_lossy().into_owned();

        assert!(matches!(
            FfiPasswordVault::open_with_key_bytes(path_str.clone(), vec![]),
            Err(FfiError::Vault { .. })
        ));

        // Arbitrary non-UTF-8 32-byte key material (simulating Android Keystore output).
        let raw_key: Vec<u8> = (0u8..32u8).map(|i| 0xFFu8.wrapping_sub(i)).collect();
        let vault = FfiPasswordVault::open_with_key_bytes(path_str.clone(), raw_key.clone())
            .expect("open_with_key_bytes should accept arbitrary binary keys");
        let id = vault
            .upsert_password("k".into(), "top-secret".into(), vec![], 1)
            .unwrap();
        drop(vault);

        let reopened = FfiPasswordVault::open_with_key_bytes(path_str.clone(), raw_key).unwrap();
        assert_eq!(reopened.reveal_secret(id).unwrap(), "top-secret");

        let wrong_key = vec![0xAAu8; 32];
        assert!(FfiPasswordVault::open_with_key_bytes(path_str, wrong_key).is_err());
    }

    #[test]
    fn progress_callback_throttles_burst_and_flushes_completion() {
        use sealbox_core::archive::ProgressEvent;
        use std::time::Duration;

        let recorder = Arc::new(RecordingProgress {
            calls: AtomicUsize::new(0),
            last_bytes: AtomicU64::new(0),
        });
        let listener: Arc<dyn FfiProgressListener> = recorder.clone();
        // Large interval ensures throttling is driven deterministically by the 1% delta + completion rule.
        let cb = cancel_progress::make_throttled_progress_cb(Some(listener), Duration::from_secs(60));

        let total = 10_000u64;
        for i in 1..=total {
            cb(ProgressEvent {
                completed_bytes: i,
                total_bytes: total,
                current_entry: "file.bin".into(),
            });
        }

        let calls = recorder.calls.load(Ordering::Relaxed);
        assert!(
            calls <= 105,
            "expected <= 105 throttled callbacks for 10k events, got {calls}"
        );
        assert!(calls >= 100, "expected every 1% step and completion");
        assert_eq!(recorder.last_bytes.load(Ordering::Relaxed), total);
    }

    #[test]
    fn wipe_bytes_zeroes_sensitive_buffer() {
        let mut buf = vec![0xDEu8, 0xAD, 0xBE, 0xEF];
        types::wipe_bytes(&mut buf);
        assert_eq!(buf, vec![0u8; 4]);
    }

    #[test]
    fn ffi_engine_foss_native_7z_handles_7z_and_strips_unrar() {
        use sealbox_core::{
            archive::{CompressItem, CompressOptions, CompressionMethod},
            engine::ArchiveEngine,
            sevenzip::SevenZipEngine,
        };

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
        let foss_dll = root.join("build").join("native").join("win-x64-foss").join("7z.dll");
        if !foss_dll.is_file() {
            println!(
                "Skipping FOSS native 7z.dll FFI E2E: {} not found",
                foss_dll.display()
            );
            return;
        }

        let foss_engine = FfiArchiveEngine::load(foss_dll.to_string_lossy().into())
            .expect("load FOSS 7z.dll");
        assert!(foss_engine.format_count() > 0);

        let full_dll = root.join("build").join("native").join("win-x64").join("7z.dll");
        if full_dll.is_file() {
            let full_engine = FfiArchiveEngine::load(full_dll.to_string_lossy().into())
                .expect("load full 7z.dll");
            #[cfg(not(feature = "foss"))]
            assert!(
                foss_engine.format_count() < full_engine.format_count(),
                "expected FOSS 7z.dll format_count ({}) < full 7z.dll format_count ({})",
                foss_engine.format_count(),
                full_engine.format_count()
            );
            #[cfg(feature = "foss")]
            assert_eq!(
                foss_engine.format_count(),
                full_engine.format_count(),
                "FOSS adapter build must mask UnRAR handlers even when loading full 7z.dll"
            );
        }

        let dir = TestDir::new("foss-native-e2e");
        let src_file = dir.path().join("foss.txt");
        let payload = b"SealBox FOSS 7z.dll E2E payload";
        fs::write(&src_file, payload).unwrap();

        let archive_path = dir.path().join("foss_secret.7z");
        let core_foss = SevenZipEngine::load(&foss_dll).expect("load core FOSS 7z engine");
        let item = CompressItem {
            source_path: src_file,
            archive_path: "clean/foss.txt".into(),
            size: payload.len() as u64,
            modified_unix_secs: 1_700_000_000,
            is_dir: false,
        };
        let opts = CompressOptions {
            method: CompressionMethod::Lzma2,
            password: Some(SecretPassword::new("foss-pass-42")),
            encrypt_headers: true,
            ..CompressOptions::default()
        };
        core_foss
            .compress(
                &archive_path,
                &[item],
                &opts,
                &sealbox_core::archive::CancelToken::new(),
                &|_| {},
            )
            .expect("compress encrypted 7z with FOSS 7z.dll");

        let vault_path = dir.path().join("foss_vault.sbvault");
        let vault = FfiPasswordVault::open(vault_path.to_string_lossy().into(), "foss-master".into())
            .unwrap();
        let right_id = vault
            .upsert_password("foss".into(), "foss-pass-42".into(), vec![], 5)
            .unwrap();

        let cancel = FfiCancelToken::new();
        let probe = foss_engine
            .probe_path_with_vault(
                archive_path.to_string_lossy().into(),
                Arc::clone(&vault),
                2,
                1_700_000_200,
                Arc::clone(&cancel),
            )
            .unwrap();
        assert!(probe.matched);
        assert_eq!(probe.matched_record_id, Some(right_id));

        let session = foss_engine
            .open_path_with_vault_record(
                archive_path.to_string_lossy().into(),
                Arc::clone(&vault),
                right_id,
            )
            .unwrap();
        assert_eq!(session.total_entries(), 1);
        let page = session.list_dir_page("clean".into(), 0, 10);
        let entry_idx = page[0].entry_index.expect("entry index");
        let preview = session
            .preview_entry(
                entry_idx,
                FfiCodepage::Auto,
                false,
                default_preview_limits(),
                Arc::clone(&cancel),
            )
            .unwrap();
        assert!(matches!(
            preview,
            FfiPreviewContent::Text { ref text } if text.content == "SealBox FOSS 7z.dll E2E payload"
        ));

        let out_dir = dir.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        foss_engine
            .extract_path_with_vault_record(
                archive_path.to_string_lossy().into(),
                Arc::clone(&vault),
                right_id,
                FfiExtractOptions {
                    output_dir: out_dir.to_string_lossy().into(),
                    selected_indices: vec![],
                    conflict_policy: FfiConflictPolicy::Overwrite,
                    preserve_paths: true,
                    threads: 0,
                    max_total_uncompressed_bytes: None,
                    filter_junk: false,
                },
                Arc::clone(&cancel),
                None,
            )
            .unwrap();
        assert_eq!(fs::read(out_dir.join("clean").join("foss.txt")).unwrap(), payload);

        foss_engine
            .test_archive_path(
                archive_path.to_string_lossy().into(),
                Some("foss-pass-42".into()),
                0,
                cancel,
                None,
            )
            .unwrap();

        // Synthetic RAR5 signature must be rejected cleanly by UnRAR-stripped FOSS 7z.dll.
        let fake_rar = dir.path().join("sample.rar");
        fs::write(
            &fake_rar,
            b"Rar!\x1a\x07\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        )
        .unwrap();
        let rar_err = foss_engine
            .open_path(fake_rar.to_string_lossy().into(), None)
            .expect_err("FOSS 7z.dll must reject RAR5");
        assert!(
            matches!(rar_err, FfiError::UnsupportedFormat { .. }),
            "expected UnsupportedFormat from FOSS 7z.dll on RAR5, got {rar_err:?}"
        );
    }

    #[test]
    fn fd_source_validation_and_platform_guards() {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;

            assert!(matches!(
                engine::build_fd_source(-1, "archive.7z".into()),
                Err(FfiError::Io { .. })
            ));
            assert!(matches!(
                engine::build_fd_source(3, "   ".into()),
                Err(FfiError::Io { .. })
            ));

            let dir = TestDir::new("unix-fd");
            let file_path = dir.path().join("dummy.7z");
            fs::write(&file_path, b"placeholder").unwrap();
            let file = fs::File::open(&file_path).unwrap();
            let raw_fd = file.as_raw_fd();
            let src = engine::build_fd_source(raw_fd, "dummy.7z".into())
                .expect("valid POSIX fd should construct FileDescriptor source");
            assert_eq!(src.label(), "dummy.7z");

            if let Ok(ffi_engine) = FfiArchiveEngine::load_auto() {
                let vault_path = dir.path().join("v.sbvault");
                let vault =
                    FfiPasswordVault::open(vault_path.to_string_lossy().into(), "pw".into())
                        .unwrap();
                let probe_err = ffi_engine
                    .probe_fd_with_vault(
                        raw_fd,
                        "dummy.7z".into(),
                        vault,
                        2,
                        1_700_000_000,
                        FfiCancelToken::new(),
                    )
                    .expect_err("fd parallel probe must require C ABI v4 pread()");
                assert!(matches!(probe_err, FfiError::UnsupportedFormat { .. }));
            }
        }

        #[cfg(not(unix))]
        {
            assert!(matches!(
                engine::build_fd_source(3, "archive.7z".into()),
                Err(FfiError::UnsupportedFormat { .. })
            ));

            let dll_path = native_dll();
            if dll_path.is_file() {
                let ffi_engine = FfiArchiveEngine::load(dll_path.to_string_lossy().into()).unwrap();
                let dir = TestDir::new("non-unix-fd");
                let vault_path = dir.path().join("v.sbvault");
                let vault =
                    FfiPasswordVault::open(vault_path.to_string_lossy().into(), "pw".into())
                        .unwrap();
                let cancel = FfiCancelToken::new();

                assert!(matches!(
                    ffi_engine.open_fd(3, "a.7z".into(), None),
                    Err(FfiError::UnsupportedFormat { .. })
                ));
                assert!(matches!(
                    ffi_engine.extract_fd(
                        3,
                        "a.7z".into(),
                        None,
                        FfiExtractOptions {
                            output_dir: dir.path().to_string_lossy().into(),
                            selected_indices: vec![],
                            conflict_policy: FfiConflictPolicy::Overwrite,
                            preserve_paths: true,
                            threads: 0,
                            max_total_uncompressed_bytes: None,
                            filter_junk: false,
                        },
                        Arc::clone(&cancel),
                        None,
                    ),
                    Err(FfiError::UnsupportedFormat { .. })
                ));
                assert!(matches!(
                    ffi_engine.test_archive_fd(3, "a.7z".into(), None, 0, Arc::clone(&cancel), None),
                    Err(FfiError::UnsupportedFormat { .. })
                ));
                assert!(matches!(
                    ffi_engine.probe_fd_with_vault(
                        3,
                        "a.7z".into(),
                        vault,
                        2,
                        1_700_000_000,
                        cancel,
                    ),
                    Err(FfiError::UnsupportedFormat { .. })
                ));
            }
        }
    }
}
