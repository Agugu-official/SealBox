use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};

use crate::{
    SealBoxError,
    password::{PasswordVault, RankingContext, SecretPassword},
};
use super::crypto::{
    MasterKey, VERIFIER_PLAINTEXT, decrypt_bytes, decrypt_secret, derive_master_key,
    encrypt_bytes, read_vault_meta_crypto,
};
use super::schema::{read_schema_version, vault_sidecar_path};
use super::*;

fn temp_vault_dir(prefix: &str) -> std::path::PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sealbox_{prefix}_{}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        seq
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn vault_roundtrip_wrong_master_rejected_and_outcomes_tracked() {
    let dir = temp_vault_dir("vault_test");
    let db_path = dir.join("test.sbvault");

    let master = SecretPassword::new("Master#2026!");
    let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();
    let id = vault
        .upsert_password(
            "site-alpha",
            &SecretPassword::new("archive-pass-123"),
            &["alpha".into()],
            5,
        )
        .unwrap();
    vault.record_outcome(id, true, 1_765_000_000).unwrap();
    assert_eq!(vault.get_secret(id).unwrap().expose(), "archive-pass-123");
    drop(vault);

    // Wrong master password must fail immediately
    let wrong = SecretPassword::new("WrongPass");
    assert!(matches!(
        SqlitePasswordVault::open(&db_path, &wrong),
        Err(SealBoxError::InvalidPassword)
    ));

    // Re-opening with right master succeeds and preserves stats
    let reopened = SqlitePasswordVault::open(&db_path, &master).unwrap();
    let records = reopened.list_records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].success_count, 1);
    assert_eq!(reopened.get_secret(id).unwrap().expose(), "archive-pass-123");
    drop(reopened);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v1_to_v2_auto_migration_backfills_uuids_and_is_idempotent() {
    let dir = temp_vault_dir("v1_migrate");
    let db_path = dir.join("legacy_v1.sbvault");
    let master = SecretPassword::new("LegacyMaster#1");

    // Build an authentic v1 database (without uuid, updated_at, or deleted columns).
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE passwords (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 label TEXT NOT NULL UNIQUE,
                 secret_nonce BLOB NOT NULL,
                 secret_ct BLOB NOT NULL,
                 tags_json TEXT NOT NULL,
                 manual_priority INTEGER NOT NULL DEFAULT 0,
                 success_count INTEGER NOT NULL DEFAULT 0,
                 failure_count INTEGER NOT NULL DEFAULT 0,
                 last_success_unix INTEGER,
                 created_unix INTEGER NOT NULL,
                 updated_unix INTEGER NOT NULL
             );",
        )
        .unwrap();

        let salt = [7u8; 16];
        let key = derive_master_key(master.expose().as_bytes(), &salt).unwrap();
        let (v_nonce, v_ct) = encrypt_bytes(&key, VERIFIER_PLAINTEXT, b"vault_meta").unwrap();
        conn.execute(
            "INSERT INTO vault_meta (key, value) VALUES ('version', ?1)",
            params![1u32.to_le_bytes().as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO vault_meta (key, value) VALUES ('kdf_salt', ?1)",
            params![salt.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO vault_meta (key, value) VALUES ('verifier_nonce', ?1)",
            params![v_nonce.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO vault_meta (key, value) VALUES ('verifier_ct', ?1)",
            params![v_ct.as_slice()],
        )
        .unwrap();

        let (n1, c1) = encrypt_bytes(&key, b"legacy-pass-1", b"legacy-one").unwrap();
        let (n2, c2) = encrypt_bytes(&key, b"legacy-pass-2", b"legacy-two").unwrap();
        conn.execute(
            "INSERT INTO passwords (label, secret_nonce, secret_ct, tags_json, manual_priority, success_count, failure_count, last_success_unix, created_unix, updated_unix)
             VALUES ('legacy-one', ?1, ?2, '[\"old\"]', 3, 4, 1, 1700000100, 1700000000, 1700000100)",
            params![n1.as_slice(), c1.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO passwords (label, secret_nonce, secret_ct, tags_json, manual_priority, success_count, failure_count, last_success_unix, created_unix, updated_unix)
             VALUES ('legacy-two', ?1, ?2, '[]', 0, 0, 0, NULL, 1700000000, 1700000200)",
            params![n2.as_slice(), c2.as_slice()],
        )
        .unwrap();
    }

    // Wrong password must fail without migrating the v1 schema.
    assert!(matches!(
        SqlitePasswordVault::open(&db_path, &SecretPassword::new("BadPass")),
        Err(SealBoxError::InvalidPassword)
    ));
    {
        let conn = Connection::open(&db_path).unwrap();
        assert_eq!(read_schema_version(&conn).unwrap(), Some(1));
    }

    // Opening with correct password migrates v1 -> v2 and backfills unique UUID v4s.
    let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();
    assert_eq!(vault.schema_version().unwrap(), 2);

    let exported = vault.export_sync_records().unwrap();
    assert_eq!(exported.len(), 2);
    assert_ne!(exported[0].uuid, exported[1].uuid);
    for rec in &exported {
        assert_eq!(rec.uuid.len(), 36);
        assert_eq!(&rec.uuid[14..15], "4");
        assert!(!rec.deleted);
    }
    assert_eq!(exported[0].label, "legacy-one");
    assert_eq!(exported[0].secret.expose(), "legacy-pass-1");
    assert_eq!(exported[0].updated_at, 1_700_000_100);
    assert_eq!(exported[1].label, "legacy-two");
    assert_eq!(exported[1].secret.expose(), "legacy-pass-2");
    assert_eq!(exported[1].updated_at, 1_700_000_200);

    let uuids_first: Vec<String> = exported.iter().map(|r| r.uuid.clone()).collect();
    drop(vault);

    // Re-opening is idempotent and preserves backfilled UUIDs.
    let reopened = SqlitePasswordVault::open(&db_path, &master).unwrap();
    assert_eq!(reopened.schema_version().unwrap(), 2);
    let uuids_second: Vec<String> = reopened
        .export_sync_records()
        .unwrap()
        .into_iter()
        .map(|r| r.uuid)
        .collect();
    assert_eq!(uuids_first, uuids_second);
    drop(reopened);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn soft_delete_tombstone_excludes_from_list_and_probing_but_exports_for_sync() {
    let dir = temp_vault_dir("soft_delete");
    let db_path = dir.join("tombstone.sbvault");
    let master = SecretPassword::new("MasterKey#2");
    let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();

    let id1 = vault
        .upsert_password(
            "delete-me",
            &SecretPassword::new("secret-to-erase"),
            &["pack".into()],
            10,
        )
        .unwrap();
    let id2 = vault
        .upsert_password(
            "keep-me",
            &SecretPassword::new("secret-to-keep"),
            &["pack".into()],
            1,
        )
        .unwrap();

    assert!(vault.delete_password_by_id(id1, 2_000_000_123).unwrap());
    assert!(!vault.delete_password_by_id(id1, 2_000_000_200).unwrap());

    let listed = vault.list_records().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, id2);
    assert_eq!(listed[0].label, "keep-me");

    let candidates = vault
        .ranked_probe_candidates(&RankingContext {
            archive_filename: "pack.7z".into(),
            source_hint: None,
            now_unix: 2_000_000_500,
        })
        .unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].vault_record_id(), Some(id2));
    assert_eq!(candidates[0].secret.expose(), "secret-to-keep");

    assert!(vault.get_secret(id1).is_err());

    let exported = vault.export_sync_records().unwrap();
    assert_eq!(exported.len(), 2);
    let tomb = exported.iter().find(|r| r.label == "delete-me").unwrap();
    assert!(tomb.deleted);
    assert_eq!(tomb.updated_at, 2_000_000_123);
    assert!(tomb.secret.is_empty());
    drop(vault);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn syncable_record_debug_never_prints_plaintext_secret() {
    let rec = SyncableRecord {
        uuid: "11111111-1111-4111-8111-111111111111".into(),
        label: "private-archive".into(),
        secret: SecretPassword::new("ULTRA_SENSITIVE_PLAINTEXT_999"),
        tags: vec!["tag".into()],
        manual_priority: 5,
        success_count: 2,
        failure_count: 1,
        last_used_unix: Some(1_765_000_000),
        updated_at: 1_765_000_000,
        deleted: false,
    };
    let rendered = format!("{rec:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("ULTRA_SENSITIVE_PLAINTEXT_999"));
}

#[test]
fn apply_sync_record_lww_monotonic_counters_and_label_collision() {
    let dir = temp_vault_dir("apply_sync");
    let db_path = dir.join("apply.sbvault");
    let master = SecretPassword::new("MasterKey#3");
    let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();

    let uuid_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string();
    let rec_v1 = SyncableRecord {
        uuid: uuid_a.clone(),
        label: "shared-label".into(),
        secret: SecretPassword::new("pass-v1"),
        tags: vec!["v1".into()],
        manual_priority: 1,
        success_count: 5,
        failure_count: 2,
        last_used_unix: Some(1_000),
        updated_at: 1_000,
        deleted: false,
    };
    assert_eq!(
        vault.apply_sync_record(&rec_v1).unwrap(),
        MergeAction::Inserted
    );

    // Older remote record with higher failure_count: keeps local payload, absorbs monotonic counter.
    let rec_older_higher_fail = SyncableRecord {
        uuid: uuid_a.clone(),
        label: "stale-label".into(),
        secret: SecretPassword::new("stale-pass"),
        tags: vec!["stale".into()],
        manual_priority: -5,
        success_count: 1,
        failure_count: 9,
        last_used_unix: Some(900),
        updated_at: 900,
        deleted: false,
    };
    assert_eq!(
        vault.apply_sync_record(&rec_older_higher_fail).unwrap(),
        MergeAction::Updated
    );
    let after_older = vault.export_sync_records().unwrap();
    assert_eq!(after_older[0].label, "shared-label");
    assert_eq!(after_older[0].secret.expose(), "pass-v1");
    assert_eq!(after_older[0].success_count, 5);
    assert_eq!(after_older[0].failure_count, 9);

    // Newer remote record with lower counters: updates payload, preserves max counters.
    let rec_v2 = SyncableRecord {
        uuid: uuid_a.clone(),
        label: "shared-label".into(),
        secret: SecretPassword::new("pass-v2"),
        tags: vec!["v2".into()],
        manual_priority: 7,
        success_count: 2,
        failure_count: 1,
        last_used_unix: Some(1_500),
        updated_at: 2_000,
        deleted: false,
    };
    assert_eq!(
        vault.apply_sync_record(&rec_v2).unwrap(),
        MergeAction::Updated
    );
    let after_v2 = vault.export_sync_records().unwrap();
    assert_eq!(after_v2[0].secret.expose(), "pass-v2");
    assert_eq!(after_v2[0].manual_priority, 7);
    assert_eq!(after_v2[0].success_count, 5);
    assert_eq!(after_v2[0].failure_count, 9);
    assert_eq!(after_v2[0].last_used_unix, Some(1_500));

    // Different UUID with colliding label must disambiguate cleanly without UNIQUE error.
    let rec_other = SyncableRecord {
        uuid: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into(),
        label: "shared-label".into(),
        secret: SecretPassword::new("other-pass"),
        tags: vec![],
        manual_priority: 0,
        success_count: 0,
        failure_count: 0,
        last_used_unix: None,
        updated_at: 2_100,
        deleted: false,
    };
    assert_eq!(
        vault.apply_sync_record(&rec_other).unwrap(),
        MergeAction::Inserted
    );
    assert_eq!(vault.list_records().unwrap().len(), 2);

    // Newer tombstone deletes uuid_a.
    let tomb = SyncableRecord {
        uuid: uuid_a,
        label: "shared-label".into(),
        secret: SecretPassword::new(""),
        tags: vec![],
        manual_priority: 0,
        success_count: 0,
        failure_count: 0,
        last_used_unix: None,
        updated_at: 3_000,
        deleted: true,
    };
    assert_eq!(
        vault.apply_sync_record(&tomb).unwrap(),
        MergeAction::TombstoneApplied
    );
    assert_eq!(vault.list_records().unwrap().len(), 1);
    drop(vault);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decrypt_secret_roundtrips_utf8_and_rejects_corrupted_non_utf8() {
    let key = MasterKey([0x42u8; 32]);
    let (nonce_ok, ct_ok) = encrypt_bytes(&key, "p@ssw0rd-秘密".as_bytes(), b"lbl").unwrap();
    let secret = decrypt_secret(&key, &nonce_ok, &ct_ok, b"lbl").unwrap();
    assert_eq!(secret.expose(), "p@ssw0rd-秘密");

    let invalid_utf8: &[u8] = &[0xFF, 0xFE, 0xFD, b'S', b'E', b'C', b'R', b'E', b'T'];
    let (nonce_bad, ct_bad) = encrypt_bytes(&key, invalid_utf8, b"lbl").unwrap();
    let err = decrypt_secret(&key, &nonce_bad, &ct_bad, b"lbl").unwrap_err();
    assert!(matches!(err, SealBoxError::Vault(_)));
    assert!(!err.to_string().contains("SECRET"));
}

#[cfg(unix)]
#[test]
fn vault_and_wal_sidecars_enforce_0600_permissions_on_unix() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_vault_dir("unix_perms");
    let db_path = dir.join("private.sbvault");
    let master = SecretPassword::new("UnixPerms#2026");

    let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();
    vault
        .upsert_password(
            "secret-entry",
            &SecretPassword::new("top-secret-value"),
            &[],
            1,
        )
        .unwrap();

    let db_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        db_mode, 0o600,
        "newly created vault must be 0600, got {db_mode:04o}"
    );

    for suffix in ["-wal", "-shm"] {
        let mut sidecar_os = db_path.as_os_str().to_os_string();
        sidecar_os.push(suffix);
        let sidecar = std::path::PathBuf::from(sidecar_os);
        if sidecar.exists() {
            let mode = std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "SQLite sidecar {suffix} must be 0600, got {mode:04o}"
            );
        }
    }

    drop(vault);

    // Re-opening a pre-existing vault with overly permissive mode (0644) must tighten it to 0600.
    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let reopened = SqlitePasswordVault::open(&db_path, &master).unwrap();
    let tightened_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        tightened_mode, 0o600,
        "reopened vault must tighten 0644 -> 0600, got {tightened_mode:04o}"
    );
    for suffix in ["-wal", "-shm"] {
        let mut sidecar_os = db_path.as_os_str().to_os_string();
        sidecar_os.push(suffix);
        let sidecar = std::path::PathBuf::from(sidecar_os);
        if sidecar.exists() {
            let mode = std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "reopened SQLite sidecar {suffix} must be 0600, got {mode:04o}"
            );
        }
    }
    drop(reopened);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vault_open_rejects_preexisting_sidecar_symlinks_or_reparse_points() {
    let dir = temp_vault_dir("sidecar_reparse_guard");
    let master = SecretPassword::new("SidecarGuard#2026");

    for suffix in ["-wal", "-shm", "-journal"] {
        let sub = dir.join(format!("case_{}", suffix.trim_start_matches('-')));
        std::fs::create_dir_all(&sub).unwrap();
        let db_path = sub.join("secret.sbvault");
        let sidecar = vault_sidecar_path(&db_path, suffix);
        let victim_file = sub.join("victim.txt");
        std::fs::write(&victim_file, b"VICTIM-UNTOUCHED").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim_file, &sidecar).unwrap();
        #[cfg(windows)]
        {
            let victim_dir = sub.join("victim_dir");
            std::fs::create_dir(&victim_dir).unwrap();
            let mk = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &sidecar.to_string_lossy(),
                    &victim_dir.to_string_lossy(),
                ])
                .output()
                .expect("spawn mklink /J");
            assert!(mk.status.success(), "mklink /J failed for {suffix}");
        }

        let res = SqlitePasswordVault::open(&db_path, &master);

        #[cfg(windows)]
        let _ = std::fs::remove_dir(&sidecar);
        #[cfg(unix)]
        let _ = std::fs::remove_file(&sidecar);

        let err = res.err();
        assert!(
            matches!(err, Some(SealBoxError::UnsafePath(_))),
            "SqlitePasswordVault::open MUST reject symlink/reparse sidecar {suffix} before open, got: {err:?}"
        );
        assert!(
            !db_path.exists(),
            "must reject sidecar {suffix} before creating vault file"
        );
        assert_eq!(std::fs::read(&victim_file).unwrap(), b"VICTIM-UNTOUCHED");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn vault_open_rejects_fifo_at_db_or_sidecar_without_blocking() {
    let dir = temp_vault_dir("fifo_guard");
    let master = SecretPassword::new("FifoGuard#2026");

    let fifo_db = dir.join("fifo.sbvault");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo_db)
            .status()
            .unwrap()
            .success()
    );
    assert!(matches!(
        SqlitePasswordVault::open(&fifo_db, &master),
        Err(SealBoxError::UnsafePath(_))
    ));

    let db_with_fifo_wal = dir.join("wal_fifo.sbvault");
    let wal_fifo = vault_sidecar_path(&db_with_fifo_wal, "-wal");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&wal_fifo)
            .status()
            .unwrap()
            .success()
    );
    assert!(matches!(
        SqlitePasswordVault::open(&db_with_fifo_wal, &master),
        Err(SealBoxError::UnsafePath(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn find_record_by_secret_matches_active_entries_and_ignores_soft_deleted() {
    let dir = temp_vault_dir("find_by_secret");
    let db_path = dir.join("find.sbvault");
    let master = SecretPassword::new("FindMaster#2026");
    let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();

    let id1 = vault
        .upsert_password(
            "alpha-archive",
            &SecretPassword::new("secret-alpha"),
            &["tag-a".into()],
            3,
        )
        .unwrap();
    let id2 = vault
        .upsert_password(
            "beta-archive",
            &SecretPassword::new("secret-beta"),
            &["tag-b".into()],
            1,
        )
        .unwrap();

    let found_alpha = vault
        .find_record_by_secret(&SecretPassword::new("secret-alpha"))
        .unwrap()
        .expect("must find active alpha secret");
    assert_eq!(found_alpha.id, id1);
    assert_eq!(found_alpha.label, "alpha-archive");
    assert_eq!(found_alpha.tags, vec!["tag-a".to_string()]);
    assert_eq!(found_alpha.manual_priority, 3);

    let found_beta = vault
        .find_record_by_secret(&SecretPassword::new("secret-beta"))
        .unwrap()
        .expect("must find active beta secret");
    assert_eq!(found_beta.id, id2);
    assert_eq!(found_beta.label, "beta-archive");

    assert!(
        vault
            .find_record_by_secret(&SecretPassword::new("not-in-vault"))
            .unwrap()
            .is_none()
    );

    // Soft-deleted records must not be returned by find_record_by_secret.
    assert!(vault.delete_password_by_id(id1, 1_765_000_000).unwrap());
    assert!(
        vault
            .find_record_by_secret(&SecretPassword::new("secret-alpha"))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        vault
            .find_record_by_secret(&SecretPassword::new("secret-beta"))
            .unwrap()
            .expect("beta must remain searchable")
            .id,
        id2
    );

    drop(vault);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn save_discovered_password_deduplicates_secrets_and_never_overwrites_same_label() {
    let dir = temp_vault_dir("save_discovered");
    let db_path = dir.join("discovered.sbvault");
    let master = SecretPassword::new("DiscoverMaster#2026");
    let vault = SqlitePasswordVault::open(&db_path, &master).unwrap();

    let pass_one = SecretPassword::new("ArchivePass#One!");
    let pass_two = SecretPassword::new("ArchivePass#Two!");
    let pass_three = SecretPassword::new("ArchivePass#Three!");

    // Seed an existing entry under "release.7z".
    let id1 = vault
        .upsert_password("release.7z", &pass_one, &["seed".into()], 5)
        .unwrap();

    // Saving the same secret under a different suggested label must deduplicate (despite
    // random AES-GCM nonces) and return the original record ID with inserted == false.
    let (dedup_id, inserted) = vault
        .save_discovered_password("completely-different.7z", &pass_one, &["auto".into()])
        .unwrap();
    assert_eq!(dedup_id, id1);
    assert!(!inserted);
    assert_eq!(vault.list_records().unwrap().len(), 1);

    // Saving a DIFFERENT secret with the SAME suggested label "release.7z" must NOT overwrite
    // the existing entry; it must allocate "release.7z (2)".
    let (id2, inserted2) = vault
        .save_discovered_password("release.7z", &pass_two, &["discovered".into()])
        .unwrap();
    assert!(inserted2);
    assert_ne!(id2, id1);

    // A third distinct secret sharing "release.7z" must allocate "release.7z (3)".
    let (id3, inserted3) = vault
        .save_discovered_password("release.7z", &pass_three, &[])
        .unwrap();
    assert!(inserted3);
    assert_ne!(id3, id1);
    assert_ne!(id3, id2);

    // Re-discovering pass_two under any label deduplicates back to id2.
    let (dedup2, inserted_again) = vault
        .save_discovered_password("release.7z", &pass_two, &[])
        .unwrap();
    assert_eq!(dedup2, id2);
    assert!(!inserted_again);

    let records = vault.list_records().unwrap();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].label, "release.7z");
    assert_eq!(records[1].label, "release.7z (2)");
    assert_eq!(records[1].tags, vec!["discovered".to_string()]);
    assert_eq!(records[2].label, "release.7z (3)");

    // All three secrets must remain intact and decrypt cleanly under their disambiguated AAD labels.
    assert_eq!(vault.get_secret(id1).unwrap().expose(), pass_one.expose());
    assert_eq!(vault.get_secret(id2).unwrap().expose(), pass_two.expose());
    assert_eq!(vault.get_secret(id3).unwrap().expose(), pass_three.expose());

    // Soft-deleting id1 leaves a tombstone on "release.7z"; saving a new secret with
    // suggested_label "release.7z" must avoid the tombstone label cleanly ("release.7z (4)").
    assert!(vault.delete_password_by_id(id1, 1_765_000_500).unwrap());
    let pass_four = SecretPassword::new("ArchivePass#Four!");
    let (id4, inserted4) = vault
        .save_discovered_password("release.7z", &pass_four, &[])
        .unwrap();
    assert!(inserted4);
    let rec4 = vault
        .list_records()
        .unwrap()
        .into_iter()
        .find(|r| r.id == id4)
        .expect("inserted record must exist");
    assert_eq!(rec4.label, "release.7z (4)");
    assert_eq!(vault.get_secret(id4).unwrap().expose(), pass_four.expose());

    // Blank suggested label falls back cleanly and disambiguates on subsequent distinct secrets.
    let (blank_id1, blank_ins1) = vault
        .save_discovered_password("   ", &SecretPassword::new("BlankPass#1"), &[])
        .unwrap();
    let (blank_id2, blank_ins2) = vault
        .save_discovered_password("", &SecretPassword::new("BlankPass#2"), &[])
        .unwrap();
    assert!(blank_ins1);
    assert!(blank_ins2);
    let active = vault.list_records().unwrap();
    assert_eq!(
        active.iter().find(|r| r.id == blank_id1).unwrap().label,
        "discovered"
    );
    assert_eq!(
        active.iter().find(|r| r.id == blank_id2).unwrap().label,
        "discovered (2)"
    );

    drop(vault);
    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawPasswordRowSnapshot {
    id: i64,
    uuid: String,
    label: String,
    secret_nonce: Vec<u8>,
    secret_ct: Vec<u8>,
    tags_json: String,
    manual_priority: i32,
    success_count: i64,
    failure_count: i64,
    last_success_unix: Option<i64>,
    created_unix: i64,
    updated_unix: i64,
    updated_at: i64,
    deleted: i64,
}

fn snapshot_raw_rows(db_path: &Path) -> Vec<RawPasswordRowSnapshot> {
    let conn = Connection::open(db_path).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT id, uuid, label, secret_nonce, secret_ct, tags_json, manual_priority,
                    success_count, failure_count, last_success_unix, created_unix,
                    updated_unix, updated_at, deleted
             FROM passwords
             ORDER BY id ASC",
        )
        .unwrap();
    stmt.query_map([], |row| {
        Ok(RawPasswordRowSnapshot {
            id: row.get(0)?,
            uuid: row.get(1)?,
            label: row.get(2)?,
            secret_nonce: row.get(3)?,
            secret_ct: row.get(4)?,
            tags_json: row.get(5)?,
            manual_priority: row.get(6)?,
            success_count: row.get(7)?,
            failure_count: row.get(8)?,
            last_success_unix: row.get(9)?,
            created_unix: row.get(10)?,
            updated_unix: row.get(11)?,
            updated_at: row.get(12)?,
            deleted: row.get(13)?,
        })
    })
    .unwrap()
    .map(|r| r.unwrap())
    .collect()
}

fn snapshot_meta_crypto(db_path: &Path) -> (Option<u32>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let conn = Connection::open(db_path).unwrap();
    let ver = read_schema_version(&conn).unwrap();
    let meta = read_vault_meta_crypto(&conn).unwrap();
    (ver, meta.salt, meta.verifier_nonce, meta.verifier_ct)
}

#[test]
fn change_master_password_rotates_active_and_tombstone_rows_and_live_handle() {
    let dir = temp_vault_dir("rekey_full");
    let db_path = dir.join("rekey.sbvault");
    let old_master = SecretPassword::new("OldMaster#2026!");
    let new_master = SecretPassword::new("NewMaster#2027$");
    let third_master = SecretPassword::new("ThirdMaster#2028%");

    let vault = SqlitePasswordVault::open(&db_path, &old_master).unwrap();
    let id1 = vault
        .upsert_password(
            "alpha-pack",
            &SecretPassword::new("secret-alpha-1"),
            &["alpha".into(), "work".into()],
            7,
        )
        .unwrap();
    let id2 = vault
        .upsert_password(
            "beta-pack",
            &SecretPassword::new("secret-beta-2"),
            &["beta".into()],
            -2,
        )
        .unwrap();
    let id3 = vault
        .upsert_password(
            "tombstone-pack",
            &SecretPassword::new("secret-to-wipe"),
            &["old".into()],
            3,
        )
        .unwrap();
    vault.record_outcome(id1, true, 1_765_000_111).unwrap();
    vault.record_outcome(id1, false, 1_765_000_222).unwrap();
    vault.record_outcome(id2, true, 1_765_000_333).unwrap();
    assert!(vault.delete_password_by_id(id3, 1_765_000_999).unwrap());

    let meta_before = snapshot_meta_crypto(&db_path);
    let rows_before = snapshot_raw_rows(&db_path);
    assert_eq!(rows_before.len(), 3);
    assert_eq!(rows_before[2].deleted, 1);

    vault
        .change_master_password(&old_master, &new_master)
        .unwrap();

    let meta_after = snapshot_meta_crypto(&db_path);
    let rows_after = snapshot_raw_rows(&db_path);
    assert_eq!(meta_after.0, meta_before.0);
    assert_eq!(meta_after.1.len(), 16);
    assert_ne!(meta_after.1, meta_before.1, "kdf_salt must be rotated");
    assert_ne!(
        meta_after.2, meta_before.2,
        "verifier_nonce must be rotated"
    );
    assert_ne!(meta_after.3, meta_before.3, "verifier_ct must be rotated");

    assert_eq!(rows_after.len(), rows_before.len());
    let derived_new = derive_master_key(new_master.expose().as_bytes(), &meta_after.1).unwrap();
    for (before, after) in rows_before.iter().zip(rows_after.iter()) {
        assert_eq!(after.id, before.id);
        assert_eq!(after.uuid, before.uuid);
        assert_eq!(after.label, before.label);
        assert_eq!(after.tags_json, before.tags_json);
        assert_eq!(after.manual_priority, before.manual_priority);
        assert_eq!(after.success_count, before.success_count);
        assert_eq!(after.failure_count, before.failure_count);
        assert_eq!(after.last_success_unix, before.last_success_unix);
        assert_eq!(after.created_unix, before.created_unix);
        assert_eq!(after.updated_unix, before.updated_unix);
        assert_eq!(after.updated_at, before.updated_at);
        assert_eq!(after.deleted, before.deleted);
        assert_ne!(
            after.secret_nonce, before.secret_nonce,
            "row {} nonce must be refreshed",
            after.label
        );
        assert_ne!(
            after.secret_ct, before.secret_ct,
            "row {} ciphertext must be re-encrypted",
            after.label
        );
        let decrypted = decrypt_bytes(
            &derived_new,
            &after.secret_nonce,
            &after.secret_ct,
            after.label.as_bytes(),
        )
        .expect("every row (including tombstones) must decrypt under the new master key");
        if after.deleted != 0 {
            assert!(
                decrypted.is_empty(),
                "tombstone row must still hold empty plaintext after rekey"
            );
        }
    }

    // Already-open handle must seamlessly decrypt existing records and encrypt new ones with rotated key.
    assert_eq!(vault.get_secret(id1).unwrap().expose(), "secret-alpha-1");
    assert_eq!(vault.get_secret(id2).unwrap().expose(), "secret-beta-2");
    assert!(vault.get_secret(id3).is_err());

    let id4 = vault
        .upsert_password(
            "gamma-post-rekey",
            &SecretPassword::new("secret-gamma-4"),
            &["post-rekey".into()],
            9,
        )
        .unwrap();
    assert_eq!(vault.get_secret(id4).unwrap().expose(), "secret-gamma-4");
    assert_eq!(
        vault
            .find_record_by_secret(&SecretPassword::new("secret-gamma-4"))
            .unwrap()
            .unwrap()
            .id,
        id4
    );
    drop(vault);

    // Old master must now fail with InvalidPassword.
    assert!(matches!(
        SqlitePasswordVault::open(&db_path, &old_master),
        Err(SealBoxError::InvalidPassword)
    ));

    // New master opens cleanly and sees every active + post-rekey + tombstone record intact.
    let reopened = SqlitePasswordVault::open(&db_path, &new_master).unwrap();
    let active = reopened.list_records().unwrap();
    assert_eq!(active.len(), 3);
    assert_eq!(reopened.get_secret(id1).unwrap().expose(), "secret-alpha-1");
    assert_eq!(reopened.get_secret(id2).unwrap().expose(), "secret-beta-2");
    assert_eq!(reopened.get_secret(id4).unwrap().expose(), "secret-gamma-4");

    let exported = reopened.export_sync_records().unwrap();
    assert_eq!(exported.len(), 4);
    assert_eq!(exported[0].uuid, rows_before[0].uuid);
    assert_eq!(exported[0].tags, vec!["alpha", "work"]);
    assert_eq!(exported[0].success_count, 1);
    assert_eq!(exported[0].failure_count, 1);
    assert_eq!(exported[0].last_used_unix, Some(1_765_000_111));
    assert_eq!(exported[1].uuid, rows_before[1].uuid);
    assert_eq!(exported[2].uuid, rows_before[2].uuid);
    assert!(exported[2].deleted);
    assert_eq!(exported[2].updated_at, 1_765_000_999);
    assert_eq!(exported[3].label, "gamma-post-rekey");
    assert_eq!(exported[3].secret.expose(), "secret-gamma-4");

    // Chained second rotation must also succeed cleanly.
    reopened
        .change_master_password(&new_master, &third_master)
        .unwrap();
    assert_eq!(reopened.get_secret(id4).unwrap().expose(), "secret-gamma-4");
    drop(reopened);

    assert!(matches!(
        SqlitePasswordVault::open(&db_path, &new_master),
        Err(SealBoxError::InvalidPassword)
    ));
    let third_open = SqlitePasswordVault::open(&db_path, &third_master).unwrap();
    assert_eq!(
        third_open.get_secret(id1).unwrap().expose(),
        "secret-alpha-1"
    );
    assert_eq!(
        third_open.get_secret(id4).unwrap().expose(),
        "secret-gamma-4"
    );
    drop(third_open);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn change_master_password_rejects_wrong_current_master_without_mutating_state() {
    let dir = temp_vault_dir("rekey_wrong_current");
    let db_path = dir.join("wrong_current.sbvault");
    let old_master = SecretPassword::new("RealCurrent#2026");
    let wrong_master = SecretPassword::new("WRONG_SECRET_SENTINEL_111");
    let new_master = SecretPassword::new("NEW_SECRET_SENTINEL_222");

    let vault = SqlitePasswordVault::open(&db_path, &old_master).unwrap();
    let id = vault
        .upsert_password(
            "entry-one",
            &SecretPassword::new("ENTRY_SECRET_SENTINEL_333"),
            &["tag".into()],
            4,
        )
        .unwrap();

    let meta_before = snapshot_meta_crypto(&db_path);
    let rows_before = snapshot_raw_rows(&db_path);

    let err = vault
        .change_master_password(&wrong_master, &new_master)
        .unwrap_err();
    assert!(matches!(err, SealBoxError::InvalidPassword));
    let err_msg = format!("{err} / {err:?}");
    assert!(!err_msg.contains("WRONG_SECRET_SENTINEL_111"));
    assert!(!err_msg.contains("NEW_SECRET_SENTINEL_222"));
    assert!(!err_msg.contains("ENTRY_SECRET_SENTINEL_333"));

    assert_eq!(snapshot_meta_crypto(&db_path), meta_before);
    assert_eq!(snapshot_raw_rows(&db_path), rows_before);

    // Live in-memory key remains valid and unaffected.
    assert_eq!(
        vault.get_secret(id).unwrap().expose(),
        "ENTRY_SECRET_SENTINEL_333"
    );
    let id2 = vault
        .upsert_password("entry-two", &SecretPassword::new("still-old-key"), &[], 0)
        .unwrap();
    assert_eq!(vault.get_secret(id2).unwrap().expose(), "still-old-key");
    drop(vault);

    assert!(matches!(
        SqlitePasswordVault::open(&db_path, &new_master),
        Err(SealBoxError::InvalidPassword)
    ));
    let reopened = SqlitePasswordVault::open(&db_path, &old_master).unwrap();
    assert_eq!(
        reopened.get_secret(id).unwrap().expose(),
        "ENTRY_SECRET_SENTINEL_333"
    );
    assert_eq!(reopened.get_secret(id2).unwrap().expose(), "still-old-key");
    drop(reopened);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn change_master_password_rejects_empty_new_master_without_mutating_state() {
    let dir = temp_vault_dir("rekey_empty_new");
    let db_path = dir.join("empty_new.sbvault");
    let old_master = SecretPassword::new("CURRENT_SENTINEL_444");

    let vault = SqlitePasswordVault::open(&db_path, &old_master).unwrap();
    let id = vault
        .upsert_password("entry-a", &SecretPassword::new("secret-a"), &[], 1)
        .unwrap();

    let meta_before = snapshot_meta_crypto(&db_path);
    let rows_before = snapshot_raw_rows(&db_path);

    let err = vault
        .change_master_password(&old_master, &SecretPassword::new(""))
        .unwrap_err();
    assert!(matches!(err, SealBoxError::Vault(_)));
    let rendered = err.to_string();
    assert!(rendered.contains("empty"));
    assert!(!rendered.contains("CURRENT_SENTINEL_444"));

    assert_eq!(snapshot_meta_crypto(&db_path), meta_before);
    assert_eq!(snapshot_raw_rows(&db_path), rows_before);
    assert_eq!(vault.get_secret(id).unwrap().expose(), "secret-a");
    drop(vault);

    let reopened = SqlitePasswordVault::open(&db_path, &old_master).unwrap();
    assert_eq!(reopened.get_secret(id).unwrap().expose(), "secret-a");
    drop(reopened);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn change_master_password_rolls_back_atomically_on_corrupted_row() {
    let dir = temp_vault_dir("rekey_rollback");
    let db_path = dir.join("rollback.sbvault");
    let old_master = SecretPassword::new("AtomicOld#2026");
    let new_master = SecretPassword::new("AtomicNew#2027");

    let vault = SqlitePasswordVault::open(&db_path, &old_master).unwrap();
    let id1 = vault
        .upsert_password("good-row", &SecretPassword::new("good-secret-1"), &[], 1)
        .unwrap();
    let id2 = vault
        .upsert_password("corrupt-row", &SecretPassword::new("bad-secret-2"), &[], 2)
        .unwrap();

    let meta_before = snapshot_meta_crypto(&db_path);
    let row1_before = snapshot_raw_rows(&db_path).remove(0);

    // Tamper with row 2's ciphertext directly so re-encryption fails after row 1 is updated.
    {
        let raw = Connection::open(&db_path).unwrap();
        let mut ct: Vec<u8> = raw
            .query_row(
                "SELECT secret_ct FROM passwords WHERE id = ?1",
                params![id2],
                |row| row.get(0),
            )
            .unwrap();
        ct[0] ^= 0xFF;
        raw.execute(
            "UPDATE passwords SET secret_ct = ?1 WHERE id = ?2",
            params![ct.as_slice(), id2],
        )
        .unwrap();
    }

    let err = vault
        .change_master_password(&old_master, &new_master)
        .unwrap_err();
    assert!(matches!(err, SealBoxError::Vault(_)));
    let rendered = err.to_string();
    assert!(!rendered.contains("good-secret-1"));
    assert!(!rendered.contains("AtomicOld#2026"));
    assert!(!rendered.contains("AtomicNew#2027"));

    // Transaction rollback must restore row 1 ciphertext and vault_meta completely.
    assert_eq!(snapshot_meta_crypto(&db_path), meta_before);
    let row1_after = snapshot_raw_rows(&db_path).remove(0);
    assert_eq!(row1_after, row1_before);

    // In-memory MasterKey must NOT have been replaced.
    assert_eq!(vault.get_secret(id1).unwrap().expose(), "good-secret-1");
    drop(vault);

    assert!(matches!(
        SqlitePasswordVault::open(&db_path, &new_master),
        Err(SealBoxError::InvalidPassword)
    ));
    let reopened = SqlitePasswordVault::open(&db_path, &old_master).unwrap();
    assert_eq!(reopened.get_secret(id1).unwrap().expose(), "good-secret-1");
    drop(reopened);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn change_master_password_handles_empty_vault_and_concurrent_arc_readers() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let dir = temp_vault_dir("rekey_concurrent");
    let db_path = dir.join("concurrent.sbvault");
    let m1 = SecretPassword::new("MasterOne#1");
    let m2 = SecretPassword::new("MasterTwo#2");
    let m3 = SecretPassword::new("MasterThree#3");

    // 1) Empty vault rotation works cleanly.
    let vault = Arc::new(SqlitePasswordVault::open(&db_path, &m1).unwrap());
    vault.change_master_password(&m1, &m2).unwrap();

    let id = vault
        .upsert_password(
            "shared-entry",
            &SecretPassword::new("concurrent-secret"),
            &["sync".into()],
            5,
        )
        .unwrap();

    // 2) Concurrent readers on Arc<SqlitePasswordVault> must never observe a mismatched
    //    database ciphertext vs in-memory MasterKey during live rotation.
    let done = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for _ in 0..3 {
        let v = Arc::clone(&vault);
        let flag = Arc::clone(&done);
        handles.push(std::thread::spawn(move || {
            let mut reads = 0usize;
            while !flag.load(Ordering::Acquire) || reads < 5 {
                let s = v
                    .get_secret(id)
                    .expect("concurrent get_secret must never fail during rekey");
                assert_eq!(s.expose(), "concurrent-secret");
                assert_eq!(v.list_records().unwrap().len(), 1);
                reads += 1;
            }
        }));
    }

    vault.change_master_password(&m2, &m3).unwrap();
    done.store(true, Ordering::Release);
    for h in handles {
        h.join().unwrap();
    }
    drop(vault);

    assert!(matches!(
        SqlitePasswordVault::open(&db_path, &m1),
        Err(SealBoxError::InvalidPassword)
    ));
    assert!(matches!(
        SqlitePasswordVault::open(&db_path, &m2),
        Err(SealBoxError::InvalidPassword)
    ));
    let reopened = SqlitePasswordVault::open(&db_path, &m3).unwrap();
    assert_eq!(
        reopened.get_secret(id).unwrap().expose(),
        "concurrent-secret"
    );
    drop(reopened);

    let _ = std::fs::remove_dir_all(&dir);
}
