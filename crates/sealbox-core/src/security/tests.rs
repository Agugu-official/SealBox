use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use super::fs::clear_readonly_file_no_follow;
use super::fs::{overwrite_file_with_zeros, remove_symlink_entry};
use super::temp::{ensure_process_temp_dir, next_unique_name, process_temp_base_dir};
use crate::archive::{ArchiveEntry, ArchiveSummary, CancelToken};
use crate::SealBoxError;
use super::*;
use crate::archive::ArchiveFormat;

struct TestSandbox {
    path: PathBuf,
}

impl TestSandbox {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sealbox-sec-test-{}-{}-{}",
            std::process::id(),
            label,
            next_unique_name("sbx", "")
        ));
        fs::create_dir_all(&dir).expect("create test sandbox dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_summary(entry_count: u32, uncompressed: u64, packed: u64) -> ArchiveSummary {
    ArchiveSummary {
        format: ArchiveFormat::Zip,
        entry_count,
        total_uncompressed_size: uncompressed,
        total_packed_size: packed,
        has_encrypted_headers: false,
        has_encrypted_entries: false,
        is_solid: false,
    }
}

fn make_entry(index: u32, path: &str, is_dir: bool) -> ArchiveEntry {
    ArchiveEntry {
        index,
        path: path.to_string(),
        is_dir,
        size: if is_dir { 0 } else { 128 },
        packed_size: if is_dir { 0 } else { 64 },
        modified_unix_secs: None,
        crc32: None,
        is_encrypted: false,
        is_symlink: false,
    }
}

// ------------------------------------------------------------------------
// Existing sanitize_archive_path tests (kept intact) + hardened path rules
// ------------------------------------------------------------------------

#[test]
fn accepts_normal_relative_paths() {
    let p = sanitize_archive_path("folder/sub\\file.txt").unwrap();
    assert_eq!(p, PathBuf::from("folder").join("sub").join("file.txt"));
    assert!(sanitize_archive_path(".gitignore").is_ok());
    assert!(sanitize_archive_path("dir/.DS_Store").is_ok());
    assert!(sanitize_archive_path("My Archive (2026)/测试文档.txt").is_ok());
}

#[test]
fn rejects_traversal_and_absolute_paths() {
    assert!(sanitize_archive_path("../evil.exe").is_err());
    assert!(sanitize_archive_path("a/../../evil.exe").is_err());
    assert!(sanitize_archive_path("/etc/passwd").is_err());
    assert!(sanitize_archive_path("C:\\Windows\\system32\\cmd.exe").is_err());
    assert!(sanitize_archive_path("bad\0name").is_err());
}

#[test]
fn windows_reserved_device_names_cover_all_devices_and_extensions() {
    let reserved = [
        "CON",
        "con",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "conin$",
        "CONOUT$",
        "ConOut$",
        "COM1",
        "COM5",
        "com9",
        "LPT1",
        "LPT4",
        "lpt9",
        "CON.txt",
        "con .txt",
        "NUL   .tar.gz",
        "CONIN$ .log",
        "CONOUT$.bin",
        "com1 .exe",
        "LPT9.data",
        "AUX   ",
    ];
    for name in reserved {
        assert!(
            is_windows_reserved_device_name(name),
            "expected '{name}' to be recognized as a Windows reserved device name"
        );
    }

    let safe = [
        "",
        ".hidden",
        "COM0",
        "LPT0",
        "COM10",
        "LPT10",
        "CON_extracted",
        "CONSOLE",
        "NULLED.txt",
        "CONIN",
        "CONOUT",
        "file.CON",
        "文档.txt",
    ];
    for name in safe {
        assert!(
            !is_windows_reserved_device_name(name),
            "expected '{name}' NOT to be flagged as a Windows reserved device name"
        );
    }
}

#[test]
fn is_safe_path_component_and_sanitize_archive_path_reject_all_unsafe_patterns() {
    assert!(!is_safe_path_component(""));
    assert!(!is_safe_path_component("."));
    assert!(!is_safe_path_component(".."));
    assert!(!is_safe_path_component("a/b"));
    assert!(!is_safe_path_component("a\\b"));

    // Colons anywhere (drive prefixes, NTFS ADS)
    for bad in ["C:", "C:rel", "file.txt:Zone.Identifier", ":stream", "a:b"] {
        assert!(!is_safe_path_component(bad), "should reject '{bad}'");
        assert!(sanitize_archive_path(bad).is_err(), "should reject '{bad}'");
        assert!(
            sanitize_archive_path(&format!("dir/{bad}")).is_err(),
            "should reject 'dir/{bad}'"
        );
    }

    // C0 controls (0x00..=0x1F) and DEL (0x7F)
    for code in (0x00u8..=0x1Fu8).chain(std::iter::once(0x7Fu8)) {
        let name = format!("bad{}name.txt", code as char);
        assert!(
            !is_safe_path_component(&name),
            "should reject control char 0x{code:02X}"
        );
        assert!(
            sanitize_archive_path(&format!("dir/{name}")).is_err(),
            "sanitize_archive_path should reject control char 0x{code:02X}"
        );
    }

    // Win32 illegal characters
    for ch in ['<', '>', '"', '|', '?', '*'] {
        let name = format!("bad{ch}name.txt");
        assert!(!is_safe_path_component(&name), "should reject '{ch}'");
        assert!(sanitize_archive_path(&format!("dir/{name}")).is_err());
    }

    // Trailing ASCII spaces and dots
    for bad in ["file.txt ", "file.txt.", "dir .", "...", ".. "] {
        assert!(!is_safe_path_component(bad), "should reject '{bad}'");
        assert!(sanitize_archive_path(&format!("ok/{bad}")).is_err());
    }

    // Windows reserved device names
    for bad in [
        "CON",
        "con.txt",
        "NUL .bin",
        "CONIN$",
        "CONOUT$.log",
        "COM1",
        "LPT9.txt",
    ] {
        assert!(!is_safe_path_component(bad), "should reject '{bad}'");
        assert!(sanitize_archive_path(&format!("sub/{bad}")).is_err());
    }

    // Unicode Bidi overrides / isolates / marks
    let bidi_chars = [
        '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
        '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ];
    for ch in bidi_chars {
        let name = format!("gpj.{ch}exe");
        assert!(
            !is_safe_path_component(&name),
            "should reject Bidi control U+{:04X}",
            ch as u32
        );
        assert!(sanitize_archive_path(&format!("dir/{name}")).is_err());
    }

    // Trailing Unicode whitespace / BOM / zero-width space
    let trailing_ws = [
        '\u{00A0}', '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}',
        '\u{2006}', '\u{2007}', '\u{2008}', '\u{2009}', '\u{200A}', '\u{200B}', '\u{202F}',
        '\u{205F}', '\u{3000}', '\u{FEFF}',
    ];
    for ch in trailing_ws {
        let name = format!("doc.pdf{ch}");
        assert!(
            !is_safe_path_component(&name),
            "should reject trailing Unicode whitespace U+{:04X}",
            ch as u32
        );
        assert!(sanitize_archive_path(&format!("dir/{name}")).is_err());
    }

    // Valid components pass
    for ok in ["README.md", ".env", "a.b.c", "file name.txt", "文档_2026.7z"] {
        assert!(is_safe_path_component(ok), "should accept '{ok}'");
    }
}

#[test]
fn detect_path_collisions_handles_duplicates_and_file_dir_clashes() {
    // Clean archive (explicit dirs both before and after children) has zero collisions.
    let clean = vec![
        make_entry(0, "dir/", true),
        make_entry(1, "dir/a.txt", false),
        make_entry(2, "other/b.txt", false),
        make_entry(3, "other/", true),
    ];
    assert!(detect_path_collisions(&clean).is_empty());

    // Exact duplicates (including separator normalization and leading `./`).
    let exact = vec![
        make_entry(0, "dir/file.txt", false),
        make_entry(1, "dir\\file.txt", false),
        make_entry(2, "./dir/file.txt", false),
    ];
    let exact_hits = detect_path_collisions(&exact);
    assert_eq!(exact_hits.len(), 2);
    assert_eq!(exact_hits[0].kind, PathCollisionKind::ExactDuplicate);
    assert_eq!(exact_hits[0].first_index, 0);
    assert_eq!(exact_hits[0].second_index, 1);
    assert_eq!(exact_hits[1].kind, PathCollisionKind::ExactDuplicate);
    assert_eq!(exact_hits[1].first_index, 0);
    assert_eq!(exact_hits[1].second_index, 2);

    // Case-insensitive duplicates.
    let ci = vec![
        make_entry(0, "Docs/README.md", false),
        make_entry(1, "docs/readme.md", false),
    ];
    let ci_hits = detect_path_collisions(&ci);
    assert_eq!(
        ci_hits,
        vec![PathCollision {
            first_index: 0,
            second_index: 1,
            first_path: "Docs/README.md".to_string(),
            second_path: "docs/readme.md".to_string(),
            kind: PathCollisionKind::CaseInsensitiveDuplicate,
        }]
    );

    // Forward ancestor clash (`doc.pdf` file followed by `doc.pdf/a.cmd`).
    let forward_clash = vec![
        make_entry(0, "doc.pdf", false),
        make_entry(1, "doc.pdf/a.cmd", false),
    ];
    let forward_hits = detect_path_collisions(&forward_clash);
    assert_eq!(
        forward_hits,
        vec![PathCollision {
            first_index: 0,
            second_index: 1,
            first_path: "doc.pdf".to_string(),
            second_path: "doc.pdf/a.cmd".to_string(),
            kind: PathCollisionKind::FileDirConflict,
        }]
    );

    // Reverse & case-insensitive ancestor clash (`Doc.pdf/a.cmd` followed by `doc.pdf`).
    let reverse_clash = vec![
        make_entry(0, "Doc.pdf/a.cmd", false),
        make_entry(1, "doc.pdf", false),
    ];
    let reverse_hits = detect_path_collisions(&reverse_clash);
    assert_eq!(
        reverse_hits,
        vec![PathCollision {
            first_index: 0,
            second_index: 1,
            first_path: "Doc.pdf/a.cmd".to_string(),
            second_path: "doc.pdf".to_string(),
            kind: PathCollisionKind::FileDirConflict,
        }]
    );

    // Same-path file vs explicit directory conflict.
    let same_path_clash = vec![
        make_entry(0, "Payload/", true),
        make_entry(1, "payload", false),
    ];
    let same_hits = detect_path_collisions(&same_path_clash);
    assert_eq!(same_hits.len(), 1);
    assert_eq!(same_hits[0].kind, PathCollisionKind::FileDirConflict);

    // Serde roundtrip check.
    let json = serde_json::to_string(&forward_hits[0]).expect("serialize PathCollision");
    let parsed: PathCollision =
        serde_json::from_str(&json).expect("deserialize PathCollision");
    assert_eq!(parsed, forward_hits[0]);
}

#[test]
fn sanitize_for_terminal_escapes_c0_c1_and_bidi_controls() {
    assert_eq!(
        sanitize_for_terminal("normal/测试_文档-2026.txt"),
        "normal/测试_文档-2026.txt"
    );
    assert_eq!(
        sanitize_for_terminal("\x1b[31mRED\x1b[0m"),
        "\\x1B[31mRED\\x1B[0m"
    );
    assert_eq!(
        sanitize_for_terminal("a\0b\rc\nd\te\x7Ff"),
        "a\\x00b\\x0Dc\\x0Ad\\x09e\\x7Ff"
    );
    assert_eq!(
        sanitize_for_terminal("csi\u{0080}\u{009B}2J\u{009F}"),
        "csi\\x80\\x9B2J\\x9F"
    );
    assert_eq!(
        sanitize_for_terminal("gpj.\u{202E}exe"),
        "gpj.\\u{202E}exe"
    );
    assert_eq!(
        sanitize_for_terminal("\u{061C}\u{200E}\u{200F}\u{202A}\u{2066}x\u{2069}"),
        "\\u{061C}\\u{200E}\\u{200F}\\u{202A}\\u{2066}x\\u{2069}"
    );

    // Verify output contains no raw C0, C1, or Bidi control characters.
    let hostile: String = (0x00u32..=0x1Fu32)
        .chain(0x7Fu32..=0x9Fu32)
        .chain(0x202Au32..=0x202Eu32)
        .chain(0x2066u32..=0x2069u32)
        .chain([0x061Cu32, 0x200Eu32, 0x200Fu32])
        .filter_map(char::from_u32)
        .collect();
    let cleaned = sanitize_for_terminal(&hostile);
    assert!(cleaned.chars().all(|c| {
        let code = c as u32;
        !matches!(code, 0x00..=0x1F | 0x7F..=0x9F) && !is_bidi_control(c)
    }));
}

// ------------------------------------------------------------------------
// Zip Bomb Guard tests
// ------------------------------------------------------------------------

#[test]
fn zip_bomb_policy_defaults_and_serde_roundtrip() {
    let policy = ZipBombPolicy::default();
    assert_eq!(
        policy.max_total_uncompressed_bytes,
        16 * 1024 * 1024 * 1024
    );
    assert_eq!(policy.max_entry_count, 500_000);
    assert_eq!(policy.max_compression_ratio.to_bits(), 100.0_f64.to_bits());
    assert_eq!(policy.min_bytes_for_ratio_check, 10 * 1024 * 1024);

    let json = serde_json::to_string(&policy).expect("serialize policy");
    let decoded: ZipBombPolicy = serde_json::from_str(&json).expect("deserialize policy");
    assert_eq!(decoded, policy);
}

#[test]
fn assess_safe_normal_archive() {
    let policy = ZipBombPolicy::default();
    let summary = make_summary(1_200, 250 * 1024 * 1024, 50 * 1024 * 1024);
    assert_eq!(
        assess_archive_bomb_risk(&summary, &policy),
        ZipBombAssessment::Safe
    );
}

#[test]
fn assess_small_highly_compressible_text_does_not_false_positive() {
    let policy = ZipBombPolicy::default();
    // 2 MiB uncompressed from 1 KiB packed => 2048x ratio, but below 10 MiB threshold.
    let summary = make_summary(1, 2 * 1024 * 1024, 1024);
    assert_eq!(
        assess_archive_bomb_risk(&summary, &policy),
        ZipBombAssessment::Safe
    );
}

#[test]
fn assess_flags_high_compression_ratio_above_threshold() {
    let policy = ZipBombPolicy::default();
    // 50 MiB uncompressed from 100 KiB packed => 512x ratio, above 10 MiB threshold.
    let summary = make_summary(5, 50 * 1024 * 1024, 100 * 1024);
    let assessment = assess_archive_bomb_risk(&summary, &policy);
    match assessment {
        ZipBombAssessment::Suspicious {
            reason,
            estimated_uncompressed,
            ratio,
        } => {
            assert!(reason.contains("ratio"), "unexpected reason: {reason}");
            assert_eq!(estimated_uncompressed, 50 * 1024 * 1024);
            assert!(ratio > 500.0);
        }
        ZipBombAssessment::Safe => panic!("expected Suspicious assessment"),
    }
}

#[test]
fn assess_flags_excessive_uncompressed_size_and_entry_count() {
    let policy = ZipBombPolicy {
        max_total_uncompressed_bytes: 1024,
        max_entry_count: 10,
        max_compression_ratio: 100.0,
        min_bytes_for_ratio_check: 10 * 1024 * 1024,
    };

    let too_big = make_summary(1, 2048, 2048);
    assert!(assess_archive_bomb_risk(&too_big, &policy).is_suspicious());

    let too_many = make_summary(11, 512, 512);
    assert!(assess_archive_bomb_risk(&too_many, &policy).is_suspicious());
}

#[test]
fn assess_handles_zero_packed_size_cleanly() {
    let policy = ZipBombPolicy::default();
    let summary = make_summary(3, 20 * 1024 * 1024, 0);
    assert!(assess_archive_bomb_risk(&summary, &policy).is_safe());
}

#[test]
fn tracker_trips_cancel_and_returns_limit_exceeded() {
    let tracker = ZipBombTracker::new(100);
    let cancel = CancelToken::new();

    tracker.record_bytes(40, &cancel).unwrap();
    tracker.record_bytes(60, &cancel).unwrap();
    assert_eq!(tracker.extracted_bytes(), 100);
    assert!(!cancel.is_cancelled());

    let err = tracker.record_bytes(1, &cancel).unwrap_err();
    assert!(matches!(err, SealBoxError::LimitExceeded(_)));
    assert!(cancel.is_cancelled());
    assert_eq!(tracker.extracted_bytes(), 101);
}

#[test]
fn tracker_prevents_u64_overflow_bypass() {
    let tracker = ZipBombTracker::new(u64::MAX);
    let cancel = CancelToken::new();

    tracker.record_bytes(10, &cancel).unwrap();
    let err = tracker.record_bytes(u64::MAX, &cancel).unwrap_err();
    assert!(matches!(err, SealBoxError::LimitExceeded(_)));
    assert!(cancel.is_cancelled());
}

#[test]
fn tracker_is_thread_safe_under_concurrent_updates() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ZipBombTracker>();

    let tracker = ZipBombTracker::new(500);
    let cancel = CancelToken::new();

    let exceeded_count = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(scope.spawn(|| {
                let mut tripped = 0usize;
                for _ in 0..20 {
                    if matches!(
                        tracker.record_bytes(10, &cancel),
                        Err(SealBoxError::LimitExceeded(_))
                    ) {
                        tripped += 1;
                    }
                }
                tripped
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("thread panicked"))
            .sum::<usize>()
    });

    // 8 * 20 * 10 = 1600 bytes total against a 500-byte budget => 110 calls must fail.
    assert_eq!(tracker.extracted_bytes(), 1600);
    assert_eq!(exceeded_count, 110);
    assert!(cancel.is_cancelled());
}

#[test]
fn tracker_record_total_bytes_tracks_monotonic_watermark() {
    let tracker = ZipBombTracker::new(1000);
    let cancel = CancelToken::new();

    tracker.record_total_bytes(600, &cancel).unwrap();
    tracker.record_total_bytes(300, &cancel).unwrap();
    assert_eq!(tracker.extracted_bytes(), 600);
    assert!(!cancel.is_cancelled());

    let err = tracker.record_total_bytes(1001, &cancel).unwrap_err();
    assert!(matches!(err, SealBoxError::LimitExceeded(_)));
    assert!(cancel.is_cancelled());
}

// ------------------------------------------------------------------------
// Symlink / Hardlink Escape Guard tests
// ------------------------------------------------------------------------

#[test]
fn validate_link_target_accepts_valid_internal_links() {
    let root = Path::new("/tmp/sealbox_extract");

    let sibling =
        validate_link_target(root, Path::new("dir/sub/link"), "target.txt").unwrap();
    assert_eq!(sibling, root.join("dir").join("sub").join("target.txt"));

    let parent_dir =
        validate_link_target(root, Path::new("dir/sub/link"), "../other/file.txt").unwrap();
    assert_eq!(parent_dir, root.join("dir").join("other").join("file.txt"));

    let back_to_root =
        validate_link_target(root, Path::new("dir/sub/link"), "../../top.txt").unwrap();
    assert_eq!(back_to_root, root.join("top.txt"));

    let backslash_rel =
        validate_link_target(root, Path::new("dir\\sub\\link"), "..\\sibling.txt").unwrap();
    assert_eq!(backslash_rel, root.join("dir").join("sibling.txt"));

    let dot_self =
        validate_link_target(root, Path::new("dir/link"), "./nested/../keep.txt").unwrap();
    assert_eq!(dot_self, root.join("dir").join("keep.txt"));
}

#[test]
fn validate_link_target_rejects_escape_and_illegal_targets() {
    let root = Path::new("/tmp/sealbox_extract");

    // Escapes above extract_root via `..`
    assert!(validate_link_target(root, Path::new("link"), "../outside.txt").is_err());
    assert!(
        validate_link_target(root, Path::new("a/b/link"), "../../../outside.txt").is_err()
    );
    assert!(
        validate_link_target(root, Path::new("link"), "sub/../../outside.txt").is_err()
    );
    assert!(
        validate_link_target(root, Path::new("a/link"), "..\\..\\outside.txt").is_err()
    );

    // Absolute, UNC, device, drive-prefixed, NUL, and empty targets
    assert!(validate_link_target(root, Path::new("a/link"), "/etc/passwd").is_err());
    assert!(validate_link_target(root, Path::new("a/link"), "\\Windows\\win.ini").is_err());
    assert!(validate_link_target(root, Path::new("a/link"), "\\\\server\\share\\x").is_err());
    assert!(
        validate_link_target(root, Path::new("a/link"), "C:\\Windows\\System32\\cmd.exe")
            .is_err()
    );
    assert!(validate_link_target(root, Path::new("a/link"), "C:/Windows/win.ini").is_err());
    assert!(validate_link_target(root, Path::new("a/link"), "C:relative.txt").is_err());
    assert!(validate_link_target(root, Path::new("a/link"), "bad\0target").is_err());
    assert!(validate_link_target(root, Path::new("a/link"), "").is_err());

    // Unsafe entry path or empty root
    assert!(validate_link_target(root, Path::new("../link"), "ok.txt").is_err());
    assert!(validate_link_target(Path::new(""), Path::new("link"), "ok.txt").is_err());
}

#[test]
fn validate_hardlink_target_resolves_relative_to_extract_root() {
    let root = Path::new("/tmp/sealbox_extract");

    // Nested hardlink whose target is root-relative (TAR/7z kpid::kHardLink):
    // `a/b/c/link -> ../../outside.txt` MUST be rejected because hardlinks resolve from root!
    assert!(
        validate_hardlink_target(root, Path::new("a/b/c/link"), "../../outside.txt").is_err(),
        "hardlink escaping extract_root must be rejected even from a nested entry path"
    );
    assert!(
        validate_link_target_with_kind(
            root,
            Path::new("a/b/c/link"),
            "../outside.txt",
            LinkKind::Hardlink
        )
        .is_err()
    );
    assert!(
        validate_hardlink_target(root, Path::new("a/b/c/link"), "dir/../../outside.txt")
            .is_err()
    );
    // Hardlink pointing to extract_root itself (`.`) is invalid
    assert!(validate_hardlink_target(root, Path::new("a/b/link"), ".").is_err());

    // Valid root-relative hardlinks inside extract_root succeed
    let ok1 = validate_hardlink_target(root, Path::new("a/b/c/link"), "a/target.txt").unwrap();
    assert_eq!(ok1, root.join("a").join("target.txt"));

    let ok2 =
        validate_hardlink_target(root, Path::new("a/b/c/link"), "x/y/../z.txt").unwrap();
    assert_eq!(ok2, root.join("x").join("z.txt"));
}

#[test]
fn validate_link_target_rejects_empty_resolved_stack_and_unsafe_components() {
    let root = Path::new("/tmp/sealbox_extract");

    // Resolving to extract_root itself (`stack.is_empty()`) must be rejected for BOTH kinds.
    assert!(validate_symlink_target(root, Path::new("link"), ".").is_err());
    assert!(validate_symlink_target(root, Path::new("link"), "./").is_err());
    assert!(validate_symlink_target(root, Path::new("a/link"), "..").is_err());
    assert!(validate_symlink_target(root, Path::new("a/b/link"), "../..").is_err());
    assert!(validate_hardlink_target(root, Path::new("a/link"), ".").is_err());
    assert!(validate_hardlink_target(root, Path::new("a/link"), "sub/..").is_err());

    // Link targets must obey unified `is_safe_path_component` rules.
    let bad_targets = [
        "CON.txt",
        "sub/NUL .bin",
        "CONIN$",
        "file.txt:Zone.Identifier",
        "sub/target ",
        "sub/target.",
        "sub/target\u{00A0}",
        "sub/target\u{3000}",
        "sub/gpj.\u{202E}exe",
        "sub/bad*name.txt",
        "sub/bad?name.txt",
        "sub/bad\x1fname.txt",
        "sub/bad\x7fname.txt",
    ];
    for target in bad_targets {
        assert!(
            validate_symlink_target(root, Path::new("dir/link"), target).is_err(),
            "symlink target '{target}' must be rejected"
        );
        assert!(
            validate_hardlink_target(root, Path::new("dir/link"), target).is_err(),
            "hardlink target '{target}' must be rejected"
        );
    }
}

#[test]
fn validate_link_target_detects_existing_on_disk_junction_or_symlink_chain() {
    let sandbox = TestSandbox::new("link_chain");
    let root = sandbox.path().join("extract_root");
    let outside = sandbox.path().join("outside");
    fs::create_dir_all(root.join("a").join("b")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let hop1 = root.join("a").join("b").join("l1");
    let created_link = create_test_dir_link(&hop1, &root);
    if created_link {
        // Even though `a/b/l1/l2 -> ../outside.txt` looks lexically inside `extract_root`,
        // `a/b/l1` is a symlink/junction on disk so it MUST be rejected!
        assert!(
            validate_symlink_target(&root, Path::new("a/b/l1/l2"), "../outside.txt").is_err()
        );
        assert!(
            validate_hardlink_target(&root, Path::new("a/b/l1/l2"), "a/b/l1/target.txt")
                .is_err()
        );
        let _ = remove_symlink_entry(&hop1);
    }
}

fn create_test_dir_link(link_path: &Path, target_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target_dir, link_path).is_ok()
    }
    #[cfg(windows)]
    {
        // Try directory symlink first; fall back to unprivileged NTFS junction (`mklink /J`).
        if std::os::windows::fs::symlink_dir(target_dir, link_path).is_ok() {
            return true;
        }
        std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_path.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .output()
            .is_ok_and(|o| o.status.success())
    }
}

// ------------------------------------------------------------------------
// RAII Secure Temp File & Dir Manager tests
// ------------------------------------------------------------------------

#[test]
fn overwrite_file_with_zeros_shreds_full_and_capped_bytes() {
    let sandbox = TestSandbox::new("shred");

    let full_path = sandbox.path().join("secret_full.bin");
    fs::write(&full_path, b"TOP-SECRET-KEY-MATERIAL-1234567890").unwrap();
    let wiped = overwrite_file_with_zeros(&full_path, None).unwrap();
    assert_eq!(wiped, 34);
    assert_eq!(fs::read(&full_path).unwrap(), vec![0u8; 34]);

    let capped_path = sandbox.path().join("secret_capped.bin");
    fs::write(&capped_path, b"ABCDEFGHIJ").unwrap();
    let wiped_cap = overwrite_file_with_zeros(&capped_path, Some(4)).unwrap();
    assert_eq!(wiped_cap, 4);
    assert_eq!(fs::read(&capped_path).unwrap(), b"\0\0\0\0EFGHIJ");
}

#[test]
fn secure_temp_file_creates_under_pid_dir_and_cleans_up_on_drop() {
    let sandbox = TestSandbox::new("tmpfile");
    let expected_pid_dir = process_temp_base_dir(sandbox.path());
    let expected_prefix = format!("{TEMP_DIR_PREFIX}{}-", std::process::id());
    let dir_name = expected_pid_dir
        .file_name()
        .and_then(|n| n.to_str())
        .expect("pid dir filename");
    assert!(
        dir_name.starts_with(&expected_prefix) && dir_name.len() == expected_prefix.len() + 32,
        "staging temp dir must include 128-bit random hex nonce, got: {dir_name}"
    );

    let created_path = {
        let tmp = SecureTempFile::new_in_with_prefix(sandbox.path(), "payload")
            .unwrap()
            .with_max_shred_bytes(None);
        let p = tmp.path().to_path_buf();
        assert_eq!(p.parent(), Some(expected_pid_dir.as_path()));
        assert!(p.exists());
        fs::write(&p, b"sensitive-archive-bytes").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"sensitive-archive-bytes");
        p
    };

    assert!(!created_path.exists());
    assert!(!expected_pid_dir.exists());
}

#[test]
fn ensure_process_temp_dir_rejects_preexisting_symlink_junction_file_and_loose_mode() {
    let sandbox = TestSandbox::new("unsafe_pid_dir");
    let outside = sandbox.path().join("outside_target");
    fs::create_dir_all(&outside).unwrap();

    // 1. Pre-existing regular file at pid_dir path must be rejected
    let file_trap = sandbox.path().join("sealbox-tmp-file-trap");
    fs::write(&file_trap, b"not-a-dir").unwrap();
    assert!(matches!(
        ensure_process_temp_dir(sandbox.path(), &file_trap),
        Err(SealBoxError::UnsafePath(_))
    ));

    // 2. Pre-existing symlink / NTFS junction at pid_dir path must be rejected
    let link_trap = sandbox.path().join("sealbox-tmp-link-trap");
    if create_test_dir_link(&link_trap, &outside) {
        assert!(matches!(
            ensure_process_temp_dir(sandbox.path(), &link_trap),
            Err(SealBoxError::UnsafePath(_))
        ));
        let _ = remove_symlink_entry(&link_trap);
    }

    // 3. On Unix, pre-existing directory with mode != 0o700 (e.g. 0o777) must be rejected
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose_dir = sandbox.path().join("sealbox-tmp-loose");
        fs::create_dir(&loose_dir).unwrap();
        fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            ensure_process_temp_dir(sandbox.path(), &loose_dir),
            Err(SealBoxError::UnsafePath(_))
        ));
    }
}

#[test]
fn secure_temp_dir_never_shreds_through_junction_or_symlink() {
    let sandbox = TestSandbox::new("no_shred_link");
    let victim_dir = sandbox.path().join("victim");
    fs::create_dir_all(&victim_dir).unwrap();
    let victim_file = victim_dir.join("precious.txt");
    fs::write(&victim_file, b"DO-NOT-SHRED-ME").unwrap();

    {
        let tmp = SecureTempDir::new_in(sandbox.path()).unwrap();
        let trap_dir = tmp.path().join("linked_dir");
        assert!(
            create_test_dir_link(&trap_dir, &victim_dir),
            "expected to create test junction/symlink"
        );
        // Also test file symlink if OS permits unprivileged file symlinks
        let trap_file = tmp.path().join("linked_file.txt");
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&victim_file, &trap_file);
        #[cfg(windows)]
        let _ = std::os::windows::fs::symlink_file(&victim_file, &trap_file);
    }

    // Victim file MUST remain 100% untouched after SecureTempDir drops!
    assert_eq!(fs::read(&victim_file).unwrap(), b"DO-NOT-SHRED-ME");
}

#[test]
fn secure_temp_file_cleans_up_readonly_file() {
    let sandbox = TestSandbox::new("readonly");

    let created_path = {
        let tmp = SecureTempFile::new_in(sandbox.path()).unwrap();
        let p = tmp.path().to_path_buf();
        fs::write(&p, b"readonly-secret").unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&p, perms).unwrap();
        p
    };

    assert!(!created_path.exists());
}

#[test]
fn secure_temp_dir_shreds_nested_contents_and_removes_tree_on_drop() {
    let sandbox = TestSandbox::new("tmpdir");

    let dir_path = {
        let tmp_dir = SecureTempDir::new_in_with_prefix(sandbox.path(), "extract").unwrap();
        let root = tmp_dir.path().to_path_buf();
        let nested = root.join("a").join("b");
        fs::create_dir_all(&nested).unwrap();
        fs::write(root.join("top.bin"), b"secret-top").unwrap();
        fs::write(nested.join("deep.bin"), b"secret-deep").unwrap();
        assert!(nested.join("deep.bin").exists());
        root
    };

    assert!(!dir_path.exists());
}

#[test]
fn sweep_stale_temp_dirs_removes_orphans_and_preserves_active_and_unrelated() {
    let sandbox = TestSandbox::new("sweep");

    // Orphaned directories from dead/foreign PIDs
    let orphan1 = sandbox.path().join(format!("{TEMP_DIR_PREFIX}99999991"));
    let orphan2 = sandbox.path().join(format!("{TEMP_DIR_PREFIX}99999992"));
    fs::create_dir_all(orphan1.join("sub")).unwrap();
    fs::write(orphan1.join("sub").join("leak.bin"), b"orphan-secret").unwrap();
    fs::create_dir_all(&orphan2).unwrap();
    fs::write(orphan2.join("stale.tmp"), b"stale-data").unwrap();

    // Unrelated directory that must never be touched
    let unrelated = sandbox.path().join("other-app-dir");
    fs::create_dir_all(&unrelated).unwrap();
    fs::write(unrelated.join("keep.txt"), b"keep").unwrap();

    // Active temp dir owned by the current process (must not be swept)
    let active_dir = SecureTempDir::new_in(sandbox.path()).unwrap();
    let active_file = active_dir.path().join("in-use.bin");
    fs::write(&active_file, b"live-work").unwrap();

    // Fresh orphans should not be swept when max_age_secs is large
    assert_eq!(sweep_stale_temp_dirs(sandbox.path(), 3600), 0);
    assert!(orphan1.exists());
    assert!(orphan2.exists());

    // Sweeping with max_age_secs = 0 removes both orphaned dirs, preserving active & unrelated
    assert_eq!(sweep_stale_temp_dirs(sandbox.path(), 0), 2);
    assert!(!orphan1.exists());
    assert!(!orphan2.exists());
    assert!(unrelated.join("keep.txt").exists());
    assert!(active_file.exists());
}

#[test]
fn read_regular_file_to_string_bounded_enforces_cap_and_rejects_links_and_dirs() {
    let sandbox = TestSandbox::new("bounded_read");
    let ok_file = sandbox.path().join("manifest.sha256");
    fs::write(&ok_file, "abcd  hello.txt\n").unwrap();

    let text = read_regular_file_to_string_bounded(&ok_file, 64).unwrap();
    assert_eq!(text, "abcd  hello.txt\n");

    // Exceeding hard byte cap must return LimitExceeded.
    let err = read_regular_file_to_string_bounded(&ok_file, 4).unwrap_err();
    assert!(
        matches!(err, SealBoxError::LimitExceeded(_)),
        "expected LimitExceeded, got: {err:?}"
    );

    // Missing file must return NotFound.
    let missing = sandbox.path().join("nope.sha256");
    assert!(matches!(
        read_regular_file_to_string_bounded(&missing, 64),
        Err(SealBoxError::NotFound(_))
    ));

    // Directory must return UnsafePath.
    let sub = sandbox.path().join("sub_dir");
    fs::create_dir(&sub).unwrap();
    assert!(matches!(
        read_regular_file_to_string_bounded(&sub, 64),
        Err(SealBoxError::UnsafePath(_))
    ));

    // Symlink / Windows junction must return UnsafePath.
    let link_dir = sandbox.path().join("link_dir");
    assert!(create_test_dir_link(&link_dir, &sub));
    assert!(matches!(
        read_regular_file_to_string_bounded(&link_dir, 64),
        Err(SealBoxError::UnsafePath(_))
    ));

    #[cfg(unix)]
    {
        let link_file = sandbox.path().join("link_file");
        std::os::unix::fs::symlink(&ok_file, &link_file).unwrap();
        assert!(matches!(
            read_regular_file_to_string_bounded(&link_file, 64),
            Err(SealBoxError::UnsafePath(_))
        ));
    }
}

#[cfg(unix)]
#[test]
fn unix_fifo_is_rejected_immediately_without_blocking() {
    let sandbox = TestSandbox::new("unix_fifo");
    let fifo = sandbox.path().join("trap.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed");

    assert!(matches!(
        open_regular_file_read_no_follow(&fifo),
        Err(SealBoxError::UnsafePath(_))
    ));
    assert!(matches!(
        read_regular_file_to_string_bounded(&fifo, 1024),
        Err(SealBoxError::UnsafePath(_))
    ));
    assert!(matches!(
        enforce_regular_file_mode_0600_if_present(&fifo),
        Err(SealBoxError::UnsafePath(_))
    ));
    assert!(!clear_readonly_file_no_follow(&fifo).unwrap());
    assert!(open_regular_file_read_nonblock(&fifo).is_err());
}
