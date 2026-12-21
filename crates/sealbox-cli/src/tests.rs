use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use clap::Parser;
use sealbox_core::{
    SealBoxError,
    archive::{ConflictPolicy, is_multi_volume_archive},
    bench::{
        DEFAULT_BENCH_THREADS, DEFAULT_MEASURED_ROUNDS, DEFAULT_PROBE_CANDIDATES,
        DEFAULT_SAMPLE_BYTES, DEFAULT_WARMUP_ROUNDS,
    },
    encoding::recover_mojibake_sample_bytes,
    hash::HashAlgorithm,
    password::SecretPassword,
    recovery::RuleTransform,
    recursive::DEFAULT_MAX_RECURSIVE_DEPTH,
    task::ShellDialect,
    vault_import::VaultImportFormat,
};

use crate::cli::{Cli, Commands, OverwriteMode, VaultAction, VaultImportFormatArg};
use crate::helpers::{
    infer_hash_algo_from_manifest_path, move_dir_contents, move_dir_contents_with_policy,
    parse_codepage, parse_hash_algorithms, parse_recovery_rules, parse_rename_spec,
    parse_shell_dialect, parse_zip_encryption,
};
use crate::inspect::resolve_bench_sample_bytes;
use crate::vault::{
    ENV_MASTER_PASSWORD, ENV_PASSWORD, ensure_existing_vault_path, read_required_secret_from_env,
    read_secret_from_file, read_secret_line_from_reader, resolve_explicit_password,
    resolve_secret_input, resolve_secret_input_with_reader,
};

#[test]
fn parses_all_backwards_compatible_commands() {
    assert!(Cli::try_parse_from(["sealbox", "info"]).is_ok());
    assert!(Cli::try_parse_from(["sealbox", "inspect", "a.7z", "-p", "pw"]).is_ok());
    assert!(Cli::try_parse_from(["sealbox", "list", "a.7z", "--limit", "10"]).is_ok());
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "extract",
            "a.7z",
            "-o",
            "out",
            "--vault",
            "v.sbvault",
            "--master-password",
            "mp",
            "-t",
            "4"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "compress",
            "out.7z",
            "file1.txt",
            "dir1",
            "-f",
            "7z",
            "-m",
            "zstd",
            "-l",
            "3",
            "--encrypt-headers",
            "false",
            "--solid",
            "true",
            "-t",
            "2"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "vault",
            "--path",
            "v.sbvault",
            "--master-password",
            "mp",
            "add",
            "lbl",
            "sec",
            "--priority",
            "5",
            "--tag",
            "work"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "vault",
            "--path",
            "v.sbvault",
            "--master-password",
            "mp",
            "list"
        ])
        .is_ok()
    );
}

#[test]
fn parses_all_stage_2a_and_2b_commands_and_flags() {
    // list with codepage + detect-codepage
    let cli = Cli::try_parse_from([
        "sealbox",
        "list",
        "legacy.zip",
        "--codepage",
        "shift-jis",
        "--detect-codepage",
    ])
    .unwrap();
    match cli.command {
        Commands::List(args) => {
            assert_eq!(args.codepage, "shift-jis");
            assert!(args.detect_codepage);
        }
        _ => panic!("expected List"),
    }

    // test
    assert!(Cli::try_parse_from(["sealbox", "test", "a.7z", "-t", "2"]).is_ok());

    // extract with smart + keyfile + max-bytes
    let cli = Cli::try_parse_from([
        "sealbox",
        "extract",
        "a.7z",
        "-o",
        "out",
        "--smart",
        "--keyfile",
        "k.key",
        "--max-bytes",
        "1048576",
    ])
    .unwrap();
    match cli.command {
        Commands::Extract(args) => {
            assert!(args.smart);
            assert_eq!(args.keyfile.as_deref(), Some(Path::new("k.key")));
            assert_eq!(args.max_bytes, Some(1_048_576));
        }
        _ => panic!("expected Extract"),
    }

    // compress with all new options
    let cli = Cli::try_parse_from([
        "sealbox",
        "compress",
        "out.zip",
        "src",
        "--volume-size",
        "65536",
        "--dict-size",
        "1048576",
        "--word-size",
        "64",
        "--zip-encryption",
        "AES256",
        "--comment",
        "hello",
        "--high-speed",
        "--exclude-junk",
        "false",
        "--respect-gitignore",
        "--exclude",
        "*.tmp",
        "--exclude",
        "target/",
        "--keyfile",
        "2fa.key",
        "--preset",
        "fast-zstd",
    ])
    .unwrap();
    match cli.command {
        Commands::Compress(args) => {
            assert_eq!(args.volume_size, Some(65_536));
            assert_eq!(args.dict_size, Some(1_048_576));
            assert_eq!(args.word_size, Some(64));
            assert_eq!(args.zip_encryption.as_deref(), Some("AES256"));
            assert_eq!(args.comment.as_deref(), Some("hello"));
            assert!(args.high_speed);
            assert_eq!(args.exclude_junk, Some(false));
            assert!(args.respect_gitignore);
            assert_eq!(args.exclude, vec!["*.tmp", "target/"]);
            assert_eq!(args.keyfile.as_deref(), Some(Path::new("2fa.key")));
            assert_eq!(args.preset.as_deref(), Some("fast-zstd"));
        }
        _ => panic!("expected Compress"),
    }

    // compress compatibility with exported --exclude-os-junk bare flag
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "compress",
            "out.7z",
            "src",
            "--exclude-os-junk",
            "--high-speed"
        ])
        .is_ok()
    );

    // compress with --sfx
    assert!(
        Cli::try_parse_from(["sealbox", "compress", "out.exe", "src", "--sfx", "console"])
            .is_ok()
    );

    // update
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "update",
            "a.7z",
            "--add",
            "new.txt",
            "--delete-index",
            "1",
            "--rename",
            "0=docs/readme.md",
            "--output",
            "b.7z",
            "--password",
            "secret"
        ])
        .is_ok()
    );

    // convert
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "convert",
            "a.zip",
            "b.zip",
            "--output-dir",
            "converted",
            "--format",
            "7z",
            "--delete-originals"
        ])
        .is_ok()
    );

    // hash compute, manifest, and verify
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "hash",
            "a.bin",
            "b.bin",
            "--algo",
            "blake3",
            "--manifest",
            "sums.b3sum"
        ])
        .is_ok()
    );
    assert!(Cli::try_parse_from(["sealbox", "hash", "--verify", "sums.sha256"]).is_ok());

    // par2 create/verify/repair
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "par2",
            "create",
            "data.bin",
            "--redundancy",
            "15",
            "--slice-size",
            "4096"
        ])
        .is_ok()
    );
    assert!(Cli::try_parse_from(["sealbox", "par2", "verify", "data.bin.par2"]).is_ok());
    assert!(Cli::try_parse_from(["sealbox", "par2", "repair", "data.bin.par2"]).is_ok());
    // redundancy out of 1..=50 must be rejected
    assert!(
        Cli::try_parse_from(["sealbox", "par2", "create", "data.bin", "--redundancy", "51"])
            .is_err()
    );
    assert!(
        Cli::try_parse_from(["sealbox", "par2", "create", "data.bin", "--redundancy", "0"])
            .is_err()
    );

    // repair & diagnose-7z
    assert!(
        Cli::try_parse_from(["sealbox", "repair", "broken.zip", "--output", "fixed.zip"])
            .is_ok()
    );
    assert!(Cli::try_parse_from(["sealbox", "diagnose-7z", "broken.7z"]).is_ok());

    // recover: mask, wordlist + bare --rules, wordlist + explicit --rules=...
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "recover",
            "locked.7z",
            "--mask",
            "?d?d?d?d",
            "--checkpoint",
            "cp.json",
            "--threads",
            "4"
        ])
        .is_ok()
    );
    let rec_bare_rules = Cli::try_parse_from([
        "sealbox",
        "recover",
        "--wordlist",
        "dict.txt",
        "--rules",
        "locked.7z",
    ])
    .unwrap();
    match rec_bare_rules.command {
        Commands::Recover(args) => {
            assert_eq!(args.archive, "locked.7z");
            assert_eq!(args.rules.as_deref(), Some("all"));
        }
        _ => panic!("expected Recover"),
    }
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "recover",
            "locked.7z",
            "--wordlist",
            "dict.txt",
            "--rules=asis,cap,leet",
            "--quiet"
        ])
        .is_ok()
    );

    // preview
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "preview",
            "a.zip",
            "--index",
            "2",
            "--hex",
            "--codepage",
            "gbk",
            "--max-bytes",
            "4096"
        ])
        .is_ok()
    );

    // vault delete, sync, and keygen (without --path/--master-password!)
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "vault",
            "--path",
            "v.sbvault",
            "--master-password",
            "mp",
            "delete",
            "--id",
            "42"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "vault",
            "--path",
            "v.sbvault",
            "--master-password",
            "mp",
            "sync",
            "--remote-dir",
            "cloud"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "vault",
            "keygen",
            "--output",
            "my.key",
            "--bytes",
            "512"
        ])
        .is_ok()
    );

    // presets list & export-script
    assert!(Cli::try_parse_from(["sealbox", "presets"]).is_ok());
    assert!(Cli::try_parse_from(["sealbox", "presets", "list"]).is_ok());
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "presets",
            "export-script",
            "--preset",
            "fast-zstd",
            "--shell",
            "bash",
            "--output",
            "out.7z",
            "src"
        ])
        .is_ok()
    );
}

#[test]
fn helpers_validate_inputs_and_block_zip_slip() {
    // Rename spec validation + Zip-Slip rejection
    assert_eq!(
        parse_rename_spec("3=docs/readme.md").unwrap(),
        (3, "docs/readme.md".to_string())
    );
    assert!(parse_rename_spec("0=../escape.txt").is_err());
    assert!(parse_rename_spec("0=/etc/passwd").is_err());
    assert!(parse_rename_spec("badformat").is_err());

    // Codepage parsing
    for cp in [
        "auto",
        "utf8",
        "gbk",
        "big5",
        "shift-jis",
        "euc-kr",
        "cp866",
        "win1251",
        "win1252",
    ] {
        assert!(parse_codepage(cp).is_ok(), "failed for {cp}");
    }
    assert!(parse_codepage("invalid-cp").is_err());

    // ZIP encryption normalization
    assert_eq!(parse_zip_encryption("aes256").unwrap(), "AES256");
    assert_eq!(parse_zip_encryption("ZipCrypto").unwrap(), "ZipCrypto");
    assert!(parse_zip_encryption("ROT13").is_err());

    // Hash algorithm parsing & manifest extension inference
    assert_eq!(parse_hash_algorithms("all").unwrap().len(), 9);
    assert_eq!(
        parse_hash_algorithms("blake3").unwrap(),
        vec![HashAlgorithm::Blake3]
    );
    assert_eq!(
        infer_hash_algo_from_manifest_path(Path::new("release.b3sum")),
        HashAlgorithm::Blake3
    );
    assert_eq!(
        infer_hash_algo_from_manifest_path(Path::new("release.md5")),
        HashAlgorithm::Md5
    );

    // Recovery rules parsing
    assert_eq!(parse_recovery_rules(None).unwrap(), vec![RuleTransform::AsIs]);
    assert_eq!(parse_recovery_rules(Some("all")).unwrap().len(), 6);
    assert_eq!(
        parse_recovery_rules(Some("asis,cap,leet")).unwrap(),
        vec![
            RuleTransform::AsIs,
            RuleTransform::Capitalize,
            RuleTransform::LeetSpeak
        ]
    );
    assert!(parse_recovery_rules(Some("unknown")).is_err());

    // Shell dialect parsing
    assert_eq!(
        parse_shell_dialect("powershell").unwrap(),
        ShellDialect::PowerShell
    );
    assert_eq!(parse_shell_dialect("bash").unwrap(), ShellDialect::PosixSh);
    assert!(parse_shell_dialect("fish").is_err());
}

#[test]
fn detect_codepage_byte_recovery_preserves_utf8_and_recovers_mojibake() {
    // Real UTF-8 CJK stays UTF-8 bytes
    let utf8_name = "测试文档.txt";
    assert_eq!(recover_mojibake_sample_bytes(utf8_name), utf8_name.as_bytes());

    // Latin-1 mojibake of GBK bytes recovers exact raw bytes
    let gbk_raw: Vec<u8> = vec![0xB2, 0xE2, 0xCA, 0xD4, b'.', b't', b'x', b't'];
    let mojibake: String = gbk_raw.iter().map(|&b| b as char).collect();
    assert_eq!(recover_mojibake_sample_bytes(&mojibake), gbk_raw);

    // CP437 mojibake of [0xB2, 0xE2, 0xCA, 0xD4] + ".txt" recovers exact raw bytes
    let cp437_mojibake = "\u{2593}\u{0393}\u{2569}\u{2558}.txt";
    assert_eq!(recover_mojibake_sample_bytes(cp437_mojibake), gbk_raw);
}

#[test]
fn extract_overwrite_flag_parses_and_maps_to_conflict_policy() {
    // Default value is `overwrite` -> ConflictPolicy::Overwrite
    let default_cli = Cli::try_parse_from(["sealbox", "extract", "a.7z", "-o", "out"]).unwrap();
    match default_cli.command {
        Commands::Extract(args) => {
            assert_eq!(args.overwrite, OverwriteMode::Overwrite);
            assert_eq!(ConflictPolicy::from(args.overwrite), ConflictPolicy::Overwrite);
        }
        _ => panic!("expected Extract"),
    }

    // Explicit modes map cleanly to ConflictPolicy
    for (flag, expected_mode, expected_policy) in [
        ("overwrite", OverwriteMode::Overwrite, ConflictPolicy::Overwrite),
        ("skip", OverwriteMode::Skip, ConflictPolicy::Skip),
        ("rename", OverwriteMode::Rename, ConflictPolicy::AutoRename),
        (
            "overwrite-older",
            OverwriteMode::OverwriteOlder,
            ConflictPolicy::OverwriteOlder,
        ),
    ] {
        let cli = Cli::try_parse_from([
            "sealbox",
            "extract",
            "a.7z",
            "-o",
            "out",
            "--overwrite",
            flag,
        ])
        .unwrap();
        match cli.command {
            Commands::Extract(args) => {
                assert_eq!(args.overwrite, expected_mode);
                assert_eq!(ConflictPolicy::from(args.overwrite), expected_policy);
            }
            _ => panic!("expected Extract"),
        }
    }

    // Invalid value must be rejected by clap
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "extract",
            "a.7z",
            "-o",
            "out",
            "--overwrite",
            "invalid",
        ])
        .is_err()
    );
}

static ENV_TEST_LOCK: Mutex<()> = Mutex::new(());

struct EnvVarGuard {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl EnvVarGuard {
    fn set(key: &'static str, val: &str) -> Self {
        let prev = std::env::var_os(key);
        // SAFETY: Serialized by `ENV_TEST_LOCK` so no concurrent test mutates process env.
        unsafe {
            std::env::set_var(key, val);
        }
        Self { key, prev }
    }

    fn remove(key: &'static str) -> Self {
        let prev = std::env::var_os(key);
        // SAFETY: Serialized by `ENV_TEST_LOCK` so no concurrent test mutates process env.
        unsafe {
            std::env::remove_var(key);
        }
        Self { key, prev }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        // SAFETY: Serialized by `ENV_TEST_LOCK` so no concurrent test mutates process env.
        unsafe {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }
}

#[test]
fn password_env_var_and_stdin_channels_work_and_respect_precedence() {
    let _lock = ENV_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // 1. SEALBOX_PASSWORD fallback when neither CLI flag nor stdin flag is set
    {
        let _env_guard = EnvVarGuard::set(ENV_PASSWORD, "EnvPass!2026");
        let resolved = resolve_explicit_password(None, false, None).unwrap();
        assert_eq!(
            resolved.as_ref().map(SecretPassword::expose),
            Some("EnvPass!2026")
        );

        // Explicit CLI flag overrides SEALBOX_PASSWORD
        let cli_override =
            resolve_explicit_password(Some("CliPass!999".into()), false, None).unwrap();
        assert_eq!(
            cli_override.as_ref().map(SecretPassword::expose),
            Some("CliPass!999")
        );

        // --password-stdin overrides SEALBOX_PASSWORD and strips CRLF
        let stdin_override = resolve_secret_input_with_reader(
            None,
            true,
            ENV_PASSWORD,
            "password",
            io::Cursor::new(b"StdinSecret!777\r\nsecond-line-ignored\n"),
        )
        .unwrap();
        assert_eq!(
            stdin_override.as_ref().map(SecretPassword::expose),
            Some("StdinSecret!777")
        );
    }

    // 2. Empty or unset SEALBOX_PASSWORD resolves to None
    {
        let _empty_guard = EnvVarGuard::set(ENV_PASSWORD, "");
        assert!(resolve_explicit_password(None, false, None).unwrap().is_none());
    }
    {
        let _unset_guard = EnvVarGuard::remove(ENV_PASSWORD);
        assert!(resolve_explicit_password(None, false, None).unwrap().is_none());
    }

    // 3. SEALBOX_MASTER_PASSWORD resolution
    {
        let _master_guard = EnvVarGuard::set(ENV_MASTER_PASSWORD, "MasterEnv!42");
        let master =
            resolve_secret_input(None, false, ENV_MASTER_PASSWORD, "master password").unwrap();
        assert_eq!(
            master.as_ref().map(SecretPassword::expose),
            Some("MasterEnv!42")
        );
    }

    // 4. Stdin line reader handles LF, CRLF, EOF without newline, spaces, and rejects empty/EOF
    assert_eq!(
        read_secret_line_from_reader(io::Cursor::new(b"pw-lf\n"), "password")
            .unwrap()
            .expose(),
        "pw-lf"
    );
    assert_eq!(
        read_secret_line_from_reader(io::Cursor::new(b"pw with space\r\n"), "password")
            .unwrap()
            .expose(),
        "pw with space"
    );
    assert_eq!(
        read_secret_line_from_reader(io::Cursor::new(b"no-newline"), "password")
            .unwrap()
            .expose(),
        "no-newline"
    );
    assert!(read_secret_line_from_reader(io::Cursor::new(b""), "password").is_err());
    assert!(read_secret_line_from_reader(io::Cursor::new(b"\r\n"), "password").is_err());

    // 5. CLI flag parsing for --password-stdin and --master-password-stdin + conflict guards
    assert!(Cli::try_parse_from(["sealbox", "inspect", "a.7z", "--password-stdin"]).is_ok());
    assert!(Cli::try_parse_from(["sealbox", "list", "a.7z", "--password-stdin"]).is_ok());
    assert!(Cli::try_parse_from(["sealbox", "test", "a.7z", "--password-stdin"]).is_ok());
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "test",
            "a.7z",
            "--vault",
            "v.sbvault",
            "--master-password-stdin"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from(["sealbox", "extract", "a.7z", "-o", "out", "--password-stdin"])
            .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "extract",
            "a.7z",
            "-o",
            "out",
            "--vault",
            "v.sbvault",
            "--master-password-stdin"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from(["sealbox", "compress", "out.7z", "src", "--password-stdin"])
            .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "update",
            "a.7z",
            "--add",
            "x.txt",
            "--password-stdin"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from(["sealbox", "preview", "a.7z", "-i", "0", "--password-stdin"])
            .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "vault",
            "--path",
            "v.sbvault",
            "--master-password-stdin",
            "list"
        ])
        .is_ok()
    );

    // Mutually exclusive flag combinations must be rejected
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "extract",
            "a.7z",
            "-o",
            "out",
            "--password",
            "pw",
            "--password-stdin"
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "extract",
            "a.7z",
            "-o",
            "out",
            "--password-stdin",
            "--master-password-stdin"
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "vault",
            "--path",
            "v.sbvault",
            "--master-password",
            "mp",
            "--master-password-stdin",
            "list"
        ])
        .is_err()
    );
}

struct TestTempDir {
    path: PathBuf,
    links: Vec<PathBuf>,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sealbox-cli-test-{}-{label}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test temp dir");
        Self {
            path,
            links: Vec::new(),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn track_link(&mut self, link: PathBuf) {
        self.links.push(link);
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        for link in self.links.drain(..).rev() {
            let _ = fs::remove_file(&link).or_else(|_| fs::remove_dir(&link));
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_test_dir_link(link_path: &Path, target_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target_dir, link_path).is_ok()
    }
    #[cfg(windows)]
    {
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
            .is_ok_and(|out| out.status.success())
    }
}

#[test]
fn move_dir_contents_rejects_symlinks_and_junctions_without_traversing_outside() {
    let mut sandbox = TestTempDir::new("move_symlink");
    let outside = sandbox.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let precious = outside.join("precious.txt");
    fs::write(&precious, b"DO-NOT-TOUCH").unwrap();

    // 1. Pre-existing destination symlink / NTFS junction trap (`dst/sub -> outside`)
    let src1 = sandbox.path().join("src1");
    let dst1 = sandbox.path().join("dst1");
    fs::create_dir_all(src1.join("sub")).unwrap();
    fs::write(src1.join("sub").join("escape.txt"), b"pwned").unwrap();
    fs::create_dir_all(&dst1).unwrap();

    let dst_trap = dst1.join("sub");
    assert!(
        create_test_dir_link(&dst_trap, &outside),
        "failed to create destination symlink/junction for test"
    );
    sandbox.track_link(dst_trap);

    let err = move_dir_contents(&src1, &dst1).expect_err("must reject dst symlink/junction");
    assert!(
        matches!(err, SealBoxError::UnsafePath(_)),
        "expected UnsafePath, got {err:?}"
    );
    assert!(
        !outside.join("escape.txt").exists(),
        "escape.txt must never be written into outside directory"
    );
    assert_eq!(fs::read(&precious).unwrap(), b"DO-NOT-TOUCH");

    // 2. Source entry is a symlink / NTFS junction (`src2/linked -> outside`)
    let src2 = sandbox.path().join("src2");
    let dst2 = sandbox.path().join("dst2");
    fs::create_dir_all(&src2).unwrap();
    fs::create_dir_all(&dst2).unwrap();
    let src_trap = src2.join("linked");
    assert!(
        create_test_dir_link(&src_trap, &outside),
        "failed to create source symlink/junction for test"
    );
    sandbox.track_link(src_trap);

    let err = move_dir_contents(&src2, &dst2).expect_err("must reject src symlink/junction");
    assert!(
        matches!(err, SealBoxError::UnsafePath(_)),
        "expected UnsafePath, got {err:?}"
    );
    assert_eq!(fs::read(&precious).unwrap(), b"DO-NOT-TOUCH");

    // 3. Destination root directory itself is a symlink / junction
    let src3 = sandbox.path().join("src3");
    fs::create_dir_all(&src3).unwrap();
    fs::write(src3.join("hello.txt"), b"hello").unwrap();
    let dst_root_trap = sandbox.path().join("dst_root_link");
    assert!(
        create_test_dir_link(&dst_root_trap, &outside),
        "failed to create dst root symlink/junction for test"
    );
    sandbox.track_link(dst_root_trap.clone());

    let err =
        move_dir_contents(&src3, &dst_root_trap).expect_err("must reject symlinked dst_dir");
    assert!(
        matches!(err, SealBoxError::UnsafePath(_)),
        "expected UnsafePath, got {err:?}"
    );
    assert!(!outside.join("hello.txt").exists());

    // 4. Clean normal directory move + merge + Skip / AutoRename policies
    let src_clean = sandbox.path().join("src_clean");
    let dst_clean = sandbox.path().join("dst_clean");
    fs::create_dir_all(src_clean.join("nested")).unwrap();
    fs::create_dir_all(dst_clean.join("nested")).unwrap();
    fs::write(src_clean.join("nested").join("new.txt"), b"new").unwrap();
    fs::write(src_clean.join("conflict.txt"), b"incoming").unwrap();
    fs::write(dst_clean.join("conflict.txt"), b"existing").unwrap();

    move_dir_contents_with_policy(&src_clean, &dst_clean, ConflictPolicy::Skip).unwrap();
    assert_eq!(fs::read(dst_clean.join("conflict.txt")).unwrap(), b"existing");
    assert_eq!(
        fs::read(dst_clean.join("nested").join("new.txt")).unwrap(),
        b"new"
    );

    let src_rename = sandbox.path().join("src_rename");
    fs::create_dir_all(&src_rename).unwrap();
    fs::write(src_rename.join("conflict.txt"), b"renamed-copy").unwrap();
    move_dir_contents_with_policy(&src_rename, &dst_clean, ConflictPolicy::AutoRename).unwrap();
    assert_eq!(fs::read(dst_clean.join("conflict.txt")).unwrap(), b"existing");
    assert_eq!(
        fs::read(dst_clean.join("conflict_1.txt")).unwrap(),
        b"renamed-copy"
    );
}

#[test]
fn multi_volume_archive_detection_blocks_delete_source_orphaning() {
    for multi in [
        "backup.7z.001",
        "backup.zip.002",
        "split.001",
        "movie.part1.rar",
        "movie.part01.rar",
        "movie.PART001.RAR",
        "photos.part2.7z",
        "bundle.z01",
        "bundle.Z02",
        "legacy.r00",
    ] {
        assert!(
            is_multi_volume_archive(Path::new(multi)),
            "expected '{multi}' to be recognized as multi-volume"
        );
    }

    for single in [
        "archive.7z",
        "archive.zip",
        "archive.tar.gz",
        "archive.tar.zst",
        "archive.rar",
        "backup.part.rar",
        "notes.2026.7z",
    ] {
        assert!(
            !is_multi_volume_archive(Path::new(single)),
            "did not expect '{single}' to be flagged as multi-volume"
        );
    }

    // Disk companion detection: `pack.zip` next to `pack.z01`
    let sandbox = TestTempDir::new("multivol_disk");
    let zip_path = sandbox.path().join("pack.zip");
    let z01_path = sandbox.path().join("pack.z01");
    fs::write(&zip_path, b"zip").unwrap();
    assert!(!is_multi_volume_archive(&zip_path));
    fs::write(&z01_path, b"z01").unwrap();
    assert!(is_multi_volume_archive(&zip_path));
}

#[test]
fn cli_parses_code_page_filter_junk_nested_and_batch_extract() {
    let insp = Cli::try_parse_from(["sealbox", "inspect", "legacy.zip", "--code-page", "gbk"])
        .unwrap();
    match insp.command {
        Commands::Inspect(args) => assert_eq!(args.code_page.as_deref(), Some("gbk")),
        _ => panic!("expected Inspect"),
    }

    let lst = Cli::try_parse_from(["sealbox", "list", "legacy.zip", "--code-page", "932"])
        .unwrap();
    match lst.command {
        Commands::List(args) => assert_eq!(args.codepage, "932"),
        _ => panic!("expected List"),
    }

    let ext = Cli::try_parse_from([
        "sealbox",
        "extract",
        "pkg.tar.zst",
        "-o",
        "out",
        "--code-page",
        "shift-jis",
        "--filter-junk",
        "--nested",
        "--overwrite",
        "overwrite-older",
    ])
    .unwrap();
    match ext.command {
        Commands::Extract(args) => {
            assert_eq!(args.code_page.as_deref(), Some("shift-jis"));
            assert!(args.filter_junk);
            assert!(args.nested);
            assert_eq!(args.overwrite, OverwriteMode::OverwriteOlder);
        }
        _ => panic!("expected Extract"),
    }

    let batch = Cli::try_parse_from([
        "sealbox",
        "batch-extract",
        "a.7z.001",
        "a.7z.002",
        "b.tar.zst",
        "--output",
        "out_batch",
        "--smart",
        "--nested",
        "--filter-junk",
        "--conflict",
        "overwrite-older",
        "--threads",
        "4",
    ])
    .unwrap();
    match batch.command {
        Commands::BatchExtract(args) => {
            assert_eq!(args.archives.len(), 3);
            assert_eq!(args.output, PathBuf::from("out_batch"));
            assert!(args.smart);
            assert!(args.nested);
            assert!(args.filter_junk);
            assert_eq!(args.conflict, OverwriteMode::OverwriteOlder);
            assert_eq!(args.threads, 4);
        }
        _ => panic!("expected BatchExtract"),
    }
}

#[test]
fn cli_parses_diff_grep_and_reproducible_compress_flags() {
    // 1. `sealbox diff` with all flags
    let diff_cli = Cli::try_parse_from([
        "sealbox",
        "diff",
        "left.7z",
        "right.7z",
        "--left-password",
        "lpw",
        "--right-password",
        "rpw",
        "--ignore-timestamps",
        "--ignore-dirs",
        "--case-insensitive",
        "--text-entry",
        "docs/readme.txt",
        "--extract-changed",
        "changed_out",
        "--json",
    ])
    .unwrap();
    match diff_cli.command {
        Commands::Diff(args) => {
            assert_eq!(args.left, "left.7z");
            assert_eq!(args.right, "right.7z");
            assert_eq!(args.left_password.as_deref(), Some("lpw"));
            assert_eq!(args.right_password.as_deref(), Some("rpw"));
            assert!(args.ignore_timestamps);
            assert!(args.ignore_dirs);
            assert!(args.case_insensitive);
            assert_eq!(args.text_entry.as_deref(), Some("docs/readme.txt"));
            assert_eq!(args.extract_changed, Some(PathBuf::from("changed_out")));
            assert!(args.json);
        }
        _ => panic!("expected Diff"),
    }

    // 2. `sealbox grep` with regex, filters, context, and password-stdin
    let grep_cli = Cli::try_parse_from([
        "sealbox",
        "grep",
        "ERR-\\d+",
        "logs.7z",
        "--regex",
        "-i",
        "--include",
        "*.log",
        "--exclude",
        "vendor/**",
        "--max-matches",
        "250",
        "--context",
        "2",
        "--password-stdin",
        "--json",
    ])
    .unwrap();
    match grep_cli.command {
        Commands::Grep(args) => {
            assert_eq!(args.pattern, "ERR-\\d+");
            assert_eq!(args.archive, "logs.7z");
            assert!(args.regex);
            assert!(!args.glob);
            assert!(args.ignore_case);
            assert_eq!(args.include, vec!["*.log"]);
            assert_eq!(args.exclude, vec!["vendor/**"]);
            assert_eq!(args.max_matches, 250);
            assert_eq!(args.context, 2);
            assert!(args.password.is_none());
            assert!(args.password_stdin);
            assert!(args.json);
        }
        _ => panic!("expected Grep"),
    }

    // `sealbox grep` rejects mutually exclusive `--regex` + `--glob` and `-p` + `--password-stdin`
    assert!(
        Cli::try_parse_from(["sealbox", "grep", "foo", "a.7z", "--regex", "--glob"]).is_err()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "grep",
            "foo",
            "a.7z",
            "-p",
            "pw",
            "--password-stdin"
        ])
        .is_err()
    );

    // 3. `sealbox compress` opt-in deterministic + strip-metadata + fixed-mtime
    let repro_cli = Cli::try_parse_from([
        "sealbox",
        "compress",
        "repro.7z",
        "src",
        "--deterministic",
        "--strip-metadata",
        "--fixed-mtime",
        "1704067200",
    ])
    .unwrap();
    match repro_cli.command {
        Commands::Compress(args) => {
            assert!(args.deterministic);
            assert!(args.strip_metadata);
            assert_eq!(args.fixed_mtime, Some(1_704_067_200));
        }
        _ => panic!("expected Compress"),
    }

    // Default `compress` keeps reproducible flags opt-in (disabled)
    let default_compress =
        Cli::try_parse_from(["sealbox", "compress", "out.7z", "src"]).unwrap();
    match default_compress.command {
        Commands::Compress(args) => {
            assert!(!args.deterministic);
            assert!(!args.strip_metadata);
            assert_eq!(args.fixed_mtime, None);
        }
        _ => panic!("expected Compress"),
    }
}

#[test]
fn cli_parses_vault_rekey_import_extract_recursive_and_bench_flags() {
    // 1. `sealbox vault rekey` input modes + JSON + conflict guards
    let rekey_pw = Cli::try_parse_from([
        "sealbox",
        "vault",
        "--path",
        "v.sbvault",
        "--master-password",
        "old",
        "rekey",
        "--new-master-password",
        "new",
        "--json",
    ])
    .unwrap();
    match rekey_pw.command {
        Commands::Vault(args) => match args.action {
            VaultAction::Rekey {
                new_master_password,
                new_master_password_env,
                new_master_password_file,
                new_master_password_stdin,
                json,
            } => {
                assert_eq!(new_master_password.as_deref(), Some("new"));
                assert!(new_master_password_env.is_none());
                assert!(new_master_password_file.is_none());
                assert!(!new_master_password_stdin);
                assert!(json);
            }
            _ => panic!("expected VaultAction::Rekey"),
        },
        _ => panic!("expected Vault"),
    }

    let rekey_env = Cli::try_parse_from([
        "sealbox",
        "vault",
        "--path",
        "v.sbvault",
        "rekey",
        "--new-master-password-env",
        "CUSTOM_NEW_PW",
    ])
    .unwrap();
    match rekey_env.command {
        Commands::Vault(args) => match args.action {
            VaultAction::Rekey {
                new_master_password_env,
                ..
            } => assert_eq!(new_master_password_env.as_deref(), Some("CUSTOM_NEW_PW")),
            _ => panic!("expected VaultAction::Rekey"),
        },
        _ => panic!("expected Vault"),
    }

    let rekey_file = Cli::try_parse_from([
        "sealbox",
        "vault",
        "--path",
        "v.sbvault",
        "rekey",
        "--new-master-password-file",
        "secret.txt",
    ])
    .unwrap();
    match rekey_file.command {
        Commands::Vault(args) => match args.action {
            VaultAction::Rekey {
                new_master_password_file,
                ..
            } => assert_eq!(
                new_master_password_file.as_deref(),
                Some(Path::new("secret.txt"))
            ),
            _ => panic!("expected VaultAction::Rekey"),
        },
        _ => panic!("expected Vault"),
    }

    assert!(
        Cli::try_parse_from([
            "sealbox",
            "vault",
            "--path",
            "v.sbvault",
            "rekey",
            "--new-master-password-stdin",
        ])
        .is_ok()
    );
    // Mutually exclusive new-master flags rejected
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "vault",
            "--path",
            "v.sbvault",
            "rekey",
            "--new-master-password",
            "a",
            "--new-master-password-env",
            "B",
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "vault",
            "--path",
            "v.sbvault",
            "rekey",
            "--new-master-password-file",
            "a.txt",
            "--new-master-password-stdin",
        ])
        .is_err()
    );

    // 2. `sealbox vault import` formats, tags, json, and invalid format rejection
    let imp_default = Cli::try_parse_from([
        "sealbox",
        "vault",
        "--path",
        "v.sbvault",
        "import",
        "passwords.txt",
    ])
    .unwrap();
    match imp_default.command {
        Commands::Vault(args) => match args.action {
            VaultAction::Import {
                file,
                format,
                tag,
                json,
            } => {
                assert_eq!(file, PathBuf::from("passwords.txt"));
                assert_eq!(format, VaultImportFormatArg::Auto);
                assert_eq!(VaultImportFormat::from(format), VaultImportFormat::Auto);
                assert!(tag.is_none());
                assert!(!json);
            }
            _ => panic!("expected VaultAction::Import"),
        },
        _ => panic!("expected Vault"),
    }

    for (fmt_str, expected_core) in [
        ("auto", VaultImportFormat::Auto),
        ("txt", VaultImportFormat::PlainTextLines),
        ("csv", VaultImportFormat::Csv),
        ("json", VaultImportFormat::Json),
    ] {
        let imp = Cli::try_parse_from([
            "sealbox",
            "vault",
            "--path",
            "v.sbvault",
            "import",
            "list.dat",
            "--format",
            fmt_str,
            "--tag",
            "migrated",
            "--json",
        ])
        .unwrap();
        match imp.command {
            Commands::Vault(args) => match args.action {
                VaultAction::Import {
                    format, tag, json, ..
                } => {
                    assert_eq!(VaultImportFormat::from(format), expected_core);
                    assert_eq!(tag.as_deref(), Some("migrated"));
                    assert!(json);
                }
                _ => panic!("expected VaultAction::Import"),
            },
            _ => panic!("expected Vault"),
        }
    }
    assert!(
        Cli::try_parse_from([
            "sealbox",
            "vault",
            "--path",
            "v.sbvault",
            "import",
            "list.dat",
            "--format",
            "xml",
        ])
        .is_err()
    );

    // 3. `sealbox extract` recursive defaults + full flags + `--smart`/`--no-smart` conflict
    let ext_default = Cli::try_parse_from(["sealbox", "extract", "a.zip", "-o", "out"]).unwrap();
    match ext_default.command {
        Commands::Extract(args) => {
            assert!(!args.recursive);
            assert_eq!(args.max_depth, DEFAULT_MAX_RECURSIVE_DEPTH);
            assert!(!args.delete_intermediate);
            assert!(!args.smart);
            assert!(!args.no_smart);
            assert!(!args.json);
        }
        _ => panic!("expected Extract"),
    }

    let ext_rec = Cli::try_parse_from([
        "sealbox",
        "extract",
        "outer.zip",
        "-o",
        "out",
        "--recursive",
        "--max-depth",
        "5",
        "--delete-intermediate",
        "--no-smart",
        "--conflict",
        "overwrite-older",
        "--filter-junk",
        "--max-bytes",
        "4096",
        "--json",
    ])
    .unwrap();
    match ext_rec.command {
        Commands::Extract(args) => {
            assert!(args.recursive);
            assert_eq!(args.max_depth, 5);
            assert!(args.delete_intermediate);
            assert!(!args.smart);
            assert!(args.no_smart);
            assert_eq!(args.overwrite, OverwriteMode::OverwriteOlder);
            assert!(args.filter_junk);
            assert_eq!(args.max_bytes, Some(4096));
            assert!(args.json);
        }
        _ => panic!("expected Extract"),
    }

    assert!(
        Cli::try_parse_from([
            "sealbox",
            "extract",
            "a.zip",
            "-o",
            "out",
            "--smart",
            "--no-smart",
        ])
        .is_err()
    );

    // 4. `sealbox bench` defaults + explicit flags + sample-mib/sample-kib conflict
    let bench_default = Cli::try_parse_from(["sealbox", "bench"]).unwrap();
    match bench_default.command {
        Commands::Bench(args) => {
            assert_eq!(args.sample_mib, None);
            assert_eq!(args.sample_kib, None);
            assert_eq!(args.rounds, DEFAULT_MEASURED_ROUNDS);
            assert_eq!(args.warmup, DEFAULT_WARMUP_ROUNDS);
            assert_eq!(args.threads, DEFAULT_BENCH_THREADS);
            assert_eq!(args.probe_candidates, DEFAULT_PROBE_CANDIDATES);
            assert!(!args.json);
        }
        _ => panic!("expected Bench"),
    }

    let bench_kib = Cli::try_parse_from([
        "sealbox",
        "bench",
        "--sample-kib",
        "64",
        "--rounds",
        "2",
        "--warmup",
        "1",
        "--threads",
        "4",
        "--probe-candidates",
        "8",
        "--json",
    ])
    .unwrap();
    match bench_kib.command {
        Commands::Bench(args) => {
            assert_eq!(args.sample_mib, None);
            assert_eq!(args.sample_kib, Some(64));
            assert_eq!(args.rounds, 2);
            assert_eq!(args.warmup, 1);
            assert_eq!(args.threads, 4);
            assert_eq!(args.probe_candidates, 8);
            assert!(args.json);
        }
        _ => panic!("expected Bench"),
    }

    assert!(
        Cli::try_parse_from(["sealbox", "bench", "--sample-mib", "4", "--sample-kib", "64"])
            .is_err()
    );
}

#[test]
fn secret_file_env_and_bench_size_helpers_enforce_bounds_and_redaction() {
    let sandbox = TestTempDir::new("rekey_helpers");

    // Secret file reading trims trailing CR/LF and preserves spaces inside password.
    let pw_file = sandbox.path().join("new_master.txt");
    fs::write(&pw_file, "Pass With Space!2026\r\n").unwrap();
    let parsed = read_secret_from_file(&pw_file, "new master password").unwrap();
    assert_eq!(parsed.expose(), "Pass With Space!2026");

    // Empty / CRLF-only files are rejected.
    let empty_file = sandbox.path().join("empty.txt");
    fs::write(&empty_file, "\r\n\n").unwrap();
    assert!(read_secret_from_file(&empty_file, "new master password").is_err());

    // Missing vault path fails cleanly before SqlitePasswordVault::open could create one.
    let missing_vault = sandbox.path().join("nonexistent.sbvault");
    assert!(matches!(
        ensure_existing_vault_path(&missing_vault),
        Err(SealBoxError::NotFound(_))
    ));

    // Named env var resolution + empty/unset error redaction.
    {
        let _lock = ENV_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _set = EnvVarGuard::set("SEALBOX_TEST_REKEY_VAR", "EnvRekeySecret#42");
        let sec =
            read_required_secret_from_env("SEALBOX_TEST_REKEY_VAR", "new master password")
                .unwrap();
        assert_eq!(sec.expose(), "EnvRekeySecret#42");

        let _empty = EnvVarGuard::set("SEALBOX_TEST_REKEY_EMPTY", "");
        assert!(
            read_required_secret_from_env("SEALBOX_TEST_REKEY_EMPTY", "new master password")
                .is_err()
        );

        let _unset = EnvVarGuard::remove("SEALBOX_TEST_REKEY_MISSING");
        assert!(
            read_required_secret_from_env("SEALBOX_TEST_REKEY_MISSING", "new master password")
                .is_err()
        );
    }

    // Bench corpus size helper validates defaults, MiB, KiB, zero, and overflow.
    assert_eq!(
        resolve_bench_sample_bytes(None, None).unwrap(),
        DEFAULT_SAMPLE_BYTES
    );
    assert_eq!(
        resolve_bench_sample_bytes(Some(4), None).unwrap(),
        4 * 1024 * 1024
    );
    assert_eq!(resolve_bench_sample_bytes(None, Some(64)).unwrap(), 65_536);
    assert!(resolve_bench_sample_bytes(Some(0), None).is_err());
    assert!(resolve_bench_sample_bytes(None, Some(0)).is_err());
    assert!(resolve_bench_sample_bytes(Some(u64::MAX), None).is_err());
    assert!(resolve_bench_sample_bytes(None, Some(u64::MAX)).is_err());
    assert!(resolve_bench_sample_bytes(Some(1), Some(64)).is_err());
}
