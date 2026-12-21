use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, BufRead, IsTerminal};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use sealbox_core::{
    Result, SealBoxError, Zeroizing,
    archive::{
        ArchiveEntry, ArchiveFormat, CancelToken, CompressOptions, CompressionMethod,
        ConflictPolicy, ExtractOptions, OpenOptions, UpdateOperation, collect_compress_items,
        is_multi_volume_archive, parse_code_page,
    },
    batch::{BatchExtractOptions, extract_batch},
    bench::{
        BenchConfig, DEFAULT_BENCH_THREADS, DEFAULT_MEASURED_ROUNDS, DEFAULT_PROBE_CANDIDATES,
        DEFAULT_SAMPLE_BYTES, DEFAULT_WARMUP_ROUNDS, format_bench_markdown, run_archive_benchmark,
    },
    classifier::partition_for_high_speed,
    diff::{
        ArchiveDiffOptions, DiffStatus, TextDiffOptions, diff_archive_entry_text, diff_archives,
        extract_changed_entries,
    },
    encoding::{
        CodepageId, rank_encoding_candidates, recover_mojibake_sample_bytes,
        remap_mojibake_entry_name,
    },
    engine::{ArchiveEngine, ArchiveSource},
    filter::{ArchiveFilter, FilterOptions, collect_compress_items_filtered},
    grep::{DEFAULT_MAX_MATCHES, GrepOptions, GrepPattern, grep_archive},
    hash::{
        HashAlgorithm, ManifestVerifyStatus, compute_file_hashes, format_manifest, verify_manifest,
    },
    keyfile::{DEFAULT_KEYFILE_BYTES, derive_2fa_password, generate_keyfile},
    nested::extract_transparent,
    par2::{
        Par2CreateOptions, Par2FileStatus, Par2VolumeScheme, create_par2_set, repair_par2_set,
        verify_par2_set,
    },
    password::{PasswordVault, RankingContext, SecretPassword},
    preview::{PreviewContent, PreviewLimits, preview_archive_entry},
    prober::{
        CandidateSource, ProbeCandidate, append_ephemeral_hints, pick_fastest_probe_entry,
        probe_passwords_parallel,
    },
    recovery::{RecoveryConfig, RecoveryStrategy, RuleTransform, run_password_recovery},
    recursive::{
        DEFAULT_MAX_RECURSIVE_DEPTH, HARD_MAX_RECURSIVE_DEPTH, RecursiveExtractOptions,
        RecursiveLayerStatus, extract_recursive,
    },
    repair::{diagnose_7z_header, repair_zip},
    reproducible::{
        DEFAULT_FIXED_MTIME_UNIX, PrivacyPackOptions, apply_deterministic_compress_options,
        prepare_reproducible_items,
    },
    security::{
        SecureTempDir, ZipBombAssessment, ZipBombPolicy, ZipBombTracker, assess_archive_bomb_risk,
        read_regular_file_to_string_bounded, reject_if_symlink_or_reparse, sanitize_archive_path,
        sanitize_for_terminal,
    },
    sevenzip::SevenZipEngine,
    sfx::{SfxFlavor, create_sfx_archive},
    smart_extract::{SmartExtractMode, SmartExtractPolicy, plan_smart_extract},
    sync::{LocalFolderSyncTransport, sync_vault_with_transport},
    task::{
        CliAuthHint, PresetStore, ShellDialect, TaskSpec, batch_convert_archives,
        export_cli_command_with_auth, format_extension,
    },
    vault::SqlitePasswordVault,
    vault_import::{VaultImportFormat, import_passwords_from_file},
};

#[derive(Parser)]
#[command(
    name = "sealbox",
    version,
    about = "SealBox — High-performance archive manager & encrypted password vault CLI"
)]
struct Cli {
    /// Optional explicit path to 7z.dll / 7z.so / 7z.dylib.
    #[arg(long, global = true)]
    sevenzip_lib: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print engine diagnostics and number of dynamically discovered archive formats.
    Info,
    /// Inspect archive metadata, archive comment (if any), and Zip-Bomb risk assessment.
    Inspect(Box<InspectArgs>),
    /// List entries inside an archive with optional codepage override and detection.
    List(Box<ListArgs>),
    /// Verify archive integrity and password in memory (zero disk writes).
    Test(Box<TestArgs>),
    /// Extract an archive (optionally using Smart Extract, vault probing, 2FA keyfile, or Zip-Bomb guard).
    Extract(Box<ExtractArgs>),
    /// Batch-extract multiple archives with multi-volume deduplication, vault probing, and fault isolation.
    #[command(name = "batch-extract")]
    BatchExtract(Box<BatchExtractArgs>),
    /// Compress files or directories into a new archive (with filters, high-speed mode, presets, 2FA & SFX).
    Compress(Box<CompressArgs>),
    /// Incrementally update an existing archive (add, rename, or delete entries).
    Update(Box<UpdateArgs>),
    /// Batch-convert archives to another format with full post-conversion integrity verification.
    Convert(Box<ConvertArgs>),
    /// Compute file checksums/hashes or generate and verify GNU coreutils checksum manifests.
    Hash(Box<HashArgs>),
    /// Create, verify, or repair PAR2 2.0 Reed-Solomon recovery volume sets.
    Par2 {
        #[command(subcommand)]
        action: Par2Action,
    },
    /// Salvage intact entries from a damaged or truncated ZIP archive into a clean ZIP file.
    Repair(Box<RepairArgs>),
    /// Diagnose a 7z archive's signature header, header CRCs, and truncation bounds.
    #[command(name = "diagnose-7z")]
    Diagnose7z(Box<Diagnose7zArgs>),
    /// Built-in zero-disk parallel password recovery (mask or wordlist + mutation rules).
    Recover(Box<RecoverArgs>),
    /// Preview a single archive entry in RAM (text, hex dump, or image dimensions) with zero disk writes.
    Preview(Box<PreviewArgs>),
    /// Compare two archives by metadata with zero extraction, optionally showing an in-memory unified text diff or extracting only changed entries.
    Diff(Box<DiffArgs>),
    /// Search inside an archive in RAM using literal, glob, or ReDoS-safe regular expression patterns.
    Grep(Box<GrepArgs>),
    /// Run the offline reproducible interleaved archive, password-probe, and streaming-hash benchmark suite.
    Bench(Box<BenchArgs>),
    /// Manage local encrypted password vault entries, master password rotation, batch import, cloud sync, and 2FA keyfiles.
    Vault(Box<VaultArgs>),
    /// List built-in compression presets and export PowerShell / Bash CLI automation scripts.
    Presets {
        #[command(subcommand)]
        action: Option<PresetsAction>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OverwriteMode {
    /// Overwrite existing files at the destination.
    Overwrite,
    /// Skip entries whose destination file already exists.
    Skip,
    /// Automatically rename extracted files when the destination already exists.
    Rename,
    /// Overwrite existing destination files only when the archive entry is newer.
    #[value(name = "overwrite-older")]
    OverwriteOlder,
}

impl From<OverwriteMode> for ConflictPolicy {
    fn from(mode: OverwriteMode) -> Self {
        match mode {
            OverwriteMode::Overwrite => ConflictPolicy::Overwrite,
            OverwriteMode::Skip => ConflictPolicy::Skip,
            OverwriteMode::Rename => ConflictPolicy::AutoRename,
            OverwriteMode::OverwriteOlder => ConflictPolicy::OverwriteOlder,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum VaultImportFormatArg {
    /// Detect format automatically from file extension and content structure.
    Auto,
    /// One password per line (skipping blank lines and `#` comments).
    #[value(name = "txt", alias = "lines", alias = "text")]
    Txt,
    /// RFC-4180 CSV with optional header row (`label`, `password`, `tags`, `priority`).
    Csv,
    /// JSON array or wrapper object (SealBox or legacy 7-Zip-Password-Manager format).
    Json,
}

impl From<VaultImportFormatArg> for VaultImportFormat {
    fn from(arg: VaultImportFormatArg) -> Self {
        match arg {
            VaultImportFormatArg::Auto => VaultImportFormat::Auto,
            VaultImportFormatArg::Txt => VaultImportFormat::PlainTextLines,
            VaultImportFormatArg::Csv => VaultImportFormat::Csv,
            VaultImportFormatArg::Json => VaultImportFormat::Json,
        }
    }
}

#[derive(Args)]
struct InspectArgs {
    archive: String,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    keyfile: Option<PathBuf>,
    /// Legacy filename code page override (e.g. `gbk`, `shift-jis`, `big5`, `utf8`, `936`, `932`).
    #[arg(long = "code-page", alias = "codepage")]
    code_page: Option<String>,
}

#[derive(Args)]
struct ListArgs {
    archive: String,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    keyfile: Option<PathBuf>,
    #[arg(long, default_value_t = 50)]
    limit: usize,
    /// Filename codepage override (auto, utf8, gbk, big5, shift-jis, euc-kr, cp866, win1251, win1252, 936, 932, ...).
    #[arg(long, alias = "code-page", default_value = "auto")]
    codepage: String,
    /// Detect and rank likely filename codepages across archive entries.
    #[arg(long, default_value_t = false)]
    detect_codepage: bool,
}

#[derive(Args)]
struct TestArgs {
    archive: String,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["password", "master_password_stdin"]
    )]
    password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    keyfile: Option<PathBuf>,
    /// Path to encrypted `.sbvault` file for smart password probing.
    #[arg(long)]
    vault: Option<PathBuf>,
    /// Master password for unlocking `--vault` (also reads `SEALBOX_MASTER_PASSWORD` env var).
    #[arg(long)]
    master_password: Option<String>,
    /// Read vault master password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["master_password", "password_stdin"]
    )]
    master_password_stdin: bool,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    threads: u32,
}

#[derive(Args)]
struct ExtractArgs {
    archive: String,
    #[arg(short, long)]
    output: String,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["password", "master_password_stdin"]
    )]
    password_stdin: bool,
    /// Path to encrypted `.sbvault` file for smart password probing.
    #[arg(long)]
    vault: Option<PathBuf>,
    /// Master password for unlocking `--vault` (also reads `SEALBOX_MASTER_PASSWORD` env var).
    #[arg(long)]
    master_password: Option<String>,
    /// Read vault master password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["master_password", "password_stdin"]
    )]
    master_password_stdin: bool,
    /// Worker threads for decompression / probing (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    threads: u32,
    /// Conflict resolution policy when destination files already exist (`overwrite`, `skip`, `rename`, or `overwrite-older`).
    #[arg(long, alias = "conflict", value_enum, default_value = "overwrite")]
    overwrite: OverwriteMode,
    /// Enable Smart Extract (avoids top-level scatter by creating an archive subfolder when needed; default on for `--recursive`).
    #[arg(long, default_value_t = false, conflicts_with = "no_smart")]
    smart: bool,
    /// Disable Smart Extract (extract directly into `--output`; overrides the Smart Extract default in `--recursive` mode).
    #[arg(long, default_value_t = false, conflicts_with = "smart")]
    no_smart: bool,
    /// When `--smart` is enabled, strip a single redundant top-level directory matching the archive stem.
    #[arg(long, default_value_t = false)]
    strip_single_dir: bool,
    /// Skip OS metadata junk entries (`.DS_Store`, `__MACOSX/`, `Thumbs.db`, `desktop.ini`, etc.).
    #[arg(long, default_value_t = false)]
    filter_junk: bool,
    /// Transparently unwrap double-layer `.tar.*` archives (`.tar.gz`, `.tar.zst`, `.tar.xz`, etc.) in one step.
    #[arg(long = "nested", alias = "transparent-nested", default_value_t = false)]
    nested: bool,
    /// Opt-in multi-layer recursive extraction of inner archives (strict extension allowlist, cycle detection, and cross-layer quotas).
    #[arg(long, default_value_t = false)]
    recursive: bool,
    /// Maximum recursion depth beyond the outer archive when `--recursive` is enabled (clamped to 8).
    #[arg(long, default_value_t = DEFAULT_MAX_RECURSIVE_DEPTH)]
    max_depth: u32,
    /// Delete successfully extracted intermediate inner archives when `--recursive` is enabled (never deletes depth-0 outer or multi-volume archives).
    #[arg(long, default_value_t = false)]
    delete_intermediate: bool,
    /// Legacy filename code page override (e.g. `gbk`, `shift-jis`, `big5`, `utf8`, `936`, `932`).
    #[arg(long = "code-page", alias = "codepage")]
    code_page: Option<String>,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    keyfile: Option<PathBuf>,
    /// Maximum total uncompressed bytes allowed (Zip-Bomb guard).
    #[arg(long)]
    max_bytes: Option<u64>,
    /// Delete source archive ONLY after extraction succeeds completely (refused on multi-volume archives).
    #[arg(long, default_value_t = false)]
    delete_source: bool,
    /// Emit machine-readable JSON output (supported for `--recursive` extraction).
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Args)]
struct BatchExtractArgs {
    /// One or more archive paths to extract (multi-volume siblings are automatically deduplicated).
    #[arg(required = true)]
    archives: Vec<PathBuf>,
    /// Base destination directory for extracted files.
    #[arg(short, long)]
    output: PathBuf,
    /// Enable Smart Extract (avoids top-level scatter by creating an archive subfolder when needed).
    #[arg(long, default_value_t = false)]
    smart: bool,
    /// Transparently unwrap double-layer `.tar.*` archives (`.tar.gz`, `.tar.zst`, etc.) in one step.
    #[arg(long = "nested", alias = "transparent-nested", default_value_t = false)]
    nested: bool,
    /// Skip OS metadata junk entries (`.DS_Store`, `__MACOSX/`, `Thumbs.db`, `desktop.ini`, etc.).
    #[arg(long, default_value_t = false)]
    filter_junk: bool,
    /// Conflict resolution policy (`overwrite`, `skip`, `rename`, or `overwrite-older`).
    #[arg(long = "conflict", alias = "overwrite", value_enum, default_value = "overwrite")]
    conflict: OverwriteMode,
    /// Optional shared archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["password", "master_password_stdin"]
    )]
    password_stdin: bool,
    /// Path to encrypted `.sbvault` file for smart per-archive password probing.
    #[arg(long)]
    vault: Option<PathBuf>,
    /// Master password for unlocking `--vault` (also reads `SEALBOX_MASTER_PASSWORD` env var).
    #[arg(long)]
    master_password: Option<String>,
    /// Read vault master password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["master_password", "password_stdin"]
    )]
    master_password_stdin: bool,
    /// Worker threads for decompression / probing (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    threads: u32,
}

#[derive(Args)]
struct CompressArgs {
    /// Destination archive path (e.g. out.7z, out.zip, out.tar, out.exe with `--sfx`).
    output: PathBuf,
    /// Input files or directories to include.
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    /// Target archive format (defaults to preset or output extension, fallback 7z).
    #[arg(short = 'f', long)]
    format: Option<String>,
    /// Codec method (default, store, lzma2, flzma2, zstd, brotli, lz4, lz5, lizard, deflate).
    #[arg(short = 'm', long)]
    method: Option<String>,
    /// Compression level (0..9, or up to 22 for zstd; default 5 or preset value).
    #[arg(short = 'l', long)]
    level: Option<u32>,
    /// Optional password to encrypt the archive (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    password_stdin: bool,
    /// Encrypt archive filenames/headers (7z format, default true or preset value).
    #[arg(long, action = clap::ArgAction::Set)]
    encrypt_headers: Option<bool>,
    /// Enable solid archive mode (7z format, default true or preset value).
    #[arg(long, action = clap::ArgAction::Set)]
    solid: Option<bool>,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    threads: u32,
    /// Split multi-volume size in bytes (e.g. 104857600 for 100 MiB).
    #[arg(long)]
    volume_size: Option<u64>,
    /// Compression dictionary size in bytes (e.g. 16777216 for 16 MiB).
    #[arg(long)]
    dict_size: Option<u64>,
    /// Fast-bytes / word size parameter (e.g. 64).
    #[arg(long)]
    word_size: Option<u32>,
    /// ZIP encryption scheme (`AES256` or `ZipCrypto`).
    #[arg(long)]
    zip_encryption: Option<String>,
    /// Optional UTF-8 archive comment (supported for ZIP).
    #[arg(long)]
    comment: Option<String>,
    /// Enable High-Speed Archiving (automatically stores incompressible media/archives without recompression).
    #[arg(long, default_value_t = false)]
    high_speed: bool,
    /// Exclude OS metadata junk (`.DS_Store`, `Thumbs.db`, `__MACOSX`, `desktop.ini`; default true).
    #[arg(long, action = clap::ArgAction::Set)]
    exclude_junk: Option<bool>,
    /// Compatibility alias flag emitted by CLI script exporter (`--exclude-os-junk`).
    #[arg(long, hide = true, default_value_t = false)]
    exclude_os_junk: bool,
    /// Respect `.gitignore` rules while traversing input directories.
    #[arg(long, default_value_t = false)]
    respect_gitignore: bool,
    /// Exclude VCS metadata directories (`.git`, `.svn`, `.hg`).
    #[arg(long, default_value_t = false)]
    exclude_vcs: bool,
    /// Additional glob patterns to exclude (repeatable, e.g. `--exclude "*.log" --exclude "target/"`).
    #[arg(long = "exclude")]
    exclude: Vec<String>,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    keyfile: Option<PathBuf>,
    /// Create a self-extracting 7z archive (`gui` or `console`).
    #[arg(long)]
    sfx: Option<String>,
    /// Optional explicit path to an SFX stub binary or directory containing `7z.sfx` / `7zCon.sfx`.
    #[arg(long)]
    sfx_stub: Option<PathBuf>,
    /// Apply a built-in compression preset by ID (see `sealbox presets`).
    #[arg(long)]
    preset: Option<String>,
    /// Produce bit-reproducible archives (canonical entry order, fixed mtimes, single-threaded encoding).
    #[arg(long, default_value_t = false)]
    deterministic: bool,
    /// Losslessly strip privacy metadata (EXIF/XMP/IPTC/comments/ancillary chunks) from JPEG and PNG inputs.
    #[arg(long, default_value_t = false)]
    strip_metadata: bool,
    /// Fixed Unix timestamp (seconds since 1970-01-01T00:00:00Z) for deterministic archiving (implies `--deterministic`, overrides `SOURCE_DATE_EPOCH`).
    #[arg(long)]
    fixed_mtime: Option<i64>,
}

#[derive(Args)]
struct UpdateArgs {
    /// Existing archive path to update.
    archive: PathBuf,
    /// Add one or more files or directories to the archive (repeatable).
    #[arg(long = "add")]
    add: Vec<PathBuf>,
    /// Delete entries by 0-based archive index (repeatable).
    #[arg(long = "delete-index")]
    delete_index: Vec<u32>,
    /// Rename an entry using `IDX=NEW_PATH` syntax (repeatable).
    #[arg(long = "rename")]
    rename: Vec<String>,
    /// Optional destination path (defaults to in-place atomic update of `<archive>`).
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Optional password for reading and re-encrypting the archive (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    keyfile: Option<PathBuf>,
    /// Optional compression level override (0..9).
    #[arg(short = 'l', long)]
    level: Option<u32>,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    threads: u32,
}

#[derive(Args)]
struct ConvertArgs {
    /// Input archive files to convert.
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    /// Output directory for converted archives.
    #[arg(short = 'o', long)]
    output_dir: PathBuf,
    /// Target archive format (e.g. 7z, zip, tar).
    #[arg(short = 'f', long)]
    format: String,
    /// Codec method (default, store, lzma2, flzma2, zstd, brotli, lz4, lz5, lizard, deflate).
    #[arg(short = 'm', long, default_value = "default")]
    method: String,
    /// Compression level (0..9, or up to 22 for zstd).
    #[arg(short = 'l', long, default_value_t = 5)]
    level: u32,
    /// Enable solid archive mode (7z format).
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    solid: bool,
    /// Optional password for reading source archives (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    password: Option<String>,
    /// Read source archive password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["password", "output_password_stdin"]
    )]
    password_stdin: bool,
    /// Optional password for encrypting converted output archives.
    #[arg(long)]
    output_password: Option<String>,
    /// Read output archive password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["output_password", "password_stdin"]
    )]
    output_password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password`.
    #[arg(long)]
    keyfile: Option<PathBuf>,
    /// Delete original archives ONLY after converted archives pass full integrity verification.
    #[arg(long, default_value_t = false)]
    delete_originals: bool,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    threads: u32,
}

#[derive(Debug, Args)]
struct HashArgs {
    /// Files to hash (required unless `--verify` is provided).
    files: Vec<PathBuf>,
    /// Algorithm (`crc32`, `crc64`, `md5`, `sha1`, `sha256`, `sha512`, `blake2b256`, `blake2b512`, `blake3`, `all`).
    #[arg(short = 'a', long)]
    algo: Option<String>,
    /// Write a GNU coreutils checksum manifest to `<OUT>` (single algorithm only).
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// Verify files listed in a GNU coreutils checksum manifest `<MANIFEST>`.
    #[arg(long)]
    verify: Option<PathBuf>,
    /// Base directory for resolving relative paths during `--verify` (defaults to manifest directory).
    #[arg(long)]
    base_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RepairArgs {
    /// Path to damaged ZIP archive.
    damaged_zip: PathBuf,
    /// Destination path for the repaired ZIP archive.
    #[arg(short, long)]
    output: PathBuf,
}

#[derive(Debug, Args)]
struct Diagnose7zArgs {
    /// Path to the 7z archive to inspect.
    archive: PathBuf,
}

#[derive(Debug, Args)]
struct RecoverArgs {
    /// Archive to recover password for.
    archive: String,
    /// Mask pattern (e.g. `?d?d?d?d`, `key?l?l`; placeholders: ?l ?u ?d ?s ?a ?1 ??).
    #[arg(long, conflicts_with = "wordlist")]
    mask: Option<String>,
    /// Custom character set for `?1` placeholder in `--mask`.
    #[arg(long)]
    custom_charset: Option<String>,
    /// Wordlist path for streamed dictionary attack.
    #[arg(long, conflicts_with = "mask")]
    wordlist: Option<PathBuf>,
    /// Enable dictionary mutation rules (`--rules` for all, or `--rules=asis,lower,upper,cap,rev,leet`).
    #[arg(
        long,
        conflicts_with = "mask",
        num_args = 0..=1,
        default_missing_value = "all",
        require_equals = true
    )]
    rules: Option<String>,
    /// Optional atomic JSON checkpoint path for pause/resume.
    #[arg(long)]
    checkpoint: Option<PathBuf>,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    threads: usize,
    /// Suppress progress output and redact the recovered password on stdout.
    #[arg(short = 'q', long, default_value_t = false)]
    quiet: bool,
}

#[derive(Args)]
struct PreviewArgs {
    /// Archive path to read from.
    archive: String,
    /// 0-based archive entry index to preview.
    #[arg(short = 'i', long)]
    index: u32,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    keyfile: Option<PathBuf>,
    /// Force hexadecimal dump preview mode.
    #[arg(long, default_value_t = false)]
    hex: bool,
    /// Codepage override for text decoding (auto, utf8, gbk, big5, shift-jis, euc-kr, cp866, win1251, win1252).
    #[arg(long, default_value = "auto")]
    codepage: String,
    /// Maximum bytes to buffer into RAM for this preview.
    #[arg(long)]
    max_bytes: Option<u64>,
}

#[derive(Args)]
struct DiffArgs {
    /// Baseline (left) archive path.
    left: String,
    /// Target (right) archive path.
    right: String,
    /// Optional password for the left archive.
    #[arg(long)]
    left_password: Option<String>,
    /// Optional password for the right archive.
    #[arg(long)]
    right_password: Option<String>,
    /// Ignore modification timestamps when comparing entries.
    #[arg(long, default_value_t = false)]
    ignore_timestamps: bool,
    /// Omit explicit directory entries from comparison.
    #[arg(long = "ignore-dirs", alias = "ignore-directories", default_value_t = false)]
    ignore_dirs: bool,
    /// Match archive paths case-insensitively.
    #[arg(long, default_value_t = false)]
    case_insensitive: bool,
    /// Compute an in-memory bounded unified text diff for a single archive entry path.
    #[arg(long)]
    text_entry: Option<String>,
    /// Extract ONLY `Added` and `Modified` entries from the right archive into `<OUTPUT_DIR>`.
    #[arg(long)]
    extract_changed: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Args)]
struct GrepArgs {
    /// Search pattern (literal substring by default, or use `--regex` / `--glob`).
    pattern: String,
    /// Archive path to search in memory.
    archive: String,
    /// Interpret `<PATTERN>` as a ReDoS-safe regular expression.
    #[arg(long, default_value_t = false, conflicts_with = "glob")]
    regex: bool,
    /// Interpret `<PATTERN>` as a wildcard glob (`*`, `?`, `[a-z]`).
    #[arg(long, default_value_t = false, conflicts_with = "regex")]
    glob: bool,
    /// Case-insensitive matching.
    #[arg(short = 'i', long, default_value_t = false)]
    ignore_case: bool,
    /// Only search archive entries matching these path globs (repeatable).
    #[arg(long = "include")]
    include: Vec<String>,
    /// Skip archive entries matching these path globs (repeatable).
    #[arg(long = "exclude")]
    exclude: Vec<String>,
    /// Maximum total matches collected across the archive.
    #[arg(long, default_value_t = DEFAULT_MAX_MATCHES)]
    max_matches: usize,
    /// Number of surrounding context lines to capture before and after each match.
    #[arg(short = 'C', long, default_value_t = 0)]
    context: usize,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short = 'p', long)]
    password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    keyfile: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Args)]
struct BenchArgs {
    /// Deterministic synthetic corpus size in MiB (conflicts with `--sample-kib`; default 2 MiB).
    #[arg(long, conflicts_with = "sample_kib")]
    sample_mib: Option<u64>,
    /// Deterministic synthetic corpus size in KiB (for fast smoke/CI runs; conflicts with `--sample-mib`).
    #[arg(long, conflicts_with = "sample_mib")]
    sample_kib: Option<u64>,
    /// Number of steady-state measured rounds pooled into statistics.
    #[arg(long, default_value_t = DEFAULT_MEASURED_ROUNDS)]
    rounds: usize,
    /// Number of warmup rounds retained separately before steady-state measurement.
    #[arg(long, default_value_t = DEFAULT_WARMUP_ROUNDS)]
    warmup: usize,
    /// Worker threads locked across all benchmark cases (0 = auto-detect logical CPUs once).
    #[arg(short = 't', long, default_value_t = DEFAULT_BENCH_THREADS)]
    threads: u32,
    /// Number of deterministic password candidates evaluated per password-probe round.
    #[arg(long, default_value_t = DEFAULT_PROBE_CANDIDATES)]
    probe_candidates: usize,
    /// Emit machine-readable JSON report instead of Markdown.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Args)]
struct VaultArgs {
    /// Path to the `.sbvault` database file (required for add, list, delete, rekey, import, sync).
    #[arg(long, global = true)]
    path: Option<PathBuf>,
    /// Master password for unlocking `--path` (required for add, list, delete, rekey, import, sync; also reads `SEALBOX_MASTER_PASSWORD` env var).
    #[arg(long, global = true)]
    master_password: Option<String>,
    /// Read vault master password as a single line from stdin.
    #[arg(
        long,
        global = true,
        default_value_t = false,
        conflicts_with = "master_password"
    )]
    master_password_stdin: bool,
    #[command(subcommand)]
    action: VaultAction,
}

#[derive(Debug, Subcommand)]
enum Par2Action {
    /// Create a PAR2 recovery volume set protecting one or more files.
    Create(Box<Par2CreateArgs>),
    /// Verify protected files against a `.par2` index and sibling recovery volumes.
    Verify {
        /// Path to the `.par2` index file.
        index: PathBuf,
    },
    /// Repair damaged or missing protected files using PAR2 recovery slices.
    Repair {
        /// Path to the `.par2` index file.
        index: PathBuf,
    },
}

#[derive(Debug, Args)]
struct Par2CreateArgs {
    /// Input files to protect with PAR2 parity data.
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    /// Output `.par2` index file path (defaults to `<first_input>.par2`).
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Parity redundancy percentage (1..=50).
    #[arg(
        short = 'r',
        long,
        default_value_t = 10,
        value_parser = clap::value_parser!(u8).range(1..=50)
    )]
    redundancy: u8,
    /// Optional explicit slice size in bytes (must be > 0 and divisible by 4).
    #[arg(short = 's', long)]
    slice_size: Option<u64>,
    /// Recovery volume partitioning scheme (`exponential`, `single`, or `uniform:<BLOCKS>`).
    #[arg(long, default_value = "exponential")]
    volume_scheme: String,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    threads: usize,
}

#[derive(Subcommand)]
enum VaultAction {
    /// Add or update a password entry.
    Add {
        label: String,
        /// Password to store (omit and pass `--password-stdin` to avoid shell history/process-table exposure).
        #[arg(required_unless_present = "password_stdin")]
        password: Option<String>,
        /// Read the entry password as a single line from stdin.
        #[arg(long, default_value_t = false, conflicts_with = "password")]
        password_stdin: bool,
        #[arg(long, default_value_t = 0)]
        priority: i32,
        #[arg(long)]
        tag: Vec<String>,
    },
    /// List stored password metadata (never prints plaintext secrets).
    List,
    /// Soft-delete a password entry by numeric ID (creates a syncable tombstone).
    Delete {
        /// Numeric ID of the vault record to delete.
        #[arg(long)]
        id: i64,
    },
    /// Rotate the vault master password atomically, re-encrypting all records and tombstones.
    Rekey {
        /// New master password passed directly (avoid in shared shells; prefer `--new-master-password-env`, `--new-master-password-file`, or interactive prompt).
        #[arg(
            long,
            conflicts_with_all = [
                "new_master_password_env",
                "new_master_password_file",
                "new_master_password_stdin",
            ]
        )]
        new_master_password: Option<String>,
        /// Name of an environment variable holding the new master password.
        #[arg(
            long,
            value_name = "VAR",
            conflicts_with_all = [
                "new_master_password",
                "new_master_password_file",
                "new_master_password_stdin",
            ]
        )]
        new_master_password_env: Option<String>,
        /// Path to a regular UTF-8 file containing the new master password (trailing CR/LF trimmed; symlinks/reparse points rejected).
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with_all = [
                "new_master_password",
                "new_master_password_env",
                "new_master_password_stdin",
            ]
        )]
        new_master_password_file: Option<PathBuf>,
        /// Read the new master password as a single line from stdin.
        #[arg(
            long,
            default_value_t = false,
            conflicts_with_all = [
                "new_master_password",
                "new_master_password_env",
                "new_master_password_file",
            ]
        )]
        new_master_password_stdin: bool,
        /// Emit machine-readable JSON status output (never contains passwords).
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Batch-import passwords from a UTF-8 TXT, CSV, or JSON file (with deduplication and zero plaintext output).
    Import {
        /// Path to the password file to import (`.txt`, `.csv`, `.json`, or auto-detected).
        file: PathBuf,
        /// Input file format (`auto`, `txt`, `csv`, or `json`).
        #[arg(short = 'f', long, value_enum, default_value = "auto")]
        format: VaultImportFormatArg,
        /// Optional default tag merged onto every newly imported entry.
        #[arg(long)]
        tag: Option<String>,
        /// Emit machine-readable JSON import report (never contains passwords).
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Synchronize the encrypted vault bidirectionally with a cloud-synced directory.
    Sync {
        /// Remote/synced directory containing the shared encrypted `.sbvault` copy.
        #[arg(long)]
        remote_dir: PathBuf,
        /// Optional filename inside `--remote-dir` (defaults to the local vault filename).
        #[arg(long)]
        remote_name: Option<String>,
    },
    /// Generate a cryptographically random 2FA keyfile (refuses to overwrite existing files).
    Keygen {
        /// Destination path for the new keyfile.
        #[arg(short, long)]
        output: PathBuf,
        /// Keyfile size in bytes (32..=16777216).
        #[arg(short = 'b', long, default_value_t = DEFAULT_KEYFILE_BYTES)]
        bytes: usize,
    },
}

#[derive(Debug, Subcommand)]
enum PresetsAction {
    /// List all built-in compression presets.
    List,
    /// Export a shell-escaped PowerShell or POSIX Bash/sh CLI command or script.
    #[command(name = "export-script")]
    ExportScript(Box<ExportScriptArgs>),
}

#[derive(Debug, Args)]
struct ExportScriptArgs {
    /// Task type to export (`compress`, `extract`, `test`, `convert`).
    #[arg(long, default_value = "compress")]
    task: String,
    /// Built-in preset ID (used for `compress` and `convert` tasks).
    #[arg(long, default_value = "balanced-7z")]
    preset: String,
    /// Target shell dialect (`powershell` / `ps1` or `bash` / `sh` / `posix`).
    #[arg(short = 's', long, default_value = "powershell")]
    shell: String,
    /// Output archive path (for `compress`) or output directory (for `extract` / `convert`).
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Input files, directories, or archives for the exported command.
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    threads: u32,
    /// Enable Smart Extract flag when `--task extract`.
    #[arg(long, default_value_t = false)]
    smart: bool,
    /// Emit delete-originals / delete-source flag for `convert` or `extract`.
    #[arg(long, default_value_t = false)]
    delete_originals: bool,
    /// Optional encrypted `.sbvault` path hint (never embeds plaintext passwords).
    #[arg(long)]
    vault: Option<PathBuf>,
    /// Emit a non-secret placeholder authentication flag (`<PASSWORD>` / `<VAULT_PATH>`).
    #[arg(long, default_value_t = false)]
    auth_placeholder: bool,
}

const ENV_PASSWORD: &str = "SEALBOX_PASSWORD";
const ENV_MASTER_PASSWORD: &str = "SEALBOX_MASTER_PASSWORD";
const ENV_NEW_MASTER_PASSWORD: &str = "SEALBOX_NEW_MASTER_PASSWORD";
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

fn load_engine(explicit: Option<&Path>) -> Result<SevenZipEngine> {
    match explicit {
        Some(p) => SevenZipEngine::load(p),
        None => SevenZipEngine::load_auto(),
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn parse_compression_method(raw: &str) -> CompressionMethod {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "default" => CompressionMethod::Default,
        "store" | "copy" => CompressionMethod::Store,
        "lzma2" => CompressionMethod::Lzma2,
        "flzma2" | "fast-lzma2" => CompressionMethod::FastLzma2,
        "deflate" => CompressionMethod::Deflate,
        "zstd" | "zst" => CompressionMethod::Zstd,
        "brotli" | "br" => CompressionMethod::Brotli,
        "lz4" => CompressionMethod::Lz4,
        "lz5" => CompressionMethod::Lz5,
        "lizard" => CompressionMethod::Lizard,
        other => CompressionMethod::Custom(other.to_string()),
    }
}

fn parse_codepage(raw: &str) -> Result<CodepageId> {
    CodepageId::from_name(raw).ok_or_else(|| {
        SealBoxError::UnsupportedFormat(format!(
            "unknown codepage '{raw}' (expected: auto, utf8, gbk, big5, shift-jis, euc-kr, cp866, win1251, win1252)"
        ))
    })
}

fn parse_optional_native_code_page(raw: Option<&str>) -> Result<Option<u32>> {
    let Some(spec) = raw else {
        return Ok(None);
    };
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") || trimmed == "0" {
        return Ok(None);
    }
    parse_code_page(trimmed).map(Some).ok_or_else(|| {
        SealBoxError::UnsupportedFormat(format!(
            "unknown code page '{spec}' (expected: auto, utf8, gbk, big5, shift-jis, euc-kr, or numeric Windows code page like 936/932)"
        ))
    })
}

fn parse_zip_encryption(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "aes256" | "aes-256" => Ok("AES256".to_string()),
        "zipcrypto" | "zip-crypto" | "legacy" => Ok("ZipCrypto".to_string()),
        _ => Err(SealBoxError::UnsupportedFormat(format!(
            "invalid --zip-encryption '{raw}' (expected: AES256 or ZipCrypto)"
        ))),
    }
}

fn parse_rename_spec(raw: &str) -> Result<(u32, String)> {
    let Some((idx_str, new_path_raw)) = raw.split_once('=') else {
        return Err(SealBoxError::UnsupportedFormat(format!(
            "invalid --rename '{raw}' (expected IDX=NEW_PATH)"
        )));
    };
    let idx = idx_str.trim().parse::<u32>().map_err(|_| {
        SealBoxError::UnsupportedFormat(format!(
            "invalid entry index '{}' in --rename '{raw}'",
            idx_str.trim()
        ))
    })?;
    let trimmed_path = new_path_raw.trim();
    let safe_path = sanitize_archive_path(trimmed_path)?;
    let normalized = safe_path.to_string_lossy().replace('\\', "/");
    Ok((idx, normalized))
}

fn parse_hash_algorithms(raw: &str) -> Result<Vec<HashAlgorithm>> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(HashAlgorithm::all().to_vec());
    }

    let mut algos = Vec::new();
    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if token.eq_ignore_ascii_case("all") {
            return Ok(HashAlgorithm::all().to_vec());
        }
        let algo = HashAlgorithm::from_name(token).ok_or_else(|| {
            SealBoxError::UnsupportedFormat(format!(
                "unknown hash algorithm '{token}' (expected: crc32, crc64, md5, sha1, sha256, sha512, blake2b256, blake2b512, blake3, all)"
            ))
        })?;
        if !algos.contains(&algo) {
            algos.push(algo);
        }
    }

    if algos.is_empty() {
        return Err(SealBoxError::UnsupportedFormat(
            "no hash algorithm specified".into(),
        ));
    }

    Ok(algos)
}

fn infer_hash_algo_from_manifest_path(path: &Path) -> HashAlgorithm {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return HashAlgorithm::Sha256;
    };
    match ext.to_ascii_lowercase().as_str() {
        "crc32" | "sfv" => HashAlgorithm::Crc32,
        "crc64" => HashAlgorithm::Crc64Ecma,
        "md5" | "md5sum" => HashAlgorithm::Md5,
        "sha1" | "sha1sum" => HashAlgorithm::Sha1,
        "sha256" | "sha256sum" => HashAlgorithm::Sha256,
        "sha512" | "sha512sum" => HashAlgorithm::Sha512,
        "b2b256" | "blake2b256" => HashAlgorithm::Blake2b256,
        "b2sum" | "blake2b" | "blake2b512" => HashAlgorithm::Blake2b512,
        "b3sum" | "blake3" | "b3" => HashAlgorithm::Blake3,
        _ => HashAlgorithm::Sha256,
    }
}

fn parse_par2_volume_scheme(raw: &str) -> Result<Par2VolumeScheme> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "" | "exponential" | "exp" => Ok(Par2VolumeScheme::ExponentialVolumes),
        "single" | "one" => Ok(Par2VolumeScheme::SingleVolume),
        _ => {
            if let Some(count_str) = trimmed.strip_prefix("uniform:") {
                let blocks = count_str.parse::<u32>().map_err(|_| {
                    SealBoxError::UnsupportedFormat(format!(
                        "invalid uniform volume block count '{count_str}' in '{raw}'"
                    ))
                })?;
                if blocks == 0 {
                    return Err(SealBoxError::UnsupportedFormat(
                        "uniform PAR2 blocks_per_volume must be >= 1".into(),
                    ));
                }
                Ok(Par2VolumeScheme::UniformVolumes {
                    blocks_per_volume: blocks,
                })
            } else {
                Err(SealBoxError::UnsupportedFormat(format!(
                    "unknown PAR2 volume scheme '{raw}' (expected: exponential, single, or uniform:<N>)"
                )))
            }
        }
    }
}

fn parse_recovery_rules(raw: Option<&str>) -> Result<Vec<RuleTransform>> {
    let Some(spec) = raw else {
        return Ok(vec![RuleTransform::AsIs]);
    };
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
        return Ok(vec![
            RuleTransform::AsIs,
            RuleTransform::Lowercase,
            RuleTransform::Uppercase,
            RuleTransform::Capitalize,
            RuleTransform::Reverse,
            RuleTransform::LeetSpeak,
        ]);
    }

    let mut rules = Vec::new();
    for part in trimmed.split(',') {
        let token = part.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        let rule = match token.as_str() {
            "asis" | "as-is" | "raw" | "identity" => RuleTransform::AsIs,
            "lower" | "lowercase" => RuleTransform::Lowercase,
            "upper" | "uppercase" => RuleTransform::Uppercase,
            "cap" | "capitalize" | "title" => RuleTransform::Capitalize,
            "rev" | "reverse" => RuleTransform::Reverse,
            "leet" | "leetspeak" | "l33t" => RuleTransform::LeetSpeak,
            other => {
                return Err(SealBoxError::UnsupportedFormat(format!(
                    "unknown recovery rule '{other}' (expected: all, asis, lower, upper, cap, rev, leet)"
                )));
            }
        };
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    }

    if rules.is_empty() {
        return Err(SealBoxError::UnsupportedFormat(
            "recovery --rules list cannot be empty".into(),
        ));
    }

    Ok(rules)
}

fn parse_shell_dialect(raw: &str) -> Result<ShellDialect> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "powershell" | "ps" | "ps1" | "pwsh" => Ok(ShellDialect::PowerShell),
        "bash" | "sh" | "posix" | "posix-sh" | "zsh" => Ok(ShellDialect::PosixSh),
        _ => Err(SealBoxError::UnsupportedFormat(format!(
            "unknown shell dialect '{raw}' (expected: powershell or bash)"
        ))),
    }
}

/// Reads a single password line from `reader` into a zeroizing [`SecretPassword`],
/// stripping trailing CR/LF line endings and immediately zeroizing the temporary line buffer.
fn read_secret_line_from_reader<R: BufRead>(reader: R, label: &str) -> Result<SecretPassword> {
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

fn read_required_secret_from_env(var_name: &str, label: &str) -> Result<SecretPassword> {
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
fn read_secret_from_file(path: &Path, label: &str) -> Result<SecretPassword> {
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

fn ensure_existing_vault_path(path: &Path) -> Result<()> {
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
fn resolve_secret_input_with_reader<R: BufRead>(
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

fn resolve_secret_input(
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
fn resolve_explicit_password(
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
fn resolve_read_password(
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

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Allocates a non-colliding sibling path (`stem_1.ext`, `stem_2.ext`, ...) for
/// [`ConflictPolicy::AutoRename`], checking `symlink_metadata` so neither existing files nor
/// symlinks/reparse points are clobbered.
fn allocate_unique_rename_path(dst_path: &Path) -> Result<PathBuf> {
    let parent = dst_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dst_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| SealBoxError::UnsafePath(dst_path.display().to_string()))?;

    let (stem, ext_suffix) = match file_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, format!(".{e}")),
        _ => (file_name.as_str(), String::new()),
    };

    for idx in 1u64..=100_000 {
        let candidate = parent.join(format!("{stem}_{idx}{ext_suffix}"));
        match fs::symlink_metadata(&candidate) {
            Ok(_) => continue,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Err(err) => return Err(SealBoxError::Io(err)),
        }
    }

    Err(SealBoxError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "unable to allocate unique destination name for {}",
            dst_path.display()
        ),
    )))
}

#[cfg(test)]
fn move_dir_contents(src_dir: &Path, dst_dir: &Path) -> Result<()> {
    move_dir_contents_with_policy(src_dir, dst_dir, ConflictPolicy::Overwrite)
}

/// Moves all entries inside `src_dir` into `dst_dir`, merging subdirectories when needed.
///
/// Uses `fs::symlink_metadata` on both source and destination paths and rejects any symlink or
/// Windows reparse point with [`SealBoxError::UnsafePath`] so `--smart --strip-single-dir` can
/// never traverse pre-existing junctions or symlinks outside `output_dir`.
fn move_dir_contents_with_policy(
    src_dir: &Path,
    dst_dir: &Path,
    conflict_policy: ConflictPolicy,
) -> Result<()> {
    let src_dir_meta = fs::symlink_metadata(src_dir)?;
    if is_symlink_or_reparse(&src_dir_meta) || !src_dir_meta.is_dir() {
        return Err(SealBoxError::UnsafePath(src_dir.display().to_string()));
    }

    match fs::symlink_metadata(dst_dir) {
        Ok(dst_dir_meta) => {
            if is_symlink_or_reparse(&dst_dir_meta) || !dst_dir_meta.is_dir() {
                return Err(SealBoxError::UnsafePath(dst_dir.display().to_string()));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dst_dir)?;
        }
        Err(err) => return Err(SealBoxError::Io(err)),
    }

    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let src_path = entry.path();
        let src_meta = fs::symlink_metadata(&src_path)?;
        if is_symlink_or_reparse(&src_meta) {
            return Err(SealBoxError::UnsafePath(src_path.display().to_string()));
        }

        let dst_path = dst_dir.join(entry.file_name());
        match fs::symlink_metadata(&dst_path) {
            Ok(dst_meta) => {
                if is_symlink_or_reparse(&dst_meta) {
                    return Err(SealBoxError::UnsafePath(dst_path.display().to_string()));
                }
                if src_meta.is_dir() && dst_meta.is_dir() {
                    move_dir_contents_with_policy(&src_path, &dst_path, conflict_policy)?;
                    let _ = fs::remove_dir(&src_path);
                } else {
                    match conflict_policy {
                        ConflictPolicy::Overwrite | ConflictPolicy::Ask => {
                            if dst_meta.is_dir() {
                                fs::remove_dir_all(&dst_path)?;
                            } else {
                                fs::remove_file(&dst_path)?;
                            }
                            fs::rename(&src_path, &dst_path)?;
                        }
                        ConflictPolicy::Skip => {}
                        ConflictPolicy::AutoRename => {
                            let renamed_dst = allocate_unique_rename_path(&dst_path)?;
                            fs::rename(&src_path, &renamed_dst)?;
                        }
                        ConflictPolicy::OverwriteOlder => {
                            let should_overwrite = match (src_meta.modified(), dst_meta.modified()) {
                                (Ok(src_t), Ok(dst_t)) => src_t > dst_t,
                                _ => false,
                            };
                            if should_overwrite {
                                if dst_meta.is_dir() {
                                    fs::remove_dir_all(&dst_path)?;
                                } else {
                                    fs::remove_file(&dst_path)?;
                                }
                                fs::rename(&src_path, &dst_path)?;
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::rename(&src_path, &dst_path)?;
            }
            Err(err) => return Err(SealBoxError::Io(err)),
        }
    }
    Ok(())
}

fn measure_output_size(output: &Path, is_split: bool) -> (u64, usize) {
    if !is_split || output.exists() {
        let size = fs::metadata(output).map_or(0, |m| m.len());
        return (size, usize::from(output.exists()));
    }

    let mut total_bytes = 0u64;
    let mut volumes = 0usize;
    let base_os = output.as_os_str();
    for idx in 1u32..=9999 {
        let mut vol_os = base_os.to_os_string();
        vol_os.push(format!(".{idx:03}"));
        let vol_path = PathBuf::from(vol_os);
        match fs::metadata(&vol_path) {
            Ok(meta) => {
                total_bytes = total_bytes.saturating_add(meta.len());
                volumes += 1;
            }
            Err(_) => break,
        }
    }
    (total_bytes, volumes)
}

fn derive_manifest_rel_path(file: &Path, manifest_dir: &Path) -> String {
    if let Ok(stripped) = file.strip_prefix(manifest_dir) {
        let s = stripped.to_string_lossy().replace('\\', "/");
        if sanitize_archive_path(&s).is_ok() {
            return s;
        }
    }

    if let Some(s) = fs::canonicalize(file)
        .ok()
        .zip(fs::canonicalize(manifest_dir).ok())
        .and_then(|(canon_file, canon_dir)| {
            canon_file
                .strip_prefix(&canon_dir)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
        })
        .filter(|s| sanitize_archive_path(s).is_ok())
    {
        return s;
    }

    let raw = file.to_string_lossy().replace('\\', "/");
    if sanitize_archive_path(&raw).is_ok() {
        return raw;
    }

    file.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or(raw)
}

fn default_par2_index_path(first_input: &Path) -> PathBuf {
    let mut os = first_input.as_os_str().to_os_string();
    os.push(".par2");
    PathBuf::from(os)
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("Error: {}", sanitize_for_terminal(&err.to_string()));
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let lib_override = cli.sevenzip_lib;
    let lib_ref = lib_override.as_deref();
    match cli.command {
        Commands::Info => cmd_info(lib_ref),
        Commands::Inspect(args) => cmd_inspect(lib_ref, *args),
        Commands::List(args) => cmd_list(lib_ref, *args),
        Commands::Test(args) => cmd_test(lib_ref, *args),
        Commands::Extract(args) => cmd_extract(lib_ref, *args),
        Commands::BatchExtract(args) => cmd_batch_extract(lib_ref, *args),
        Commands::Compress(args) => cmd_compress(lib_ref, *args),
        Commands::Update(args) => cmd_update(lib_ref, *args),
        Commands::Convert(args) => cmd_convert(lib_ref, *args),
        Commands::Hash(args) => cmd_hash(*args),
        Commands::Par2 { action } => cmd_par2(action),
        Commands::Repair(args) => cmd_repair(*args),
        Commands::Diagnose7z(args) => cmd_diagnose_7z(*args),
        Commands::Recover(args) => cmd_recover(lib_ref, *args),
        Commands::Preview(args) => cmd_preview(lib_ref, *args),
        Commands::Diff(args) => cmd_diff(lib_ref, *args),
        Commands::Grep(args) => cmd_grep(lib_ref, *args),
        Commands::Bench(args) => cmd_bench(lib_ref, *args),
        Commands::Vault(args) => cmd_vault(*args),
        Commands::Presets { action } => cmd_presets(action),
    }
}

fn cmd_info(lib_override: Option<&Path>) -> Result<()> {
    println!("SealBox CLI v{}", env!("CARGO_PKG_VERSION"));
    match load_engine(lib_override) {
        Ok(engine) => {
            println!("7-Zip Engine: {}", engine.lib_path().display());
            println!("Discovered Formats: {}", engine.format_count());
        }
        Err(e) => {
            println!(
                "7-Zip Engine: not loaded ({})",
                sanitize_for_terminal(&e.to_string())
            );
        }
    }
    Ok(())
}

fn cmd_inspect(lib_override: Option<&Path>, args: InspectArgs) -> Result<()> {
    let code_page = parse_optional_native_code_page(args.code_page.as_deref())?;
    let engine = load_engine(lib_override)?;
    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let src = ArchiveSource::Path(args.archive);
    let open_opts = OpenOptions {
        password: pwd_ref,
        code_page,
    };
    let sum = engine.inspect_with_options(&src, &open_opts)?;

    println!("Format: {:?}", sum.format);
    println!("Entries: {}", sum.entry_count);
    println!("Uncompressed: {} bytes", sum.total_uncompressed_size);
    println!("Packed: {} bytes", sum.total_packed_size);
    println!("Encrypted Headers: {}", sum.has_encrypted_headers);
    println!("Encrypted Entries: {}", sum.has_encrypted_entries);
    println!("Solid: {}", sum.is_solid);

    if let Ok(Some(comment)) = engine
        .get_comment(&src, pwd_ref)
        .map(|opt| opt.filter(|c| !c.is_empty()))
    {
        println!("Comment: {}", sanitize_for_terminal(&comment));
    }

    let assessment = assess_archive_bomb_risk(&sum, &ZipBombPolicy::default());
    match assessment {
        ZipBombAssessment::Safe => {
            println!("Zip-Bomb Risk: Safe");
        }
        ZipBombAssessment::Suspicious {
            reason,
            estimated_uncompressed,
            ratio,
        } => {
            println!(
                "Zip-Bomb Risk: Suspicious ({}; estimated={estimated_uncompressed} bytes, ratio={ratio:.2}x)",
                sanitize_for_terminal(&reason)
            );
        }
    }

    Ok(())
}

fn cmd_list(lib_override: Option<&Path>, args: ListArgs) -> Result<()> {
    let native_cp = parse_optional_native_code_page(Some(&args.codepage))?;
    let cp_id = if native_cp.is_some() {
        CodepageId::Auto
    } else {
        parse_codepage(&args.codepage)?
    };
    let engine = load_engine(lib_override)?;
    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let src = ArchiveSource::Path(args.archive);
    let open_opts = OpenOptions {
        password: pwd_ref,
        code_page: native_cp,
    };
    let entries = engine.list_entries_with_options(&src, &open_opts)?;

    if args.detect_codepage {
        let sample_bufs: Vec<Vec<u8>> = entries
            .iter()
            .map(|e| recover_mojibake_sample_bytes(&e.path))
            .collect();
        let sample_slices: Vec<&[u8]> = sample_bufs.iter().map(Vec::as_slice).collect();
        let ranked = rank_encoding_candidates(&sample_slices);
        println!("Detected codepage candidates:");
        for (idx, cand) in ranked.iter().enumerate() {
            let repl_tag = if cand.had_replacement_chars {
                " [replacement-chars]"
            } else {
                ""
            };
            println!(
                "  {}. {:<36} confidence={:.2}{repl_tag} sample=\"{}\"",
                idx + 1,
                cand.codepage.label(),
                cand.confidence,
                sanitize_for_terminal(&cand.decoded_sample)
            );
        }
    }

    println!("Total entries: {}", entries.len());
    for e in entries.iter().take(args.limit) {
        let kind = if e.is_dir { "D" } else { "F" };
        let enc = if e.is_encrypted { "*" } else { " " };
        let display_path = if native_cp.is_some() {
            sanitize_for_terminal(&e.path)
        } else {
            sanitize_for_terminal(&remap_mojibake_entry_name(&e.path, cp_id))
        };
        println!("[{kind}{enc}] {:>10}  {display_path}", e.size);
    }
    if entries.len() > args.limit {
        println!("... ({} more entries)", entries.len() - args.limit);
    }
    Ok(())
}

fn cmd_test(lib_override: Option<&Path>, args: TestArgs) -> Result<()> {
    let engine = load_engine(lib_override)?;
    let src = ArchiveSource::Path(args.archive.clone());
    let cancel = CancelToken::new();

    let effective_pwd = resolve_read_password(
        &engine,
        &src,
        &args.archive,
        args.password,
        args.password_stdin,
        args.keyfile.as_deref(),
        args.vault,
        args.master_password,
        args.master_password_stdin,
        args.threads,
        &cancel,
    )?;

    let start = Instant::now();
    engine.test_archive(
        &src,
        effective_pwd.as_ref().map(SecretPassword::expose),
        args.threads,
        &cancel,
        &|_| {},
    )?;
    println!(
        "OK: {} passed zero-disk integrity verification in {:?}",
        sanitize_for_terminal(&args.archive),
        start.elapsed()
    );
    Ok(())
}

fn cmd_extract(lib_override: Option<&Path>, args: ExtractArgs) -> Result<()> {
    if args.delete_source && is_multi_volume_archive(Path::new(&args.archive)) {
        return Err(SealBoxError::UnsupportedFormat(format!(
            "refusing --delete-source on multi-volume archive '{}': deleting only one volume would orphan sibling volumes; extract without --delete-source and remove the volume set manually",
            sanitize_for_terminal(&args.archive)
        )));
    }

    let code_page = parse_optional_native_code_page(args.code_page.as_deref())?;
    let engine = load_engine(lib_override)?;
    let cancel = CancelToken::new();
    let conflict_policy = ConflictPolicy::from(args.overwrite);

    if args.recursive {
        if code_page.is_some() {
            return Err(SealBoxError::UnsupportedFormat(
                "--code-page is not supported with --recursive extraction".into(),
            ));
        }
        if args.keyfile.is_some() && args.vault.is_some() {
            return Err(SealBoxError::UnsupportedFormat(
                "--keyfile cannot be combined with --vault during --recursive extraction".into(),
            ));
        }

        let explicit_pwd =
            resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
        let vault_db = match args.vault {
            Some(vault_path) => {
                let master_secret = resolve_secret_input(
                    args.master_password,
                    args.master_password_stdin,
                    ENV_MASTER_PASSWORD,
                    "master password",
                )?
                .ok_or_else(|| {
                    SealBoxError::Vault(
                        "--master-password, --master-password-stdin, or SEALBOX_MASTER_PASSWORD is required when using --vault"
                            .into(),
                    )
                })?;
                Some(SqlitePasswordVault::open(&vault_path, &master_secret)?)
            }
            None => {
                if args.master_password.is_some() || args.master_password_stdin {
                    return Err(SealBoxError::Vault(
                        "--vault <PATH> is required when using --master-password or --master-password-stdin"
                            .into(),
                    ));
                }
                None
            }
        };

        let probe_threads = if args.threads == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get().min(8))
                .unwrap_or(4)
        } else {
            args.threads as usize
        };

        let mut rec_opts = RecursiveExtractOptions {
            max_depth: args.max_depth,
            delete_intermediate: args.delete_intermediate,
            smart_extract: !args.no_smart,
            extract_options: ExtractOptions {
                conflict_policy,
                threads: args.threads,
                max_total_uncompressed_bytes: args.max_bytes,
                filter_junk: args.filter_junk,
                ..ExtractOptions::default()
            },
            probe_threads,
            ..RecursiveExtractOptions::default()
        };
        if let Some(cap) = args.max_bytes {
            rec_opts.max_total_bytes = cap;
        }

        if !args.json && args.max_depth > HARD_MAX_RECURSIVE_DEPTH {
            eprintln!(
                "Warning: --max-depth {} exceeds hard ceiling ({HARD_MAX_RECURSIVE_DEPTH}); clamping to {HARD_MAX_RECURSIVE_DEPTH}.",
                args.max_depth
            );
        }

        let base_output = PathBuf::from(&args.output);
        let start = Instant::now();
        let report = extract_recursive(
            &engine,
            Path::new(&args.archive),
            &base_output,
            explicit_pwd.as_ref(),
            vault_db.as_ref(),
            &rec_opts,
            &cancel,
            &|_| {},
        )?;

        if args.delete_source {
            fs::remove_file(&args.archive)?;
        }

        if args.json {
            println!("{}", sealbox_core::to_json_pretty(&report)?);
            return Ok(());
        }

        for ev in &report.events {
            let safe_arc = sanitize_for_terminal(&ev.archive_path.display().to_string());
            match &ev.status {
                RecursiveLayerStatus::Extracted => {
                    let out_display = ev
                        .output_dir
                        .as_ref()
                        .map(|p| sanitize_for_terminal(&p.display().to_string()))
                        .unwrap_or_else(|| "-".to_string());
                    let vault_tag = ev
                        .matched_password_id
                        .map(|id| format!(" [vault #{id}]"))
                        .unwrap_or_default();
                    let del_tag = if ev.intermediate_deleted {
                        " [intermediate deleted]"
                    } else {
                        ""
                    };
                    println!(
                        "  [depth={}] EXTRACTED    {safe_arc} -> {out_display} ({} entries, {} bytes){vault_tag}{del_tag}",
                        ev.depth, ev.entries_extracted, ev.bytes_extracted
                    );
                }
                RecursiveLayerStatus::CycleSkipped => {
                    println!("  [depth={}] CYCLE        {safe_arc} (SHA-256 already seen)", ev.depth);
                }
                RecursiveLayerStatus::DepthLimitReached => {
                    println!("  [depth={}] DEPTH_LIMIT  {safe_arc}", ev.depth);
                }
                RecursiveLayerStatus::SkippedUnreadable { reason } => {
                    println!(
                        "  [depth={}] SKIPPED      {safe_arc} ({})",
                        ev.depth,
                        sanitize_for_terminal(reason)
                    );
                }
            }
        }

        println!(
            "Recursive extract finished in {:?}: archives_extracted={}, max_depth_reached={}, total_entries={}, total_bytes={}, cycles_detected={}, intermediates_deleted={}, skipped_unreadable={}, output={}",
            start.elapsed(),
            report.archives_extracted,
            report.max_depth_reached,
            report.total_entries_extracted,
            report.total_bytes_extracted,
            report.cycles_detected,
            report.intermediates_deleted,
            report.skipped_unreadable,
            sanitize_for_terminal(&report.final_output_dir.display().to_string())
        );

        if args.delete_source {
            println!(
                "Deleted source archive: {}",
                sanitize_for_terminal(&args.archive)
            );
        }

        return Ok(());
    }

    let src = ArchiveSource::Path(args.archive.clone());

    let effective_pwd = resolve_read_password(
        &engine,
        &src,
        &args.archive,
        args.password,
        args.password_stdin,
        args.keyfile.as_deref(),
        args.vault,
        args.master_password,
        args.master_password_stdin,
        args.threads,
        &cancel,
    )?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let open_opts = OpenOptions {
        password: pwd_ref,
        code_page,
    };

    // Pre-flight Zip-Bomb cap check (or risk warning when --max-bytes is omitted).
    let bomb_tracker = if let Some(cap) = args.max_bytes {
        let sum = engine.inspect_with_options(&src, &open_opts)?;
        if sum.total_uncompressed_size > cap {
            return Err(SealBoxError::LimitExceeded(format!(
                "archive uncompressed size ({} bytes) exceeds --max-bytes limit ({cap} bytes)",
                sum.total_uncompressed_size
            )));
        }
        Some(ZipBombTracker::new(cap))
    } else {
        if let Ok(ZipBombAssessment::Suspicious {
            reason,
            estimated_uncompressed,
            ratio,
        }) = engine
            .inspect_with_options(&src, &open_opts)
            .map(|sum| assess_archive_bomb_risk(&sum, &ZipBombPolicy::default()))
        {
            eprintln!(
                "Warning: archive flagged as suspicious Zip-Bomb risk ({}; estimated={estimated_uncompressed} bytes, ratio={ratio:.2}x); pass --max-bytes to enforce a hard byte cap.",
                sanitize_for_terminal(&reason)
            );
        }
        None
    };

    let base_output = PathBuf::from(&args.output);
    let start = Instant::now();

    let final_output_dir = if args.nested {
        fs::create_dir_all(&base_output)?;
        let extract_opts = ExtractOptions {
            output_dir: base_output.to_string_lossy().into_owned(),
            conflict_policy,
            threads: args.threads,
            max_total_uncompressed_bytes: bomb_tracker.as_ref().map(ZipBombTracker::max_bytes),
            filter_junk: args.filter_junk,
            ..ExtractOptions::default()
        };
        let target_dir = extract_transparent(
            &engine,
            &src,
            pwd_ref,
            &extract_opts,
            args.smart,
            args.filter_junk,
            &cancel,
            &|ev| {
                if let Some(ref tracker) = bomb_tracker {
                    let _ = tracker.record_total_bytes(ev.completed_bytes, &cancel);
                }
            },
        )?;
        if let Some(ref tracker) = bomb_tracker {
            let observed = tracker.extracted_bytes();
            if observed > tracker.max_bytes() {
                return Err(SealBoxError::LimitExceeded(format!(
                    "extracted bytes ({observed}) exceeded --max-bytes limit ({})",
                    tracker.max_bytes()
                )));
            }
        }
        target_dir
    } else {
        let smart_plan = if args.smart {
            let entries = engine.list_entries_with_options(&src, &open_opts)?;
            if let Some(cap) = args.max_bytes {
                let entry_sum: u64 = entries
                    .iter()
                    .fold(0u64, |acc, e| acc.saturating_add(e.size));
                if entry_sum > cap {
                    return Err(SealBoxError::LimitExceeded(format!(
                        "archive entry sizes ({entry_sum} bytes) exceed --max-bytes limit ({cap} bytes)"
                    )));
                }
            }
            let policy = SmartExtractPolicy {
                strip_single_redundant_dir: args.strip_single_dir,
                ..SmartExtractPolicy::default()
            };
            Some(plan_smart_extract(
                Path::new(&args.archive),
                &entries,
                &base_output,
                &policy,
            )?)
        } else {
            None
        };

        match smart_plan {
            Some(ref plan) => match &plan.mode {
                SmartExtractMode::ExtractFlat => {
                    println!(
                        "Smart Extract: flat -> {}",
                        sanitize_for_terminal(&plan.effective_output_dir.display().to_string())
                    );
                    fs::create_dir_all(&plan.effective_output_dir)?;
                    extract_with_guard(
                        &engine,
                        &src,
                        &open_opts,
                        &plan.effective_output_dir,
                        args.threads,
                        conflict_policy,
                        args.filter_junk,
                        &cancel,
                        bomb_tracker.as_ref(),
                    )?;
                    plan.effective_output_dir.clone()
                }
                SmartExtractMode::CreateArchiveSubdir(subdir) => {
                    println!(
                        "Smart Extract: create subfolder '{}' -> {}",
                        sanitize_for_terminal(subdir),
                        sanitize_for_terminal(&plan.effective_output_dir.display().to_string())
                    );
                    fs::create_dir_all(&plan.effective_output_dir)?;
                    extract_with_guard(
                        &engine,
                        &src,
                        &open_opts,
                        &plan.effective_output_dir,
                        args.threads,
                        conflict_policy,
                        args.filter_junk,
                        &cancel,
                        bomb_tracker.as_ref(),
                    )?;
                    plan.effective_output_dir.clone()
                }
                SmartExtractMode::ExtractAndStripTopDir { top_dir } => {
                    println!(
                        "Smart Extract: strip redundant top dir '{}' -> {}",
                        sanitize_for_terminal(top_dir),
                        sanitize_for_terminal(&plan.effective_output_dir.display().to_string())
                    );
                    fs::create_dir_all(&plan.effective_output_dir)?;
                    let staging = SecureTempDir::new_in_with_prefix(
                        &plan.effective_output_dir,
                        "smart-strip",
                    )?;
                    extract_with_guard(
                        &engine,
                        &src,
                        &open_opts,
                        staging.path(),
                        args.threads,
                        conflict_policy,
                        args.filter_junk,
                        &cancel,
                        bomb_tracker.as_ref(),
                    )?;
                    let inner_dir = staging.path().join(top_dir);
                    match fs::symlink_metadata(&inner_dir) {
                        Ok(meta) if is_symlink_or_reparse(&meta) => {
                            return Err(SealBoxError::UnsafePath(inner_dir.display().to_string()));
                        }
                        Ok(meta) if meta.is_dir() => {
                            move_dir_contents_with_policy(
                                &inner_dir,
                                &plan.effective_output_dir,
                                conflict_policy,
                            )?;
                        }
                        _ => {
                            move_dir_contents_with_policy(
                                staging.path(),
                                &plan.effective_output_dir,
                                conflict_policy,
                            )?;
                        }
                    }
                    staging.close()?;
                    plan.effective_output_dir.clone()
                }
            },
            None => {
                extract_with_guard(
                    &engine,
                    &src,
                    &open_opts,
                    &base_output,
                    args.threads,
                    conflict_policy,
                    args.filter_junk,
                    &cancel,
                    bomb_tracker.as_ref(),
                )?;
                base_output
            }
        }
    };

    println!(
        "Extracted to {} in {:?}",
        sanitize_for_terminal(&final_output_dir.display().to_string()),
        start.elapsed()
    );

    if args.delete_source {
        fs::remove_file(&args.archive)?;
        println!(
            "Deleted source archive: {}",
            sanitize_for_terminal(&args.archive)
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_with_guard(
    engine: &dyn ArchiveEngine,
    src: &ArchiveSource,
    open_opts: &OpenOptions<'_>,
    target_dir: &Path,
    threads: u32,
    conflict_policy: ConflictPolicy,
    filter_junk: bool,
    cancel: &CancelToken,
    bomb_tracker: Option<&ZipBombTracker>,
) -> Result<()> {
    let opts = ExtractOptions {
        output_dir: target_dir.to_string_lossy().into_owned(),
        conflict_policy,
        threads,
        max_total_uncompressed_bytes: bomb_tracker.map(ZipBombTracker::max_bytes),
        filter_junk,
        ..ExtractOptions::default()
    };

    let res = engine.extract_with_options(src, open_opts, &opts, cancel, &|ev| {
        if let Some(tracker) = bomb_tracker {
            let _ = tracker.record_total_bytes(ev.completed_bytes, cancel);
        }
    });

    if let Some(tracker) = bomb_tracker {
        let observed = tracker.extracted_bytes();
        if observed > tracker.max_bytes() {
            return Err(SealBoxError::LimitExceeded(format!(
                "extracted bytes ({observed}) exceeded --max-bytes limit ({})",
                tracker.max_bytes()
            )));
        }
    }

    res
}

fn cmd_batch_extract(lib_override: Option<&Path>, args: BatchExtractArgs) -> Result<()> {
    let engine = load_engine(lib_override)?;
    let explicit_pwd =
        resolve_secret_input(args.password, args.password_stdin, ENV_PASSWORD, "password")?;

    let vault_db = match args.vault {
        Some(vault_path) => {
            let master_secret = resolve_secret_input(
                args.master_password,
                args.master_password_stdin,
                ENV_MASTER_PASSWORD,
                "master password",
            )?
            .ok_or_else(|| {
                SealBoxError::Vault(
                    "--master-password, --master-password-stdin, or SEALBOX_MASTER_PASSWORD is required when using --vault"
                        .into(),
                )
            })?;
            Some(SqlitePasswordVault::open(&vault_path, &master_secret)?)
        }
        None => {
            if args.master_password.is_some() || args.master_password_stdin {
                return Err(SealBoxError::Vault(
                    "--vault <PATH> is required when using --master-password or --master-password-stdin"
                        .into(),
                ));
            }
            None
        }
    };

    fs::create_dir_all(&args.output)?;
    let probe_threads = if args.threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(4)
    } else {
        args.threads as usize
    };

    let batch_opts = BatchExtractOptions {
        base_output_dir: args.output,
        smart_extract: args.smart,
        transparent_nested: args.nested,
        filter_junk: args.filter_junk,
        extract_options: ExtractOptions {
            conflict_policy: ConflictPolicy::from(args.conflict),
            threads: args.threads,
            filter_junk: args.filter_junk,
            ..ExtractOptions::default()
        },
        probe_threads,
    };

    let cancel = CancelToken::new();
    let start = Instant::now();
    let report = extract_batch(
        &engine,
        &args.archives,
        explicit_pwd.as_ref().map(SecretPassword::expose),
        vault_db.as_ref(),
        &batch_opts,
        &cancel,
        &|_, _, _, _| {},
    );

    for item in &report.items {
        let src_label = sanitize_for_terminal(&item.archive_path.display().to_string());
        match (&item.output_dir, &item.error) {
            (Some(out), None) => {
                let pwd_tag = item
                    .matched_password_id
                    .map(|id| format!(" [vault #{id}]"))
                    .unwrap_or_default();
                println!(
                    "OK      {src_label} -> {} ({} ms){pwd_tag}",
                    sanitize_for_terminal(&out.display().to_string()),
                    item.elapsed_ms
                );
            }
            (_, Some(err)) => {
                println!(
                    "FAILED  {src_label} ({} ms): {}",
                    item.elapsed_ms,
                    sanitize_for_terminal(err)
                );
            }
            (None, None) => {
                println!("FAILED  {src_label} ({} ms): no output produced", item.elapsed_ms);
            }
        }
    }

    println!(
        "Batch extract finished in {:?}: total={}, succeeded={}, failed={}",
        start.elapsed(),
        report.total,
        report.succeeded,
        report.failed
    );

    if report.failed > 0 {
        return Err(SealBoxError::CorruptArchive(format!(
            "{} of {} archive extraction(s) failed",
            report.failed, report.total
        )));
    }

    Ok(())
}

fn cmd_compress(lib_override: Option<&Path>, args: CompressArgs) -> Result<()> {
    if args.volume_size == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "--volume-size must be greater than 0".into(),
        ));
    }
    if args.dict_size == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "--dict-size must be greater than 0".into(),
        ));
    }
    if args.word_size == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "--word-size must be greater than 0".into(),
        ));
    }

    let store = PresetStore::with_builtins();
    let active_preset = match args.preset.as_deref() {
        Some(id) => {
            let found = store.find(id).ok_or_else(|| {
                let ids: Vec<&str> = store.presets().iter().map(|p| p.id.as_str()).collect();
                SealBoxError::NotFound(format!(
                    "unknown preset '{id}' (available presets: {})",
                    ids.join(", ")
                ))
            })?;
            Some(found.clone())
        }
        None => None,
    };

    let sfx_flavor = match args.sfx.as_deref() {
        Some(raw) => Some(SfxFlavor::from_name(raw).ok_or_else(|| {
            SealBoxError::UnsupportedFormat(format!(
                "invalid --sfx flavor '{raw}' (expected: gui or console)"
            ))
        })?),
        None => None,
    };

    let archive_format = if sfx_flavor.is_some() {
        if let Some(ref fmt_str) = args.format {
            let parsed = ArchiveFormat::from_7z_name(fmt_str);
            if parsed != ArchiveFormat::SevenZip {
                return Err(SealBoxError::UnsupportedFormat(format!(
                    "--sfx only supports 7z format, got '{fmt_str}'"
                )));
            }
        }
        ArchiveFormat::SevenZip
    } else if let Some(fmt_str) = args.format {
        ArchiveFormat::from_7z_name(&fmt_str)
    } else if let Some(ref p) = active_preset {
        p.format.clone()
    } else {
        let inferred = args
            .output
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("7z");
        ArchiveFormat::from_7z_name(inferred)
    };

    let compression_method = match args.method.as_deref() {
        Some(m) => parse_compression_method(m),
        None => active_preset
            .as_ref()
            .map_or(CompressionMethod::Default, |p| p.method.clone()),
    };

    let effective_level = args
        .level
        .unwrap_or_else(|| active_preset.as_ref().map_or(5, |p| p.level));
    let effective_encrypt_headers = args
        .encrypt_headers
        .unwrap_or_else(|| active_preset.as_ref().is_none_or(|p| p.encrypt_headers));
    let effective_solid = args
        .solid
        .unwrap_or_else(|| active_preset.as_ref().is_none_or(|p| p.solid));
    let effective_volume_size = args
        .volume_size
        .or_else(|| active_preset.as_ref().and_then(|p| p.volume_size_bytes));
    let effective_high_speed =
        args.high_speed || active_preset.as_ref().is_some_and(|p| p.high_speed);
    let effective_exclude_junk = args.exclude_os_junk
        || args
            .exclude_junk
            .unwrap_or_else(|| active_preset.as_ref().is_none_or(|p| p.exclude_os_junk));

    let normalized_zip_enc = args
        .zip_encryption
        .as_deref()
        .map(parse_zip_encryption)
        .transpose()?;

    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;

    let filter_opts = FilterOptions {
        exclude_os_junk: effective_exclude_junk,
        exclude_vcs: args.exclude_vcs,
        respect_gitignore: args.respect_gitignore,
        exclude_globs: args.exclude,
        include_globs: Vec::new(),
    };
    let filter = ArchiveFilter::new(filter_opts);
    let mut items = collect_compress_items_filtered(&args.inputs, &filter)?;
    if items.is_empty() {
        return Err(SealBoxError::NotFound(
            "no input items remained after applying filter rules".into(),
        ));
    }

    let engine = load_engine(lib_override)?;
    let mut opts = CompressOptions {
        format: archive_format,
        method: compression_method,
        level: Some(effective_level),
        threads: args.threads,
        password: effective_pwd,
        encrypt_headers: effective_encrypt_headers,
        solid: effective_solid,
        dict_size_bytes: args.dict_size,
        word_size: args.word_size,
        volume_size_bytes: effective_volume_size,
        zip_encryption: normalized_zip_enc,
        comment: args.comment,
        sfx_stub_path: None,
    };

    let effective_deterministic = args.deterministic || args.fixed_mtime.is_some();
    let (_repro_staging_guard, repro_summary) = if effective_deterministic || args.strip_metadata {
        let privacy_opts = PrivacyPackOptions {
            deterministic: effective_deterministic,
            fixed_mtime_unix: args.fixed_mtime.unwrap_or(DEFAULT_FIXED_MTIME_UNIX),
            respect_source_date_epoch: args.fixed_mtime.is_none(),
            strip_os_junk: effective_exclude_junk,
            strip_image_metadata: args.strip_metadata,
            strip_owner_metadata: true,
            sort_entries: effective_deterministic,
        };
        let (prepared_items, staging_guard, summary) =
            prepare_reproducible_items(&items, &privacy_opts)?;
        if prepared_items.is_empty() {
            return Err(SealBoxError::NotFound(
                "no input items remained after privacy/reproducible sanitization".into(),
            ));
        }
        items = prepared_items;
        opts = apply_deterministic_compress_options(&opts, &privacy_opts);
        (staging_guard, Some(summary))
    } else {
        (None, None)
    };

    if let Some(ref summary) = repro_summary {
        if summary.images_stripped_count > 0 {
            println!(
                "Privacy strip: sanitized {} image(s), removed {} metadata byte(s)",
                summary.images_stripped_count, summary.total_metadata_bytes_stripped
            );
        }
        if let Some(mtime) = summary.effective_mtime_unix {
            let src_tag = if summary.used_source_date_epoch {
                " (SOURCE_DATE_EPOCH)"
            } else {
                ""
            };
            println!("Deterministic mode: fixed_mtime={mtime}{src_tag}, threads=1");
        }
    }

    let cancel = CancelToken::new();
    let start = Instant::now();

    reject_if_symlink_or_reparse(&args.output)?;
    if opts.volume_size_bytes.is_some_and(|v| v > 0) {
        let mut vol1_os = args.output.as_os_str().to_os_string();
        vol1_os.push(".001");
        reject_if_symlink_or_reparse(&PathBuf::from(vol1_os))?;
    }

    if let Some(flavor) = sfx_flavor {
        let mut sfx_opts = opts.clone();
        let ordered_items = if effective_high_speed {
            let (compressible, store_only) = partition_for_high_speed(&items);
            let comp_files = compressible.iter().filter(|i| !i.is_dir).count();
            println!(
                "High-speed mode: {comp_files} compressible, {} store-only item(s)",
                store_only.len()
            );
            if comp_files == 0 && !store_only.is_empty() {
                sfx_opts.method = CompressionMethod::Store;
                sfx_opts.level = Some(0);
            }
            let mut combined = compressible;
            combined.extend(store_only);
            combined
        } else {
            items
        };

        let report = create_sfx_archive(
            &engine,
            &args.output,
            &ordered_items,
            &sfx_opts,
            flavor,
            args.sfx_stub.as_deref(),
            true,
            &cancel,
            &|_| {},
        )?;
        println!(
            "Created SFX archive {} ({} item(s), flavor={:?}, stub={} [{} bytes], total={} bytes, verified={}) in {:?}",
            report.output_path.display(),
            ordered_items.len(),
            report.flavor,
            report.stub_path.display(),
            report.stub_size_bytes,
            report.total_size_bytes,
            report.verified,
            start.elapsed()
        );
        return Ok(());
    }

    if effective_high_speed {
        let (compressible, store_only) = partition_for_high_speed(&items);
        let comp_file_count = compressible.iter().filter(|i| !i.is_dir).count();
        println!(
            "High-speed mode: {comp_file_count} compressible, {} store-only item(s)",
            store_only.len()
        );

        if store_only.is_empty() {
            engine.compress(&args.output, &compressible, &opts, &cancel, &|_| {})?;
        } else if comp_file_count == 0 {
            let mut store_opts = opts.clone();
            store_opts.method = CompressionMethod::Store;
            store_opts.level = Some(0);
            engine.compress(&args.output, &items, &store_opts, &cancel, &|_| {})?;
        } else if opts.volume_size_bytes.is_none()
            && matches!(opts.format, ArchiveFormat::SevenZip | ArchiveFormat::Zip)
        {
            // Two-phase high-speed archiving: compress compressible entries first, then append
            // already-compressed/high-entropy files using Store/Copy mode via `update_archive`.
            engine.compress(&args.output, &compressible, &opts, &cancel, &|_| {})?;

            let out_src = ArchiveSource::Path(args.output.to_string_lossy().into_owned());
            let pwd_ref = opts.password.as_ref().map(SecretPassword::expose);
            let existing = engine.list_entries(&out_src, pwd_ref)?;
            let mut ops: Vec<UpdateOperation> =
                existing.iter().map(|e| UpdateOperation::Keep(e.index)).collect();
            for item in &store_only {
                ops.push(UpdateOperation::Add(item.clone()));
            }

            let mut store_opts = opts.clone();
            store_opts.method = CompressionMethod::Store;
            store_opts.level = Some(0);
            store_opts.solid = false;
            store_opts.dict_size_bytes = None;
            store_opts.word_size = None;

            engine.update_archive(
                &args.output,
                &args.output,
                pwd_ref,
                &ops,
                &store_opts,
                &cancel,
                &|_| {},
            )?;
        } else {
            let mut ordered = compressible;
            ordered.extend(store_only);
            engine.compress(&args.output, &ordered, &opts, &cancel, &|_| {})?;
        }
    } else {
        engine.compress(&args.output, &items, &opts, &cancel, &|_| {})?;
    }

    let is_split = opts.volume_size_bytes.is_some();
    let (size, volumes) = measure_output_size(&args.output, is_split);
    if is_split && volumes > 0 {
        println!(
            "Compressed {} item(s) -> {} ({volumes} volume(s), {size} bytes total) in {:?}",
            items.len(),
            args.output.display(),
            start.elapsed()
        );
    } else {
        println!(
            "Compressed {} item(s) -> {} ({size} bytes) in {:?}",
            items.len(),
            args.output.display(),
            start.elapsed()
        );
    }

    Ok(())
}

fn format_diff_json_object(fields: &[(&str, String)]) -> String {
    let mut out = String::from("{\n");
    for (idx, (key, value_json)) in fields.iter().enumerate() {
        out.push_str("  \"");
        out.push_str(key);
        out.push_str("\": ");
        for (line_idx, line) in value_json.lines().enumerate() {
            if line_idx > 0 {
                out.push('\n');
                out.push_str("  ");
            }
            out.push_str(line);
        }
        if idx + 1 < fields.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push('}');
    out
}

fn cmd_diff(lib_override: Option<&Path>, args: DiffArgs) -> Result<()> {
    let engine = load_engine(lib_override)?;
    let left_src = ArchiveSource::Path(args.left);
    let right_src = ArchiveSource::Path(args.right);
    let left_pw = args.left_password.map(SecretPassword::new);
    let right_pw = args.right_password.map(SecretPassword::new);

    let diff_opts = ArchiveDiffOptions {
        ignore_timestamps: args.ignore_timestamps,
        ignore_directories: args.ignore_dirs,
        case_insensitive_paths: args.case_insensitive,
    };

    let report = diff_archives(
        &engine,
        &left_src,
        left_pw.as_ref(),
        &right_src,
        right_pw.as_ref(),
        &diff_opts,
    )?;

    let cancel = CancelToken::new();

    let text_report = match args.text_entry.as_deref() {
        Some(entry_path) => {
            let diff_entry = report.find_entry(entry_path).ok_or_else(|| {
                SealBoxError::NotFound(format!(
                    "entry '{}' not found in either archive",
                    sanitize_for_terminal(entry_path)
                ))
            })?;
            Some(diff_archive_entry_text(
                &engine,
                &left_src,
                left_pw.as_ref(),
                &right_src,
                right_pw.as_ref(),
                diff_entry,
                &TextDiffOptions::default(),
                &cancel,
            )?)
        }
        None => None,
    };

    let extract_summary = match args.extract_changed.as_deref() {
        Some(out_dir) => {
            reject_if_symlink_or_reparse(out_dir)?;
            fs::create_dir_all(out_dir)?;
            let extract_opts = ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            };
            Some(extract_changed_entries(
                &engine,
                &right_src,
                right_pw.as_ref(),
                &report,
                &extract_opts,
                &cancel,
                &|_| {},
            )?)
        }
        None => None,
    };

    if args.json {
        match (&text_report, &extract_summary) {
            (None, None) => {
                println!("{}", sealbox_core::to_json_pretty(&report)?);
            }
            (Some(tr), None) => {
                println!("{}", sealbox_core::to_json_pretty(tr)?);
            }
            (None, Some(ex)) => {
                let json = format_diff_json_object(&[
                    ("diff", sealbox_core::to_json_pretty(&report)?),
                    ("extracted", sealbox_core::to_json_pretty(ex)?),
                ]);
                println!("{json}");
            }
            (Some(tr), Some(ex)) => {
                let json = format_diff_json_object(&[
                    ("diff", sealbox_core::to_json_pretty(&report)?),
                    ("text_diff", sealbox_core::to_json_pretty(tr)?),
                    ("extracted", sealbox_core::to_json_pretty(ex)?),
                ]);
                println!("{json}");
            }
        }
        return Ok(());
    }

    if let Some(ref tr) = text_report {
        for line in tr.to_unified_diff().lines() {
            println!("{}", sanitize_for_terminal(line));
        }
        if tr.is_identical() {
            println!("(entries are identical)");
        }
        if tr.truncated {
            println!(
                "(text diff truncated: left={} lines, right={} lines)",
                tr.left_line_count, tr.right_line_count
            );
        }
    } else {
        let s = &report.summary;
        println!(
            "Diff: {} vs {} (+{} added, -{} removed, ~{} modified, T{} timestamp-only, ={} unchanged)",
            sanitize_for_terminal(&report.left_label),
            sanitize_for_terminal(&report.right_label),
            s.added,
            s.removed,
            s.modified,
            s.timestamp_only,
            s.unchanged
        );
        if !s.has_differences() {
            println!("No differences found.");
        } else {
            for entry in report.differences() {
                let tag = match entry.status {
                    DiffStatus::Added => "+",
                    DiffStatus::Removed => "-",
                    DiffStatus::Modified => "~",
                    DiffStatus::TimestampOnly => "T",
                    DiffStatus::Unchanged => "=",
                };
                let kind = if entry.is_dir { "D" } else { "F" };
                println!(
                    "  [{tag}{kind}] {:>+10}  {}",
                    entry.size_delta_bytes,
                    sanitize_for_terminal(&entry.path)
                );
            }
        }
    }

    if let (Some(ex), Some(out_dir)) = (&extract_summary, args.extract_changed.as_deref()) {
        println!(
            "Extracted {} changed entr(y/ies) ({} bytes) -> {}",
            ex.extracted_indices.len(),
            ex.total_uncompressed_bytes,
            sanitize_for_terminal(&out_dir.display().to_string())
        );
    }

    Ok(())
}

fn cmd_grep(lib_override: Option<&Path>, args: GrepArgs) -> Result<()> {
    let engine = load_engine(lib_override)?;
    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let src = ArchiveSource::Path(args.archive);
    let cancel = CancelToken::new();

    let case_sensitive = !args.ignore_case;
    let query = if args.regex {
        GrepPattern::regex(args.pattern, case_sensitive)
    } else if args.glob {
        GrepPattern::glob(args.pattern, case_sensitive)
    } else {
        GrepPattern::literal(args.pattern, case_sensitive)
    };

    let opts = GrepOptions {
        path_filter: FilterOptions {
            include_globs: args.include,
            exclude_globs: args.exclude,
            ..FilterOptions::default()
        },
        max_matches: args.max_matches,
        context_lines: args.context,
        ..GrepOptions::default()
    };

    let report = grep_archive(
        &engine,
        &src,
        effective_pwd.as_ref(),
        &query,
        &opts,
        &cancel,
        &|_| {},
    )?;

    if args.json {
        println!("{}", sealbox_core::to_json_pretty(&report)?);
        return Ok(());
    }

    for m in &report.matches {
        let safe_path = sanitize_for_terminal(&m.entry_path);
        let before_start = m.line_number.saturating_sub(m.before_context.len());
        for (offset, ctx_line) in m.before_context.iter().enumerate() {
            println!(
                "{safe_path}-{}- {}",
                before_start + offset,
                sanitize_for_terminal(ctx_line)
            );
        }
        println!(
            "{safe_path}:{}:{}: {}",
            m.line_number,
            m.column,
            sanitize_for_terminal(&m.line_text)
        );
        for (offset, ctx_line) in m.after_context.iter().enumerate() {
            println!(
                "{safe_path}-{}- {}",
                m.line_number + 1 + offset,
                sanitize_for_terminal(ctx_line)
            );
        }
    }

    let mut flags = String::new();
    if report.truncated {
        flags.push_str(", truncated");
    }
    if report.cancelled {
        flags.push_str(", cancelled");
    }
    println!(
        "Matches: {} in {} file(s) (scanned={} files / {} bytes, skipped_binary={}, skipped_oversized={}{flags})",
        report.matches.len(),
        report.files_matched,
        report.files_scanned,
        report.bytes_scanned,
        report.files_skipped_binary,
        report.files_skipped_oversized
    );

    Ok(())
}

fn resolve_bench_sample_bytes(sample_mib: Option<u64>, sample_kib: Option<u64>) -> Result<u64> {
    let bytes = match (sample_mib, sample_kib) {
        (Some(mib), None) => mib.checked_mul(1024 * 1024).ok_or_else(|| {
            SealBoxError::LimitExceeded("--sample-mib value overflowed byte size".into())
        })?,
        (None, Some(kib)) => kib.checked_mul(1024).ok_or_else(|| {
            SealBoxError::LimitExceeded("--sample-kib value overflowed byte size".into())
        })?,
        (None, None) => DEFAULT_SAMPLE_BYTES,
        (Some(_), Some(_)) => {
            return Err(SealBoxError::UnsupportedFormat(
                "specify either --sample-mib or --sample-kib, not both".into(),
            ));
        }
    };
    if bytes == 0 {
        return Err(SealBoxError::UnsupportedFormat(
            "benchmark corpus size (--sample-mib / --sample-kib) must be greater than 0".into(),
        ));
    }
    Ok(bytes)
}

fn cmd_bench(lib_override: Option<&Path>, args: BenchArgs) -> Result<()> {
    let sample_bytes = resolve_bench_sample_bytes(args.sample_mib, args.sample_kib)?;
    let engine = load_engine(lib_override)?;
    let cancel = CancelToken::new();
    let cfg = BenchConfig {
        sample_bytes,
        warmup_rounds: args.warmup,
        measured_rounds: args.rounds,
        threads: args.threads,
        probe_candidates: args.probe_candidates,
    };
    let report = run_archive_benchmark(&engine, &cfg, &cancel)?;

    if args.json {
        println!("{}", sealbox_core::to_json_pretty(&report)?);
    } else {
        print!("{}", format_bench_markdown(&report));
    }
    Ok(())
}

fn cmd_update(lib_override: Option<&Path>, args: UpdateArgs) -> Result<()> {
    if args.add.is_empty()
        && args.delete_index.is_empty()
        && args.rename.is_empty()
        && args.output.is_none()
    {
        return Err(SealBoxError::UnsupportedFormat(
            "update requires at least one of --add, --delete-index, --rename, or --output".into(),
        ));
    }

    let delete_set: HashSet<u32> = args.delete_index.into_iter().collect();
    let mut rename_map: BTreeMap<u32, String> = BTreeMap::new();
    for spec in &args.rename {
        let (idx, new_path) = parse_rename_spec(spec)?;
        if delete_set.contains(&idx) {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "entry index {idx} cannot be both deleted and renamed"
            )));
        }
        if rename_map.insert(idx, new_path).is_some() {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "duplicate --rename entry index {idx}"
            )));
        }
    }

    let engine = load_engine(lib_override)?;
    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let src = ArchiveSource::Path(args.archive.to_string_lossy().into_owned());

    let summary = engine.inspect(&src, pwd_ref)?;
    let existing_entries: Vec<ArchiveEntry> = engine.list_entries(&src, pwd_ref)?;
    let valid_indices: HashSet<u32> = existing_entries.iter().map(|e| e.index).collect();

    for &idx in &delete_set {
        if !valid_indices.contains(&idx) {
            return Err(SealBoxError::NotFound(format!(
                "cannot delete index {idx}: entry does not exist in archive"
            )));
        }
    }
    for &idx in rename_map.keys() {
        if !valid_indices.contains(&idx) {
            return Err(SealBoxError::NotFound(format!(
                "cannot rename index {idx}: entry does not exist in archive"
            )));
        }
    }

    let mut ops = Vec::with_capacity(existing_entries.len() + args.add.len());
    let mut kept = 0usize;
    let mut renamed = 0usize;
    let mut deleted = 0usize;

    for entry in &existing_entries {
        if delete_set.contains(&entry.index) {
            deleted += 1;
            continue;
        }
        if let Some(new_path) = rename_map.get(&entry.index) {
            ops.push(UpdateOperation::Rename {
                old_index: entry.index,
                new_path: new_path.clone(),
            });
            renamed += 1;
        } else {
            ops.push(UpdateOperation::Keep(entry.index));
            kept += 1;
        }
    }

    let added_items = if args.add.is_empty() {
        Vec::new()
    } else {
        collect_compress_items(&args.add)?
    };
    let added = added_items.len();
    for item in added_items {
        ops.push(UpdateOperation::Add(item));
    }

    let out_path = args.output.unwrap_or_else(|| args.archive.clone());
    reject_if_symlink_or_reparse(&out_path)?;
    let opts = CompressOptions {
        format: summary.format,
        method: CompressionMethod::Default,
        level: args.level,
        threads: args.threads,
        password: effective_pwd,
        encrypt_headers: summary.has_encrypted_headers,
        solid: summary.is_solid,
        ..CompressOptions::default()
    };

    let cancel = CancelToken::new();
    let start = Instant::now();
    engine.update_archive(
        &args.archive,
        &out_path,
        opts.password.as_ref().map(SecretPassword::expose),
        &ops,
        &opts,
        &cancel,
        &|_| {},
    )?;

    println!(
        "Updated {} -> {} (kept={kept}, renamed={renamed}, deleted={deleted}, added={added}) in {:?}",
        sanitize_for_terminal(&args.archive.display().to_string()),
        sanitize_for_terminal(&out_path.display().to_string()),
        start.elapsed()
    );
    Ok(())
}

fn cmd_convert(lib_override: Option<&Path>, args: ConvertArgs) -> Result<()> {
    let engine = load_engine(lib_override)?;
    let source_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let out_pwd = if args.output_password_stdin {
        let stdin = io::stdin();
        Some(read_secret_line_from_reader(stdin.lock(), "output password")?)
    } else {
        args.output_password.map(SecretPassword::new)
    };

    if source_pwd.is_some() && out_pwd.is_none() {
        eprintln!(
            "Warning: source archive password/keyfile was provided, but --output-password was omitted; converted output archive(s) will be UNENCRYPTED."
        );
    }

    let target_format = ArchiveFormat::from_7z_name(&args.format);
    if target_format.to_7z_name().is_none() {
        return Err(SealBoxError::UnsupportedFormat(format!(
            "unsupported target conversion format '{}'",
            args.format
        )));
    }

    let has_out_pwd = out_pwd.is_some();
    let target_opts = CompressOptions {
        format: target_format,
        method: parse_compression_method(&args.method),
        level: Some(args.level),
        threads: args.threads,
        password: out_pwd,
        encrypt_headers: has_out_pwd,
        solid: args.solid,
        ..CompressOptions::default()
    };

    let cancel = CancelToken::new();
    let start = Instant::now();
    let report = batch_convert_archives(
        &engine,
        &args.inputs,
        &args.output_dir,
        source_pwd.as_ref().map(SecretPassword::expose),
        &target_opts,
        args.delete_originals,
        &cancel,
        &|idx, total, path| {
            eprintln!(
                "[{idx}/{total}] Converting {}...",
                sanitize_for_terminal(&path.display().to_string())
            );
        },
    )?;

    for item in &report.items {
        match (&item.output, &item.error) {
            (Some(out), None) => {
                let del_tag = if item.deleted_original {
                    " [original deleted]"
                } else {
                    ""
                };
                println!(
                    "OK      {} -> {} (verified={}){del_tag}",
                    sanitize_for_terminal(&item.source.display().to_string()),
                    sanitize_for_terminal(&out.display().to_string()),
                    item.verified
                );
            }
            (_, Some(err)) => {
                println!(
                    "FAILED  {} ({})",
                    sanitize_for_terminal(&item.source.display().to_string()),
                    sanitize_for_terminal(err)
                );
            }
            (None, None) => {
                println!(
                    "FAILED  {} (no output produced)",
                    sanitize_for_terminal(&item.source.display().to_string())
                );
            }
        }
    }

    println!(
        "Batch convert finished in {:?}: total={}, succeeded={}, failed={}, deleted_originals={}",
        start.elapsed(),
        report.total,
        report.succeeded,
        report.failed,
        report.deleted_originals
    );

    if report.failed > 0 {
        return Err(SealBoxError::CorruptArchive(format!(
            "{} of {} archive conversion(s) failed",
            report.failed, report.total
        )));
    }

    Ok(())
}

fn cmd_hash(args: HashArgs) -> Result<()> {
    let cancel = CancelToken::new();

    if let Some(manifest_path) = args.verify {
        const MAX_HASH_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
        let content =
            read_regular_file_to_string_bounded(&manifest_path, MAX_HASH_MANIFEST_BYTES)?;
        let hash_algo = match args.algo.as_deref() {
            Some(raw) => {
                let parsed = parse_hash_algorithms(raw)?;
                if parsed.len() != 1 {
                    return Err(SealBoxError::UnsupportedFormat(
                        "--verify requires a single concrete hash algorithm (not 'all')".into(),
                    ));
                }
                parsed[0]
            }
            None => infer_hash_algo_from_manifest_path(&manifest_path),
        };

        let effective_base = args.base_dir.unwrap_or_else(|| {
            manifest_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        });

        let results = verify_manifest(&effective_base, &content, hash_algo, &cancel)?;
        let mut ok_count = 0usize;
        let mut mismatch_count = 0usize;
        let mut missing_count = 0usize;
        let mut error_count = 0usize;

        for item in &results {
            let safe_rel = sanitize_for_terminal(&item.relative_path);
            match &item.status {
                ManifestVerifyStatus::Ok => {
                    ok_count += 1;
                    println!("OK        {safe_rel}");
                }
                ManifestVerifyStatus::Mismatch { actual_hex } => {
                    mismatch_count += 1;
                    println!(
                        "MISMATCH  {safe_rel} (expected {}, actual {actual_hex})",
                        item.expected_hex
                    );
                }
                ManifestVerifyStatus::Missing => {
                    missing_count += 1;
                    println!("MISSING   {safe_rel}");
                }
                ManifestVerifyStatus::Error(msg) => {
                    error_count += 1;
                    println!("ERROR     {safe_rel} ({})", sanitize_for_terminal(msg));
                }
            }
        }

        println!(
            "Verified {} entry(ies) [{}]: {ok_count} ok, {mismatch_count} mismatch, {missing_count} missing, {error_count} error",
            results.len(),
            hash_algo.name()
        );

        if mismatch_count > 0 || missing_count > 0 || error_count > 0 {
            return Err(SealBoxError::CorruptArchive(format!(
                "manifest verification failed ({mismatch_count} mismatch, {missing_count} missing, {error_count} error)"
            )));
        }

        return Ok(());
    }

    if args.files.is_empty() {
        return Err(SealBoxError::NotFound(
            "hash requires one or more input <files...> (or --verify <MANIFEST>)".into(),
        ));
    }

    let algos = parse_hash_algorithms(args.algo.as_deref().unwrap_or("sha256"))?;
    if args.manifest.is_some() && algos.len() != 1 {
        return Err(SealBoxError::UnsupportedFormat(
            "--manifest requires a single concrete hash algorithm (not 'all')".into(),
        ));
    }

    let manifest_dir = args.manifest.as_ref().map(|m| {
        m.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    });
    let mut manifest_entries: Vec<(String, String)> = Vec::new();

    for file in &args.files {
        let report = compute_file_hashes(file, &algos, &cancel, &|_, _| {})?;
        if algos.len() == 1 {
            let hex = &report.digests[0].hex;
            println!("{hex}  {}", file.display());
            if let Some(ref mdir) = manifest_dir {
                let rel = derive_manifest_rel_path(file, mdir);
                manifest_entries.push((hex.clone(), rel));
            }
        } else {
            println!("File: {} ({} bytes)", file.display(), report.bytes_hashed);
            for d in &report.digests {
                println!("  {:<12} {}", d.algorithm.name(), d.hex);
            }
        }
    }

    if let Some(out_path) = args.manifest {
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let formatted = format_manifest(&manifest_entries);
        fs::write(&out_path, formatted)?;
        println!(
            "Wrote manifest ({} entry(ies)) -> {}",
            manifest_entries.len(),
            out_path.display()
        );
    }

    Ok(())
}

fn cmd_par2(action: Par2Action) -> Result<()> {
    let cancel = CancelToken::new();
    match action {
        Par2Action::Create(args) => {
            let args = *args;
            let scheme = parse_par2_volume_scheme(&args.volume_scheme)?;
            let index_path = args
                .output
                .unwrap_or_else(|| default_par2_index_path(&args.inputs[0]));
            let opts = Par2CreateOptions {
                redundancy_percent: args.redundancy,
                slice_size: args.slice_size,
                volume_scheme: scheme,
                threads: args.threads,
            };
            let start = Instant::now();
            let report = create_par2_set(&args.inputs, &index_path, &opts, &cancel)?;
            println!(
                "Created PAR2 recovery set: {} in {:?}",
                report.index_path.display(),
                start.elapsed()
            );
            println!("Recovery Set ID: {}", report.recovery_set_id_hex);
            println!("Slice Size: {} bytes", report.slice_size);
            println!(
                "Slices: {} input, {} recovery ({}%)",
                report.total_input_slices, report.recovery_slices_created, args.redundancy
            );
            println!("Recovery Volumes ({}):", report.volume_paths.len());
            for vol in &report.volume_paths {
                println!("  {}", vol.display());
            }
            Ok(())
        }
        Par2Action::Verify { index } => {
            let report = verify_par2_set(&index, &cancel)?;
            println!("Recovery Set ID: {}", report.recovery_set_id_hex);
            println!("Slice Size: {} bytes", report.slice_size);
            for (name, status) in &report.files {
                let safe_name = sanitize_for_terminal(name);
                match status {
                    Par2FileStatus::Intact => println!("  INTACT   {safe_name}"),
                    Par2FileStatus::Damaged {
                        valid_slices,
                        total_slices,
                    } => {
                        println!(
                            "  DAMAGED  {safe_name} ({valid_slices}/{total_slices} slices valid)"
                        )
                    }
                    Par2FileStatus::Missing { total_slices } => {
                        println!("  MISSING  {safe_name} (0/{total_slices} slices)")
                    }
                }
            }
            println!(
                "Missing Slices: {}, Available Recovery Slices: {}",
                report.missing_slices, report.available_recovery_slices
            );
            println!("All Intact: {}", report.all_intact);
            println!("Repairable: {}", report.repairable);

            if !report.all_intact {
                return Err(SealBoxError::CorruptArchive(format!(
                    "PAR2 verification found {} missing/damaged slice(s) (repairable={})",
                    report.missing_slices, report.repairable
                )));
            }
            Ok(())
        }
        Par2Action::Repair { index } => {
            let start = Instant::now();
            let report = repair_par2_set(&index, &cancel)?;
            println!(
                "PAR2 repair completed in {:?}: {} file(s) repaired, {} slice(s) reconstructed, verified={}",
                start.elapsed(),
                report.repaired_files.len(),
                report.slices_reconstructed,
                report.verified_after_repair
            );
            for name in &report.repaired_files {
                println!("  REPAIRED {}", sanitize_for_terminal(name));
            }
            Ok(())
        }
    }
}

fn cmd_repair(args: RepairArgs) -> Result<()> {
    let start = Instant::now();
    let report = repair_zip(&args.damaged_zip, &args.output)?;
    println!(
        "Repaired ZIP -> {} in {:?}",
        args.output.display(),
        start.elapsed()
    );
    println!("Bytes Scanned: {}", report.bytes_scanned);
    println!("Had Valid EOCD: {}", report.had_valid_eocd);
    println!(
        "Entries: found={}, recovered={}, skipped={}",
        report.entries_found, report.entries_recovered, report.entries_skipped
    );
    for name in &report.recovered_names {
        println!("  [RECOVERED] {}", sanitize_for_terminal(name));
    }
    for warn in &report.warnings {
        println!("  [WARNING]   {}", sanitize_for_terminal(warn));
    }
    Ok(())
}

fn cmd_diagnose_7z(args: Diagnose7zArgs) -> Result<()> {
    let diag = diagnose_7z_header(&args.archive)?;
    println!(
        "Archive: {}",
        sanitize_for_terminal(&args.archive.display().to_string())
    );
    println!("File Size: {} bytes", diag.file_size);
    println!("Has 7z Start Signature: {}", diag.has_start_signature);
    println!(
        "Format Version: {}.{}",
        diag.version_major, diag.version_minor
    );
    println!("Next Header Offset: {}", diag.next_header_offset);
    println!("Next Header Size: {}", diag.next_header_size);
    println!("Appears Truncated: {}", diag.appears_truncated);
    if diag.notes.is_empty() {
        println!("Notes: none (header looks structurally healthy)");
    } else {
        println!("Notes:");
        for note in &diag.notes {
            println!("  - {}", sanitize_for_terminal(note));
        }
    }
    Ok(())
}

fn cmd_recover(lib_override: Option<&Path>, args: RecoverArgs) -> Result<()> {
    let strategy = match (args.mask, args.wordlist) {
        (Some(pattern), None) => RecoveryStrategy::Mask {
            pattern,
            custom_charset: args.custom_charset,
        },
        (None, Some(wordlist_path)) => {
            if args.custom_charset.is_some() {
                return Err(SealBoxError::UnsupportedFormat(
                    "--custom-charset can only be used with --mask".into(),
                ));
            }
            let parsed_rules = parse_recovery_rules(args.rules.as_deref())?;
            RecoveryStrategy::Dictionary {
                wordlist_path,
                rules: parsed_rules,
            }
        }
        (None, None) => {
            return Err(SealBoxError::UnsupportedFormat(
                "recover requires either --mask <PATTERN> or --wordlist <PATH>".into(),
            ));
        }
        (Some(_), Some(_)) => {
            return Err(SealBoxError::UnsupportedFormat(
                "specify either --mask or --wordlist, not both".into(),
            ));
        }
    };

    let engine = load_engine(lib_override)?;
    let src = ArchiveSource::Path(args.archive);
    let cancel = CancelToken::new();

    // If archive headers are unencrypted, target the smallest encrypted entry for fast verification.
    let target_entry_index = engine
        .list_entries(&src, None)
        .ok()
        .and_then(|entries| pick_fastest_probe_entry(&entries));

    let mut cfg = RecoveryConfig::new(strategy);
    cfg.threads = args.threads;
    cfg.checkpoint_path = args.checkpoint;
    cfg.target_entry_index = target_entry_index;

    let quiet = args.quiet;
    let last_report = Mutex::new(Instant::now() - Duration::from_secs(10));
    let outcome = run_password_recovery(&engine, &src, &cfg, &cancel, &|prog| {
        if quiet {
            return;
        }
        let Ok(mut guard) = last_report.lock() else {
            return;
        };
        if guard.elapsed() >= Duration::from_millis(500) {
            *guard = Instant::now();
            let est = prog
                .total_estimated
                .map(|t| format!("/{t}"))
                .unwrap_or_default();
            // SECURITY: `prog.current_sample_masked` only carries `"len=N"`, never plaintext.
            eprintln!(
                "Progress: {}{est} attempts ({:.1}/s, sample {})",
                prog.attempts, prog.attempts_per_sec, prog.current_sample_masked
            );
        }
    })?;

    if let Some(secret) = outcome.found_password {
        if quiet {
            println!(
                "Recovered password: [REDACTED (len={})] ({} attempts in {} ms)",
                secret.expose().chars().count(),
                outcome.attempts,
                outcome.elapsed_ms
            );
        } else {
            // Explicit final recovered result line requested by the user.
            println!("Recovered password: {}", secret.expose());
            eprintln!(
                "Completed in {} attempt(s) ({} ms, resumed_from={})",
                outcome.attempts, outcome.elapsed_ms, outcome.resumed_from
            );
        }
        Ok(())
    } else {
        eprintln!(
            "Password not found after {} attempt(s) in {} ms (cancelled={}, resumed_from={})",
            outcome.attempts, outcome.elapsed_ms, outcome.cancelled, outcome.resumed_from
        );
        Err(SealBoxError::InvalidPassword)
    }
}

fn cmd_preview(lib_override: Option<&Path>, args: PreviewArgs) -> Result<()> {
    let cp_id = parse_codepage(&args.codepage)?;
    let engine = load_engine(lib_override)?;
    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let src = ArchiveSource::Path(args.archive);
    let cancel = CancelToken::new();

    let entries = engine.list_entries(&src, pwd_ref)?;
    let entry = entries
        .iter()
        .find(|e| e.index == args.index)
        .ok_or_else(|| {
            SealBoxError::NotFound(format!("archive entry index {} not found", args.index))
        })?;

    let mut limits = PreviewLimits::default();
    if let Some(cap) = args.max_bytes {
        limits.max_text_bytes = cap;
        limits.max_hex_bytes = usize::try_from(cap).unwrap_or(usize::MAX);
        limits.max_image_compressed_bytes = cap;
    }

    let content =
        preview_archive_entry(&engine, &src, pwd_ref, entry, cp_id, args.hex, &limits, &cancel)?;
    let safe_path = sanitize_for_terminal(&entry.path);

    match content {
        PreviewContent::Text(txt) => {
            println!(
                "Entry #{}: {safe_path} ({} bytes) [Text, encoding={}, lines={}, binary_like={}, truncated={}]",
                entry.index,
                entry.size,
                txt.encoding_used,
                txt.line_count,
                txt.is_binary_like,
                txt.truncated
            );
            for line in txt.content.lines() {
                println!("{}", sanitize_for_terminal(line));
            }
        }
        PreviewContent::Hex(hx) => {
            println!(
                "Entry #{}: {safe_path} ({} bytes) [Hex, previewed={} bytes, truncated={}]",
                entry.index, entry.size, hx.total_bytes_previewed, hx.truncated
            );
            for line in &hx.lines {
                println!("{:08x}  {:<47}  |{}|", line.offset, line.hex, line.ascii);
            }
        }
        PreviewContent::Image(img) => {
            println!(
                "Entry #{}: {safe_path} ({} bytes) [Image]",
                entry.index, entry.size
            );
            println!("Format: {}", img.format_name);
            println!(
                "Dimensions: {}x{} (decoded {}x{}, RGBA8 {} bytes)",
                img.original_width,
                img.original_height,
                img.width,
                img.height,
                img.rgba8.len()
            );
        }
        PreviewContent::ExternalOnly { extension, size } => {
            let ext_display = if extension.is_empty() {
                "(none)".to_string()
            } else {
                format!(".{}", sanitize_for_terminal(&extension))
            };
            println!(
                "Entry #{}: {safe_path} ({size} bytes) [ExternalOnly, extension={ext_display}]",
                entry.index
            );
            println!("Hint: pass --hex to inspect raw bytes in RAM.");
        }
    }

    Ok(())
}

fn cmd_vault(args: VaultArgs) -> Result<()> {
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

fn cmd_presets(action: Option<PresetsAction>) -> Result<()> {
    let store = PresetStore::with_builtins();
    match action.unwrap_or(PresetsAction::List) {
        PresetsAction::List => {
            println!(
                "Built-in SealBox compression presets ({}):",
                store.presets().len()
            );
            for p in store.presets() {
                println!(
                    "  {:<16} {:<22} format={:?} method={:?} level={} solid={} high_speed={} exclude_junk={}",
                    p.id,
                    p.name,
                    p.format,
                    p.method,
                    p.level,
                    p.solid,
                    p.high_speed,
                    p.exclude_os_junk
                );
                println!("      {}", p.description);
            }
            Ok(())
        }
        PresetsAction::ExportScript(args) => {
            let args = *args;
            let dialect = parse_shell_dialect(&args.shell)?;
            let auth = if let Some(vault_path) = args.vault {
                CliAuthHint::Vault(vault_path)
            } else if args.auth_placeholder {
                CliAuthHint::Placeholder
            } else {
                CliAuthHint::None
            };

            let spec = match args.task.trim().to_ascii_lowercase().as_str() {
                "compress" => {
                    let chosen = store.find(&args.preset).ok_or_else(|| {
                        let ids: Vec<&str> =
                            store.presets().iter().map(|p| p.id.as_str()).collect();
                        SealBoxError::NotFound(format!(
                            "unknown preset '{}' (available presets: {})",
                            args.preset,
                            ids.join(", ")
                        ))
                    })?;
                    let out = args.output.unwrap_or_else(|| {
                        PathBuf::from(format!("archive.{}", format_extension(&chosen.format)))
                    });
                    chosen.to_task_spec(out, args.inputs, args.threads)
                }
                "extract" => {
                    let archive = args.inputs.into_iter().next().ok_or_else(|| {
                        SealBoxError::Io(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "export-script --task extract requires an archive input",
                        ))
                    })?;
                    let out_dir = args.output.unwrap_or_else(|| PathBuf::from("./extracted"));
                    TaskSpec::Extract {
                        archive,
                        output_dir: out_dir,
                        smart: args.smart,
                        threads: args.threads,
                        delete_source_after: args.delete_originals,
                    }
                }
                "test" => {
                    let archive = args.inputs.into_iter().next().ok_or_else(|| {
                        SealBoxError::Io(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "export-script --task test requires an archive input",
                        ))
                    })?;
                    TaskSpec::Test {
                        archive,
                        threads: args.threads,
                    }
                }
                "convert" | "batch-convert" => {
                    let chosen = store.find(&args.preset).ok_or_else(|| {
                        let ids: Vec<&str> =
                            store.presets().iter().map(|p| p.id.as_str()).collect();
                        SealBoxError::NotFound(format!(
                            "unknown preset '{}' (available presets: {})",
                            args.preset,
                            ids.join(", ")
                        ))
                    })?;
                    let out_dir = args.output.unwrap_or_else(|| PathBuf::from("./converted"));
                    TaskSpec::BatchConvert {
                        inputs: args.inputs,
                        output_dir: out_dir,
                        target_format: chosen.format.clone(),
                        target_method: chosen.method.clone(),
                        level: chosen.level,
                        solid: chosen.solid,
                        threads: args.threads,
                        delete_originals: args.delete_originals,
                    }
                }
                other => {
                    return Err(SealBoxError::UnsupportedFormat(format!(
                        "unknown export-script task '{other}' (expected: compress, extract, test, convert)"
                    )));
                }
            };

            let script = export_cli_command_with_auth(&spec, dialect, &auth);
            println!("{script}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
