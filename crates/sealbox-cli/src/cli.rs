use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use sealbox_core::{
    archive::ConflictPolicy,
    bench::{
        DEFAULT_BENCH_THREADS, DEFAULT_MEASURED_ROUNDS, DEFAULT_PROBE_CANDIDATES,
        DEFAULT_WARMUP_ROUNDS,
    },
    grep::DEFAULT_MAX_MATCHES,
    keyfile::DEFAULT_KEYFILE_BYTES,
    recursive::DEFAULT_MAX_RECURSIVE_DEPTH,
    vault_import::VaultImportFormat,
};

#[derive(Parser)]
#[command(
    name = "sealbox",
    version,
    about = "SealBox — High-performance archive manager & encrypted password vault CLI"
)]
pub(crate) struct Cli {
    /// Optional explicit path to 7z.dll / 7z.so / 7z.dylib.
    #[arg(long, global = true)]
    pub(crate) sevenzip_lib: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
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
pub(crate) enum OverwriteMode {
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
pub(crate) enum VaultImportFormatArg {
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
pub(crate) struct InspectArgs {
    pub(crate) archive: String,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    pub(crate) password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    pub(crate) password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    pub(crate) keyfile: Option<PathBuf>,
    /// Legacy filename code page override (e.g. `gbk`, `shift-jis`, `big5`, `utf8`, `936`, `932`).
    #[arg(long = "code-page", alias = "codepage")]
    pub(crate) code_page: Option<String>,
}

#[derive(Args)]
pub(crate) struct ListArgs {
    pub(crate) archive: String,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    pub(crate) password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    pub(crate) password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    pub(crate) keyfile: Option<PathBuf>,
    #[arg(long, default_value_t = 50)]
    pub(crate) limit: usize,
    /// Filename codepage override (auto, utf8, gbk, big5, shift-jis, euc-kr, cp866, win1251, win1252, 936, 932, ...).
    #[arg(long, alias = "code-page", default_value = "auto")]
    pub(crate) codepage: String,
    /// Detect and rank likely filename codepages across archive entries.
    #[arg(long, default_value_t = false)]
    pub(crate) detect_codepage: bool,
}

#[derive(Args)]
pub(crate) struct TestArgs {
    pub(crate) archive: String,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    pub(crate) password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["password", "master_password_stdin"]
    )]
    pub(crate) password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    pub(crate) keyfile: Option<PathBuf>,
    /// Path to encrypted `.sbvault` file for smart password probing.
    #[arg(long)]
    pub(crate) vault: Option<PathBuf>,
    /// Master password for unlocking `--vault` (also reads `SEALBOX_MASTER_PASSWORD` env var).
    #[arg(long)]
    pub(crate) master_password: Option<String>,
    /// Read vault master password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["master_password", "password_stdin"]
    )]
    pub(crate) master_password_stdin: bool,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    pub(crate) threads: u32,
}

#[derive(Args)]
pub(crate) struct ExtractArgs {
    pub(crate) archive: String,
    #[arg(short, long)]
    pub(crate) output: String,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    pub(crate) password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["password", "master_password_stdin"]
    )]
    pub(crate) password_stdin: bool,
    /// Path to encrypted `.sbvault` file for smart password probing.
    #[arg(long)]
    pub(crate) vault: Option<PathBuf>,
    /// Master password for unlocking `--vault` (also reads `SEALBOX_MASTER_PASSWORD` env var).
    #[arg(long)]
    pub(crate) master_password: Option<String>,
    /// Read vault master password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["master_password", "password_stdin"]
    )]
    pub(crate) master_password_stdin: bool,
    /// Worker threads for decompression / probing (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    pub(crate) threads: u32,
    /// Conflict resolution policy when destination files already exist (`overwrite`, `skip`, `rename`, or `overwrite-older`).
    #[arg(long, alias = "conflict", value_enum, default_value = "overwrite")]
    pub(crate) overwrite: OverwriteMode,
    /// Enable Smart Extract (avoids top-level scatter by creating an archive subfolder when needed; default on for `--recursive`).
    #[arg(long, default_value_t = false, conflicts_with = "no_smart")]
    pub(crate) smart: bool,
    /// Disable Smart Extract (extract directly into `--output`; overrides the Smart Extract default in `--recursive` mode).
    #[arg(long, default_value_t = false, conflicts_with = "smart")]
    pub(crate) no_smart: bool,
    /// When `--smart` is enabled, strip a single redundant top-level directory matching the archive stem.
    #[arg(long, default_value_t = false)]
    pub(crate) strip_single_dir: bool,
    /// Skip OS metadata junk entries (`.DS_Store`, `__MACOSX/`, `Thumbs.db`, `desktop.ini`, etc.).
    #[arg(long, default_value_t = false)]
    pub(crate) filter_junk: bool,
    /// Transparently unwrap double-layer `.tar.*` archives (`.tar.gz`, `.tar.zst`, `.tar.xz`, etc.) in one step.
    #[arg(long = "nested", alias = "transparent-nested", default_value_t = false)]
    pub(crate) nested: bool,
    /// Opt-in multi-layer recursive extraction of inner archives (strict extension allowlist, cycle detection, and cross-layer quotas).
    #[arg(long, default_value_t = false)]
    pub(crate) recursive: bool,
    /// Maximum recursion depth beyond the outer archive when `--recursive` is enabled (clamped to 8).
    #[arg(long, default_value_t = DEFAULT_MAX_RECURSIVE_DEPTH)]
    pub(crate) max_depth: u32,
    /// Delete successfully extracted intermediate inner archives when `--recursive` is enabled (never deletes depth-0 outer or multi-volume archives).
    #[arg(long, default_value_t = false)]
    pub(crate) delete_intermediate: bool,
    /// Legacy filename code page override (e.g. `gbk`, `shift-jis`, `big5`, `utf8`, `936`, `932`).
    #[arg(long = "code-page", alias = "codepage")]
    pub(crate) code_page: Option<String>,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    pub(crate) keyfile: Option<PathBuf>,
    /// Maximum total uncompressed bytes allowed (Zip-Bomb guard).
    #[arg(long)]
    pub(crate) max_bytes: Option<u64>,
    /// Delete source archive ONLY after extraction succeeds completely (refused on multi-volume archives).
    #[arg(long, default_value_t = false)]
    pub(crate) delete_source: bool,
    /// Emit machine-readable JSON output (supported for `--recursive` extraction).
    #[arg(long, default_value_t = false)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct BatchExtractArgs {
    /// One or more archive paths to extract (multi-volume siblings are automatically deduplicated).
    #[arg(required = true)]
    pub(crate) archives: Vec<PathBuf>,
    /// Base destination directory for extracted files.
    #[arg(short, long)]
    pub(crate) output: PathBuf,
    /// Enable Smart Extract (avoids top-level scatter by creating an archive subfolder when needed).
    #[arg(long, default_value_t = false)]
    pub(crate) smart: bool,
    /// Transparently unwrap double-layer `.tar.*` archives (`.tar.gz`, `.tar.zst`, etc.) in one step.
    #[arg(long = "nested", alias = "transparent-nested", default_value_t = false)]
    pub(crate) nested: bool,
    /// Skip OS metadata junk entries (`.DS_Store`, `__MACOSX/`, `Thumbs.db`, `desktop.ini`, etc.).
    #[arg(long, default_value_t = false)]
    pub(crate) filter_junk: bool,
    /// Conflict resolution policy (`overwrite`, `skip`, `rename`, or `overwrite-older`).
    #[arg(long = "conflict", alias = "overwrite", value_enum, default_value = "overwrite")]
    pub(crate) conflict: OverwriteMode,
    /// Optional shared archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    pub(crate) password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["password", "master_password_stdin"]
    )]
    pub(crate) password_stdin: bool,
    /// Path to encrypted `.sbvault` file for smart per-archive password probing.
    #[arg(long)]
    pub(crate) vault: Option<PathBuf>,
    /// Master password for unlocking `--vault` (also reads `SEALBOX_MASTER_PASSWORD` env var).
    #[arg(long)]
    pub(crate) master_password: Option<String>,
    /// Read vault master password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["master_password", "password_stdin"]
    )]
    pub(crate) master_password_stdin: bool,
    /// Worker threads for decompression / probing (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    pub(crate) threads: u32,
}

#[derive(Args)]
pub(crate) struct CompressArgs {
    /// Destination archive path (e.g. out.7z, out.zip, out.tar, out.exe with `--sfx`).
    pub(crate) output: PathBuf,
    /// Input files or directories to include.
    #[arg(required = true)]
    pub(crate) inputs: Vec<PathBuf>,
    /// Target archive format (defaults to preset or output extension, fallback 7z).
    #[arg(short = 'f', long)]
    pub(crate) format: Option<String>,
    /// Codec method (default, store, lzma2, flzma2, zstd, brotli, lz4, lz5, lizard, deflate).
    #[arg(short = 'm', long)]
    pub(crate) method: Option<String>,
    /// Compression level (0..9, or up to 22 for zstd; default 5 or preset value).
    #[arg(short = 'l', long)]
    pub(crate) level: Option<u32>,
    /// Optional password to encrypt the archive (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    pub(crate) password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    pub(crate) password_stdin: bool,
    /// Encrypt archive filenames/headers (7z format, default true or preset value).
    #[arg(long, action = clap::ArgAction::Set)]
    pub(crate) encrypt_headers: Option<bool>,
    /// Enable solid archive mode (7z format, default true or preset value).
    #[arg(long, action = clap::ArgAction::Set)]
    pub(crate) solid: Option<bool>,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    pub(crate) threads: u32,
    /// Split multi-volume size in bytes (e.g. 104857600 for 100 MiB).
    #[arg(long)]
    pub(crate) volume_size: Option<u64>,
    /// Compression dictionary size in bytes (e.g. 16777216 for 16 MiB).
    #[arg(long)]
    pub(crate) dict_size: Option<u64>,
    /// Fast-bytes / word size parameter (e.g. 64).
    #[arg(long)]
    pub(crate) word_size: Option<u32>,
    /// ZIP encryption scheme (`AES256` or `ZipCrypto`).
    #[arg(long)]
    pub(crate) zip_encryption: Option<String>,
    /// Optional UTF-8 archive comment (supported for ZIP).
    #[arg(long)]
    pub(crate) comment: Option<String>,
    /// Enable High-Speed Archiving (automatically stores incompressible media/archives without recompression).
    #[arg(long, default_value_t = false)]
    pub(crate) high_speed: bool,
    /// Exclude OS metadata junk (`.DS_Store`, `Thumbs.db`, `__MACOSX`, `desktop.ini`; default true).
    #[arg(long, action = clap::ArgAction::Set)]
    pub(crate) exclude_junk: Option<bool>,
    /// Compatibility alias flag emitted by CLI script exporter (`--exclude-os-junk`).
    #[arg(long, hide = true, default_value_t = false)]
    pub(crate) exclude_os_junk: bool,
    /// Respect `.gitignore` rules while traversing input directories.
    #[arg(long, default_value_t = false)]
    pub(crate) respect_gitignore: bool,
    /// Exclude VCS metadata directories (`.git`, `.svn`, `.hg`).
    #[arg(long, default_value_t = false)]
    pub(crate) exclude_vcs: bool,
    /// Additional glob patterns to exclude (repeatable, e.g. `--exclude "*.log" --exclude "target/"`).
    #[arg(long = "exclude")]
    pub(crate) exclude: Vec<String>,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    pub(crate) keyfile: Option<PathBuf>,
    /// Create a self-extracting 7z archive (`gui` or `console`).
    #[arg(long)]
    pub(crate) sfx: Option<String>,
    /// Optional explicit path to an SFX stub binary or directory containing `7z.sfx` / `7zCon.sfx`.
    #[arg(long)]
    pub(crate) sfx_stub: Option<PathBuf>,
    /// Apply a built-in compression preset by ID (see `sealbox presets`).
    #[arg(long)]
    pub(crate) preset: Option<String>,
    /// Produce bit-reproducible archives (canonical entry order, fixed mtimes, single-threaded encoding).
    #[arg(long, default_value_t = false)]
    pub(crate) deterministic: bool,
    /// Losslessly strip privacy metadata (EXIF/XMP/IPTC/comments/ancillary chunks) from JPEG and PNG inputs.
    #[arg(long, default_value_t = false)]
    pub(crate) strip_metadata: bool,
    /// Fixed Unix timestamp (seconds since 1970-01-01T00:00:00Z) for deterministic archiving (implies `--deterministic`, overrides `SOURCE_DATE_EPOCH`).
    #[arg(long)]
    pub(crate) fixed_mtime: Option<i64>,
}

#[derive(Args)]
pub(crate) struct UpdateArgs {
    /// Existing archive path to update.
    pub(crate) archive: PathBuf,
    /// Add one or more files or directories to the archive (repeatable).
    #[arg(long = "add")]
    pub(crate) add: Vec<PathBuf>,
    /// Delete entries by 0-based archive index (repeatable).
    #[arg(long = "delete-index")]
    pub(crate) delete_index: Vec<u32>,
    /// Rename an entry using `IDX=NEW_PATH` syntax (repeatable).
    #[arg(long = "rename")]
    pub(crate) rename: Vec<String>,
    /// Optional destination path (defaults to in-place atomic update of `<archive>`).
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
    /// Optional password for reading and re-encrypting the archive (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    pub(crate) password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    pub(crate) password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    pub(crate) keyfile: Option<PathBuf>,
    /// Optional compression level override (0..9).
    #[arg(short = 'l', long)]
    pub(crate) level: Option<u32>,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    pub(crate) threads: u32,
}

#[derive(Args)]
pub(crate) struct ConvertArgs {
    /// Input archive files to convert.
    #[arg(required = true)]
    pub(crate) inputs: Vec<PathBuf>,
    /// Output directory for converted archives.
    #[arg(short = 'o', long)]
    pub(crate) output_dir: PathBuf,
    /// Target archive format (e.g. 7z, zip, tar).
    #[arg(short = 'f', long)]
    pub(crate) format: String,
    /// Codec method (default, store, lzma2, flzma2, zstd, brotli, lz4, lz5, lizard, deflate).
    #[arg(short = 'm', long, default_value = "default")]
    pub(crate) method: String,
    /// Compression level (0..9, or up to 22 for zstd).
    #[arg(short = 'l', long, default_value_t = 5)]
    pub(crate) level: u32,
    /// Enable solid archive mode (7z format).
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub(crate) solid: bool,
    /// Optional password for reading source archives (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    pub(crate) password: Option<String>,
    /// Read source archive password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["password", "output_password_stdin"]
    )]
    pub(crate) password_stdin: bool,
    /// Optional password for encrypting converted output archives.
    #[arg(long)]
    pub(crate) output_password: Option<String>,
    /// Read output archive password as a single line from stdin.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["output_password", "password_stdin"]
    )]
    pub(crate) output_password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password`.
    #[arg(long)]
    pub(crate) keyfile: Option<PathBuf>,
    /// Delete original archives ONLY after converted archives pass full integrity verification.
    #[arg(long, default_value_t = false)]
    pub(crate) delete_originals: bool,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    pub(crate) threads: u32,
}

#[derive(Debug, Args)]
pub(crate) struct HashArgs {
    /// Files to hash (required unless `--verify` is provided).
    pub(crate) files: Vec<PathBuf>,
    /// Algorithm (`crc32`, `crc64`, `md5`, `sha1`, `sha256`, `sha512`, `blake2b256`, `blake2b512`, `blake3`, `all`).
    #[arg(short = 'a', long)]
    pub(crate) algo: Option<String>,
    /// Write a GNU coreutils checksum manifest to `<OUT>` (single algorithm only).
    #[arg(long)]
    pub(crate) manifest: Option<PathBuf>,
    /// Verify files listed in a GNU coreutils checksum manifest `<MANIFEST>`.
    #[arg(long)]
    pub(crate) verify: Option<PathBuf>,
    /// Base directory for resolving relative paths during `--verify` (defaults to manifest directory).
    #[arg(long)]
    pub(crate) base_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct RepairArgs {
    /// Path to damaged ZIP archive.
    pub(crate) damaged_zip: PathBuf,
    /// Destination path for the repaired ZIP archive.
    #[arg(short, long)]
    pub(crate) output: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct Diagnose7zArgs {
    /// Path to the 7z archive to inspect.
    pub(crate) archive: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct RecoverArgs {
    /// Archive to recover password for.
    pub(crate) archive: String,
    /// Mask pattern (e.g. `?d?d?d?d`, `key?l?l`; placeholders: ?l ?u ?d ?s ?a ?1 ??).
    #[arg(long, conflicts_with = "wordlist")]
    pub(crate) mask: Option<String>,
    /// Custom character set for `?1` placeholder in `--mask`.
    #[arg(long)]
    pub(crate) custom_charset: Option<String>,
    /// Wordlist path for streamed dictionary attack.
    #[arg(long, conflicts_with = "mask")]
    pub(crate) wordlist: Option<PathBuf>,
    /// Enable dictionary mutation rules (`--rules` for all, or `--rules=asis,lower,upper,cap,rev,leet`).
    #[arg(
        long,
        conflicts_with = "mask",
        num_args = 0..=1,
        default_missing_value = "all",
        require_equals = true
    )]
    pub(crate) rules: Option<String>,
    /// Optional atomic JSON checkpoint path for pause/resume.
    #[arg(long)]
    pub(crate) checkpoint: Option<PathBuf>,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    pub(crate) threads: usize,
    /// Suppress progress and hide the result even on a terminal.
    /// Redirected and piped output is always redacted.
    #[arg(short = 'q', long, default_value_t = false)]
    pub(crate) quiet: bool,
}

#[derive(Args)]
pub(crate) struct PreviewArgs {
    /// Archive path to read from.
    pub(crate) archive: String,
    /// 0-based archive entry index to preview.
    #[arg(short = 'i', long)]
    pub(crate) index: u32,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short, long)]
    pub(crate) password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    pub(crate) password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    pub(crate) keyfile: Option<PathBuf>,
    /// Force hexadecimal dump preview mode.
    #[arg(long, default_value_t = false)]
    pub(crate) hex: bool,
    /// Codepage override for text decoding (auto, utf8, gbk, big5, shift-jis, euc-kr, cp866, win1251, win1252).
    #[arg(long, default_value = "auto")]
    pub(crate) codepage: String,
    /// Maximum bytes to buffer into RAM for this preview.
    #[arg(long)]
    pub(crate) max_bytes: Option<u64>,
}

#[derive(Args)]
pub(crate) struct DiffArgs {
    /// Baseline (left) archive path.
    pub(crate) left: String,
    /// Target (right) archive path.
    pub(crate) right: String,
    /// Optional password for the left archive.
    #[arg(long)]
    pub(crate) left_password: Option<String>,
    /// Optional password for the right archive.
    #[arg(long)]
    pub(crate) right_password: Option<String>,
    /// Ignore modification timestamps when comparing entries.
    #[arg(long, default_value_t = false)]
    pub(crate) ignore_timestamps: bool,
    /// Omit explicit directory entries from comparison.
    #[arg(long = "ignore-dirs", alias = "ignore-directories", default_value_t = false)]
    pub(crate) ignore_dirs: bool,
    /// Match archive paths case-insensitively.
    #[arg(long, default_value_t = false)]
    pub(crate) case_insensitive: bool,
    /// Compute an in-memory bounded unified text diff for a single archive entry path.
    #[arg(long)]
    pub(crate) text_entry: Option<String>,
    /// Extract ONLY `Added` and `Modified` entries from the right archive into `<OUTPUT_DIR>`.
    #[arg(long)]
    pub(crate) extract_changed: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long, default_value_t = false)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct GrepArgs {
    /// Search pattern (literal substring by default, or use `--regex` / `--glob`).
    pub(crate) pattern: String,
    /// Archive path to search in memory.
    pub(crate) archive: String,
    /// Interpret `<PATTERN>` as a ReDoS-safe regular expression.
    #[arg(long, default_value_t = false, conflicts_with = "glob")]
    pub(crate) regex: bool,
    /// Interpret `<PATTERN>` as a wildcard glob (`*`, `?`, `[a-z]`).
    #[arg(long, default_value_t = false, conflicts_with = "regex")]
    pub(crate) glob: bool,
    /// Case-insensitive matching.
    #[arg(short = 'i', long, default_value_t = false)]
    pub(crate) ignore_case: bool,
    /// Only search archive entries matching these path globs (repeatable).
    #[arg(long = "include")]
    pub(crate) include: Vec<String>,
    /// Skip archive entries matching these path globs (repeatable).
    #[arg(long = "exclude")]
    pub(crate) exclude: Vec<String>,
    /// Maximum total matches collected across the archive.
    #[arg(long, default_value_t = DEFAULT_MAX_MATCHES)]
    pub(crate) max_matches: usize,
    /// Number of surrounding context lines to capture before and after each match.
    #[arg(short = 'C', long, default_value_t = 0)]
    pub(crate) context: usize,
    /// Optional archive password (also reads `SEALBOX_PASSWORD` env var).
    #[arg(short = 'p', long)]
    pub(crate) password: Option<String>,
    /// Read archive password as a single line from stdin.
    #[arg(long, default_value_t = false, conflicts_with = "password")]
    pub(crate) password_stdin: bool,
    /// Optional 2FA keyfile combined with `--password` (or keyfile-only).
    #[arg(long)]
    pub(crate) keyfile: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long, default_value_t = false)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct BenchArgs {
    /// Deterministic synthetic corpus size in MiB (conflicts with `--sample-kib`; default 2 MiB).
    #[arg(long, conflicts_with = "sample_kib")]
    pub(crate) sample_mib: Option<u64>,
    /// Deterministic synthetic corpus size in KiB (for fast smoke/CI runs; conflicts with `--sample-mib`).
    #[arg(long, conflicts_with = "sample_mib")]
    pub(crate) sample_kib: Option<u64>,
    /// Number of steady-state measured rounds pooled into statistics.
    #[arg(long, default_value_t = DEFAULT_MEASURED_ROUNDS)]
    pub(crate) rounds: usize,
    /// Number of warmup rounds retained separately before steady-state measurement.
    #[arg(long, default_value_t = DEFAULT_WARMUP_ROUNDS)]
    pub(crate) warmup: usize,
    /// Worker threads locked across all benchmark cases (0 = auto-detect logical CPUs once).
    #[arg(short = 't', long, default_value_t = DEFAULT_BENCH_THREADS)]
    pub(crate) threads: u32,
    /// Number of deterministic password candidates evaluated per password-probe round.
    #[arg(long, default_value_t = DEFAULT_PROBE_CANDIDATES)]
    pub(crate) probe_candidates: usize,
    /// Emit machine-readable JSON report instead of Markdown.
    #[arg(long, default_value_t = false)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct VaultArgs {
    /// Path to the `.sbvault` database file (required for add, list, delete, rekey, import, sync).
    #[arg(long, global = true)]
    pub(crate) path: Option<PathBuf>,
    /// Master password for unlocking `--path` (required for add, list, delete, rekey, import, sync; also reads `SEALBOX_MASTER_PASSWORD` env var).
    #[arg(long, global = true)]
    pub(crate) master_password: Option<String>,
    /// Read vault master password as a single line from stdin.
    #[arg(
        long,
        global = true,
        default_value_t = false,
        conflicts_with = "master_password"
    )]
    pub(crate) master_password_stdin: bool,
    #[command(subcommand)]
    pub(crate) action: VaultAction,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Par2Action {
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
pub(crate) struct Par2CreateArgs {
    /// Input files to protect with PAR2 parity data.
    #[arg(required = true)]
    pub(crate) inputs: Vec<PathBuf>,
    /// Output `.par2` index file path (defaults to `<first_input>.par2`).
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
    /// Parity redundancy percentage (1..=50).
    #[arg(
        short = 'r',
        long,
        default_value_t = 10,
        value_parser = clap::value_parser!(u8).range(1..=50)
    )]
    pub(crate) redundancy: u8,
    /// Optional explicit slice size in bytes (must be > 0 and divisible by 4).
    #[arg(short = 's', long)]
    pub(crate) slice_size: Option<u64>,
    /// Recovery volume partitioning scheme (`exponential`, `single`, or `uniform:<BLOCKS>`).
    #[arg(long, default_value = "exponential")]
    pub(crate) volume_scheme: String,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    pub(crate) threads: usize,
}

#[derive(Subcommand)]
pub(crate) enum VaultAction {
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
pub(crate) enum PresetsAction {
    /// List all built-in compression presets.
    List,
    /// Export a shell-escaped PowerShell or POSIX Bash/sh CLI command or script.
    #[command(name = "export-script")]
    ExportScript(Box<ExportScriptArgs>),
}

#[derive(Debug, Args)]
pub(crate) struct ExportScriptArgs {
    /// Task type to export (`compress`, `extract`, `test`, `convert`).
    #[arg(long, default_value = "compress")]
    pub(crate) task: String,
    /// Built-in preset ID (used for `compress` and `convert` tasks).
    #[arg(long, default_value = "balanced-7z")]
    pub(crate) preset: String,
    /// Target shell dialect (`powershell` / `ps1` or `bash` / `sh` / `posix`).
    #[arg(short = 's', long, default_value = "powershell")]
    pub(crate) shell: String,
    /// Output archive path (for `compress`) or output directory (for `extract` / `convert`).
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
    /// Input files, directories, or archives for the exported command.
    #[arg(required = true)]
    pub(crate) inputs: Vec<PathBuf>,
    /// Worker threads (0 = auto).
    #[arg(short = 't', long, default_value_t = 0)]
    pub(crate) threads: u32,
    /// Enable Smart Extract flag when `--task extract`.
    #[arg(long, default_value_t = false)]
    pub(crate) smart: bool,
    /// Emit delete-originals / delete-source flag for `convert` or `extract`.
    #[arg(long, default_value_t = false)]
    pub(crate) delete_originals: bool,
    /// Optional encrypted `.sbvault` path hint (never embeds plaintext passwords).
    #[arg(long)]
    pub(crate) vault: Option<PathBuf>,
    /// Emit a non-secret placeholder authentication flag (`<PASSWORD>` / `<VAULT_PATH>`).
    #[arg(long, default_value_t = false)]
    pub(crate) auth_placeholder: bool,
}
