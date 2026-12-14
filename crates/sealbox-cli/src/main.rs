use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use sealbox_core::{
    archive::{
        ArchiveFormat, CancelToken, CompressOptions, CompressionMethod, ExtractOptions,
        collect_compress_items,
    },
    engine::{ArchiveEngine, ArchiveSource},
    password::{PasswordVault, RankingContext, SecretPassword},
    prober::{pick_fastest_probe_entry, probe_passwords_parallel},
    sevenzip::SevenZipEngine,
    vault::SqlitePasswordVault,
};

#[derive(Debug, Parser)]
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

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print engine diagnostics and number of dynamically discovered archive formats.
    Info,
    /// Inspect archive metadata and entry summary.
    Inspect {
        archive: String,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// List entries inside an archive.
    List {
        archive: String,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Extract an archive (optionally probing passwords from an encrypted vault).
    Extract {
        archive: String,
        #[arg(short, long)]
        output: String,
        #[arg(short, long)]
        password: Option<String>,
        /// Path to encrypted `.sbvault` file for smart password probing.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Master password for unlocking `--vault`.
        #[arg(long)]
        master_password: Option<String>,
        /// Worker threads for decompression / probing (0 = auto).
        #[arg(short = 't', long, default_value_t = 0)]
        threads: u32,
    },
    /// Compress files or directories into a new archive.
    Compress {
        /// Destination archive path (e.g. out.7z, out.zip, out.tar).
        output: PathBuf,
        /// Input files or directories to include.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Target archive format (defaults to inferring from output extension, fallback 7z).
        #[arg(short = 'f', long)]
        format: Option<String>,
        /// Codec method (default, store, lzma2, flzma2, zstd, brotli, lz4, lz5, lizard, deflate).
        #[arg(short = 'm', long, default_value = "default")]
        method: String,
        /// Compression level (0..9, or up to 22 for zstd).
        #[arg(short = 'l', long, default_value_t = 5)]
        level: u32,
        /// Optional password to encrypt the archive.
        #[arg(short, long)]
        password: Option<String>,
        /// Encrypt archive filenames/headers (7z format, enabled by default when password is set).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        encrypt_headers: bool,
        /// Enable solid archive mode (7z format).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        solid: bool,
        /// Worker threads (0 = auto).
        #[arg(short = 't', long, default_value_t = 0)]
        threads: u32,
    },
    /// Manage local encrypted password vault entries.
    Vault {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        master_password: String,
        #[command(subcommand)]
        action: VaultAction,
    },
}

#[derive(Debug, Subcommand)]
enum VaultAction {
    /// Add or update a password entry.
    Add {
        label: String,
        password: String,
        #[arg(long, default_value_t = 0)]
        priority: i32,
        #[arg(long)]
        tag: Vec<String>,
    },
    /// List stored password metadata (never prints plaintext secrets).
    List,
}

fn load_engine(explicit: Option<&PathBuf>) -> sealbox_core::Result<SevenZipEngine> {
    match explicit {
        Some(p) => SevenZipEngine::load(p),
        None => SevenZipEngine::load_auto(),
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> sealbox_core::Result<()> {
    match cli.command {
        Commands::Info => {
            println!("SealBox CLI v{}", env!("CARGO_PKG_VERSION"));
            match load_engine(cli.sevenzip_lib.as_ref()) {
                Ok(engine) => {
                    println!("7-Zip Engine: {}", engine.lib_path().display());
                    println!("Discovered Formats: {}", engine.format_count());
                }
                Err(e) => {
                    println!("7-Zip Engine: not loaded ({e})");
                }
            }
        }
        Commands::Inspect { archive, password } => {
            let engine = load_engine(cli.sevenzip_lib.as_ref())?;
            let src = ArchiveSource::Path(archive);
            let sum = engine.inspect(&src, password.as_deref())?;
            println!("Format: {:?}", sum.format);
            println!("Entries: {}", sum.entry_count);
            println!("Uncompressed: {} bytes", sum.total_uncompressed_size);
            println!("Packed: {} bytes", sum.total_packed_size);
            println!("Encrypted Headers: {}", sum.has_encrypted_headers);
            println!("Encrypted Entries: {}", sum.has_encrypted_entries);
            println!("Solid: {}", sum.is_solid);
        }
        Commands::List {
            archive,
            password,
            limit,
        } => {
            let engine = load_engine(cli.sevenzip_lib.as_ref())?;
            let src = ArchiveSource::Path(archive);
            let entries = engine.list_entries(&src, password.as_deref())?;
            println!("Total entries: {}", entries.len());
            for e in entries.iter().take(limit) {
                let kind = if e.is_dir { "D" } else { "F" };
                let enc = if e.is_encrypted { "*" } else { " " };
                println!("[{kind}{enc}] {:>10}  {}", e.size, e.path);
            }
            if entries.len() > limit {
                println!("... ({} more entries)", entries.len() - limit);
            }
        }
        Commands::Extract {
            archive,
            output,
            password,
            vault,
            master_password,
            threads,
        } => {
            let engine = load_engine(cli.sevenzip_lib.as_ref())?;
            let src = ArchiveSource::Path(archive.clone());
            let cancel = CancelToken::new();

            let mut resolved_password = password;

            if resolved_password.is_none() {
                if let (Some(vault_path), Some(master)) = (vault, master_password) {
                    let start = Instant::now();
                    let db = SqlitePasswordVault::open(&vault_path, &SecretPassword::new(master))?;
                    let now_unix = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let ctx = RankingContext {
                        archive_filename: archive.clone(),
                        source_hint: None,
                        now_unix,
                    };
                    let candidates = db.ranked_probe_candidates(&ctx)?;

                    // If headers are not encrypted, pick the smallest encrypted entry for ultra-fast probing.
                    let target_idx = engine
                        .list_entries(&src, None)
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
                        &engine,
                        &src,
                        &candidates,
                        target_idx,
                        probe_threads,
                        &cancel,
                    )?;

                    if let (Some(rec_id), Some(secret)) =
                        (outcome.matched_record_id, outcome.matched_secret)
                    {
                        let _ = db.record_outcome(rec_id, true, now_unix);
                        println!(
                            "Matched password from vault (record #{}, {} attempts in {:?})",
                            rec_id,
                            outcome.attempts,
                            start.elapsed()
                        );
                        resolved_password = Some(secret.expose().to_string());
                    } else {
                        return Err(sealbox_core::SealBoxError::InvalidPassword);
                    }
                }
            }

            let opts = ExtractOptions {
                output_dir: output.clone(),
                threads,
                ..ExtractOptions::default()
            };

            let start = Instant::now();
            engine.extract(&src, resolved_password.as_deref(), &opts, &cancel, &|_| {})?;
            println!("Extracted to {} in {:?}", output, start.elapsed());
        }
        Commands::Compress {
            output,
            inputs,
            format,
            method,
            level,
            password,
            encrypt_headers,
            solid,
            threads,
        } => {
            let engine = load_engine(cli.sevenzip_lib.as_ref())?;
            let items = collect_compress_items(&inputs)?;

            let fmt_str = format.unwrap_or_else(|| {
                output
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("7z")
                    .to_string()
            });
            let archive_format = ArchiveFormat::from_7z_name(&fmt_str);
            let compression_method = match method.trim().to_ascii_lowercase().as_str() {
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
            };

            let opts = CompressOptions {
                format: archive_format,
                method: compression_method,
                level: Some(level),
                threads,
                password,
                encrypt_headers,
                solid,
            };

            let cancel = CancelToken::new();
            let start = Instant::now();
            engine.compress(&output, &items, &opts, &cancel, &|_| {})?;
            let size = std::fs::metadata(&output).map(|m| m.len()).unwrap_or(0);
            println!(
                "Compressed {} item(s) -> {} ({} bytes) in {:?}",
                items.len(),
                output.display(),
                size,
                start.elapsed()
            );
        }
        Commands::Vault {
            path,
            master_password,
            action,
        } => {
            let db = SqlitePasswordVault::open(&path, &SecretPassword::new(master_password))?;
            match action {
                VaultAction::Add {
                    label,
                    password,
                    priority,
                    tag,
                } => {
                    let id = db.upsert_password(
                        &label,
                        &SecretPassword::new(password),
                        &tag,
                        priority,
                    )?;
                    println!("Saved password entry #{id} ({label})");
                }
                VaultAction::List => {
                    let records = db.list_records()?;
                    for r in records {
                        println!(
                            "#{:<3} {:<20} prio={:<3} ok={} fail={} tags={:?}",
                            r.id, r.label, r.manual_priority, r.success_count, r.failure_count, r.tags
                        );
                    }
                }
            }
        }
    }
    Ok(())
}
