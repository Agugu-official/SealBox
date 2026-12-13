use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "sealbox",
    version,
    about = "SealBox — High-performance archive manager & encrypted password vault CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect archive metadata and entry summary.
    Inspect {
        /// Path to the archive file.
        archive: String,
    },
    /// Extract an archive (optionally probing passwords from the vault).
    Extract {
        /// Path to the archive file.
        archive: String,
        /// Target output directory.
        #[arg(short, long)]
        output: String,
        /// Try candidate passwords from the local encrypted vault.
        #[arg(long)]
        smart_password: bool,
    },
    /// Print workspace core diagnostics & engine ABI info.
    Info,
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Info => {
            println!("SealBox CLI v{}", env!("CARGO_PKG_VERSION"));
            println!("Core: sealbox-core (Rust) + sealbox-engine-7z (C ABI)");
            let probe_tree = sealbox_core::tree::VirtualTree::default();
            println!(
                "Stage 0 skeleton initialized (virtual tree entries: {}). Native 7-Zip backend wiring starts in Stage 1.",
                probe_tree.total_entries()
            );
        }
        Commands::Inspect { archive } => {
            println!("[Stage 1 TODO] Inspect archive: {archive}");
        }
        Commands::Extract {
            archive,
            output,
            smart_password,
        } => {
            println!(
                "[Stage 1 TODO] Extract {archive} -> {output} (smart_password={smart_password})"
            );
        }
    }
}
