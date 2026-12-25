mod archive;
mod cli;
mod extract;
mod helpers;
mod inspect;
mod tools;
mod vault;

const _: () = assert!(
    cfg!(feature = "foss") == sealbox_core::FOSS,
    "sealbox-cli and sealbox-core must use the same foss feature"
);

#[cfg(test)]
mod tests;

use clap::Parser;
use sealbox_core::{Result, security::sanitize_for_terminal};

use crate::cli::{Cli, Commands};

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
        Commands::Info => inspect::cmd_info(lib_ref),
        Commands::Inspect(args) => inspect::cmd_inspect(lib_ref, *args),
        Commands::List(args) => inspect::cmd_list(lib_ref, *args),
        Commands::Test(args) => inspect::cmd_test(lib_ref, *args),
        Commands::Extract(args) => extract::cmd_extract(lib_ref, *args),
        Commands::BatchExtract(args) => extract::cmd_batch_extract(lib_ref, *args),
        Commands::Compress(args) => archive::cmd_compress(lib_ref, *args),
        Commands::Update(args) => archive::cmd_update(lib_ref, *args),
        Commands::Convert(args) => archive::cmd_convert(lib_ref, *args),
        Commands::Hash(args) => tools::cmd_hash(*args),
        Commands::Par2 { action } => tools::cmd_par2(action),
        Commands::Repair(args) => tools::cmd_repair(*args),
        Commands::Diagnose7z(args) => tools::cmd_diagnose_7z(*args),
        Commands::Recover(args) => tools::cmd_recover(lib_ref, *args),
        Commands::Preview(args) => inspect::cmd_preview(lib_ref, *args),
        Commands::Diff(args) => inspect::cmd_diff(lib_ref, *args),
        Commands::Grep(args) => inspect::cmd_grep(lib_ref, *args),
        Commands::Bench(args) => inspect::cmd_bench(lib_ref, *args),
        Commands::Vault(args) => vault::cmd_vault(*args),
        Commands::Presets { action } => tools::cmd_presets(action),
    }
}
