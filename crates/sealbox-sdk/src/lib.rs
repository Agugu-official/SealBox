//! High-level archive and vault jobs for native clients.
//!
//! Use the worker module for I/O and long-running tasks. Only domain values,
//! client-managed handles and presentation helpers cross this boundary.

mod diagnostics;
pub mod worker;

/// Whether this SDK was built without unRAR support.
pub const FOSS: bool = cfg!(feature = "foss");
const _: () = assert!(
    FOSS == sealbox_core::FOSS,
    "sealbox-sdk and sealbox-core must use the same foss feature"
);

pub use diagnostics::{is_library_log_target, summarize_error_for_log};
pub use sealbox_core::archive::{
    ArchiveEntry, ArchiveFormat, ArchiveSummary, CancelToken, CompressOptions, CompressionMethod,
    ConflictPolicy, ExtractOptions, ProgressEvent, is_multi_volume_archive,
};
pub use sealbox_core::diff::{
    ArchiveDiffOptions, ArchiveDiffReport, ChangedExtractSummary, DiffStatus,
};
pub use sealbox_core::encoding::{CodepageId, remap_mojibake_entry_name};
pub use sealbox_core::engine::is_nested_archive_entry;
pub use sealbox_core::filter::FilterOptions;
pub use sealbox_core::grep::{GrepPattern, GrepProgress, GrepReport};
pub use sealbox_core::hash::ManifestVerifyStatus;
pub use sealbox_core::par2::{Par2CreateOptions, Par2FileStatus};
pub use sealbox_core::password::{PasswordRecord, SecretPassword};
pub use sealbox_core::preview::{
    DecodedImage, HexPreview, PreviewContent, PreviewLimits, is_likely_text_ext,
    is_supported_image_ext, list_image_entry_indices,
};
pub use sealbox_core::recovery::{RecoveryConfig, RecoveryStrategy, RuleTransform};
pub use sealbox_core::reproducible::ReproduciblePlanSummary;
pub use sealbox_core::security::{
    SecureTempDir, is_safe_path_component, open_regular_file_read_no_follow,
    read_regular_file_to_string_bounded, reject_if_symlink_or_reparse, sanitize_archive_path,
    sanitize_for_terminal, sweep_stale_temp_dirs,
};
pub use sealbox_core::sevenzip::{SevenZipEngine, SevenZipSession};
pub use sealbox_core::sfx::SfxFlavor;
pub use sealbox_core::smart_extract::{SmartExtractMode, derive_archive_stem};
pub use sealbox_core::sync::{KeyringProvider, NoopKeyring};
pub use sealbox_core::task::{
    CliAuthHint, CompressionPreset, PresetStore, ShellDialect, TaskSpec, escape_shell_arg,
    export_cli_command_with_auth, format_extension,
};
pub use sealbox_core::tree::{DirTreeEntry, SortColumn, SortOrder, TreeNode, VirtualTree};
pub use sealbox_core::vault::SqlitePasswordVault;
pub use sealbox_core::vault_import::{VaultImportFormat, VaultImportReport};
pub use sealbox_core::{Result, SealBoxError};
