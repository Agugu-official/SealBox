//! Self-Extracting Archive (SFX) orchestration for SealBox.
//!
//! Wraps the native 7-Zip engine's [`CompressOptions::sfx_stub_path`] support with:
//! - typed SFX stub flavor selection ([`SfxFlavor::Gui`] / [`SfxFlavor::Console`]),
//! - deterministic stub discovery across explicit paths, environment overrides, executable
//!   directory, and workspace build output directories ([`find_sfx_stub`]),
//! - pre-flight stub validation against empty, oversized, or non-executable files
//!   ([`validate_sfx_stub`]), and
//! - end-to-end single-volume 7z SFX creation with optional post-build magic-header and
//!   [`ArchiveEngine::test_archive`] verification ([`create_sfx_archive`]).

use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::archive::{ArchiveFormat, CancelToken, CompressItem, CompressOptions, ProgressEvent};
use crate::engine::{ArchiveEngine, ArchiveSource};
use crate::password::SecretPassword;
use crate::{Result, SealBoxError};

/// Environment variable specifying a directory searched for SFX stub binaries (`7z.sfx`, `7zCon.sfx`).
pub const SFX_DIR_ENV_VAR: &str = "SEALBOX_SFX_DIR";

/// Upper sanity cap on SFX stub size (4 MiB).
///
/// Upstream 7-Zip SFX modules are typically 200-500 KiB; rejecting stubs at or above 4 MiB
/// prevents accidentally prepending an unrelated large binary and stays comfortably below
/// upstream 7-Zip's 8 MiB SFX signature scan budget.
pub const MAX_SFX_STUB_BYTES: u64 = 4 * 1024 * 1024;

const PE_MAGIC: &[u8] = b"MZ";

#[cfg(target_os = "linux")]
const ELF_MAGIC: &[u8] = b"\x7fELF";

/// Target self-extracting stub flavor bundled into the output executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SfxFlavor {
    /// Windows GUI self-extractor (`7z.sfx`).
    #[default]
    Gui,
    /// Console self-extractor (`7zCon.sfx`), ideal for scripted and CI E2E workflows.
    Console,
}

impl SfxFlavor {
    /// Returns the canonical 7-Zip SFX stub filename for this flavor.
    pub fn stub_filename(&self) -> &'static str {
        match self {
            Self::Gui => "7z.sfx",
            Self::Console => "7zCon.sfx",
        }
    }

    /// Parses a flavor identifier or stub filename (case-insensitive, whitespace-trimmed).
    ///
    /// Recognized values:
    /// - [`SfxFlavor::Gui`]: `"gui"`, `"win"`, `"windows"`, `"7z.sfx"`, `"7z"`, `"sfxwin"`
    /// - [`SfxFlavor::Console`]: `"console"`, `"con"`, `"cli"`, `"7zcon.sfx"`, `"7zcon"`, `"sfxcon"`
    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "gui" | "win" | "windows" | "7z.sfx" | "7z" | "sfxwin" => Some(Self::Gui),
            "console" | "con" | "cli" | "7zcon.sfx" | "7zcon" | "sfxcon" => Some(Self::Console),
            _ => None,
        }
    }
}

/// Summary report returned after creating a self-extracting archive via [`create_sfx_archive`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SfxBuildReport {
    /// Final path of the generated self-extracting archive.
    pub output_path: PathBuf,
    /// Resolved path of the SFX stub binary prepended to the archive.
    pub stub_path: PathBuf,
    /// Size of the validated SFX stub in bytes.
    pub stub_size_bytes: u64,
    /// Total size of the generated self-extracting archive on disk in bytes.
    pub total_size_bytes: u64,
    /// Selected SFX flavor.
    pub flavor: SfxFlavor,
    /// Whether post-build verification (output magic header + [`ArchiveEngine::test_archive`]) succeeded.
    pub verified: bool,
}

/// Locates an SFX stub binary for `flavor`.
///
/// Search precedence:
/// 1. `explicit_path` (either a direct stub file path or a directory containing `flavor.stub_filename()`);
///    if `Some` is provided and does not resolve to an existing file, returns [`SealBoxError::NotFound`]
///    immediately without silently falling back to ambient locations.
/// 2. `SEALBOX_SFX_DIR` environment variable directory (`<dir>/<stub_filename>`)
/// 3. Current executable directory (`<exe_dir>/<stub_filename>`)
/// 4. `<workspace>/build/native/<subdir>/<stub_filename>` for up to 4 non-root ancestors of
///    `exe_dir` containing `Cargo.toml` (mirrors the native 7-Zip library discovery in
///    `sevenzip.rs`, so `target/{debug,release}/sealbox-desktop.exe` launched from Explorer
///    still finds workspace-built stubs)
/// 5. `<cwd>/build/native/<subdir>/<stub_filename>`
/// 6. `<cwd>/<stub_filename>`
///
/// `<subdir>` walks host OS/arch first — e.g. `linux-x64`, `linux-arm64`, `macos-arm64`,
/// `macos-x64`, `win-x64`, `win-arm64` — followed by cross-build Windows stub directories
/// `win-x64` / `win-arm64` on Unix hosts. `foss` builds prefer each `<subdir>-foss` directory
/// (produced by `scripts/build-7z.{ps1,sh} --foss`) ahead of its full counterpart; SFX stubs
/// only carry 7z decoders (no UnRAR code), so the full-directory fallback stays license-clean.
pub fn find_sfx_stub(flavor: SfxFlavor, explicit_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(explicit) = explicit_path {
        return resolve_explicit_stub(flavor, explicit);
    }

    let env_dir = std::env::var_os(SFX_DIR_ENV_VAR)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let cwd = std::env::current_dir().ok();

    find_sfx_stub_with_context(
        flavor,
        None,
        env_dir.as_deref(),
        exe_dir.as_deref(),
        cwd.as_deref(),
    )
}

fn resolve_explicit_stub(flavor: SfxFlavor, explicit: &Path) -> Result<PathBuf> {
    if explicit.as_os_str().is_empty() {
        return Err(SealBoxError::NotFound(
            "explicit SFX stub path cannot be empty".into(),
        ));
    }

    if explicit.is_file() {
        return Ok(explicit.to_path_buf());
    }

    if explicit.is_dir() {
        let nested = explicit.join(flavor.stub_filename());
        if nested.is_file() {
            return Ok(nested);
        }
        return Err(SealBoxError::NotFound(format!(
            "explicit SFX stub directory '{}' does not contain '{}'",
            explicit.display(),
            flavor.stub_filename()
        )));
    }

    Err(SealBoxError::NotFound(format!(
        "explicit SFX stub not found: {}",
        explicit.display()
    )))
}

/// Upper bound on `exe_dir` ancestors probed for a `Cargo.toml` workspace root (matches the
/// native library discovery depth in `sevenzip.rs`, covering `target/<triple>/release/deps`).
const EXE_ANCESTOR_WORKSPACE_DEPTH: usize = 4;

fn native_stub_subdirs_for(target_os: &str, target_arch: &str, foss: bool) -> Vec<String> {
    let base = native_stub_base_subdirs_for(target_os, target_arch);
    let mut subdirs = Vec::with_capacity(base.len() * if foss { 2 } else { 1 });
    for subdir in base {
        if foss {
            subdirs.push(format!("{subdir}-foss"));
        }
        subdirs.push((*subdir).to_string());
    }
    subdirs
}

fn native_stub_base_subdirs_for(target_os: &str, target_arch: &str) -> &'static [&'static str] {
    match (target_os, target_arch) {
        ("windows", "aarch64") => &["win-arm64", "win-x64"],
        ("windows", _) => &["win-x64", "win-arm64"],
        ("linux", "aarch64") => &["linux-arm64", "linux-x64", "win-x64", "win-arm64"],
        ("linux", _) => &["linux-x64", "linux-arm64", "win-x64", "win-arm64"],
        ("macos", "aarch64") => &["macos-arm64", "macos-x64", "win-x64", "win-arm64"],
        ("macos", _) => &["macos-x64", "macos-arm64", "win-x64", "win-arm64"],
        _ => &["win-x64", "win-arm64"],
    }
}

fn find_sfx_stub_with_context(
    flavor: SfxFlavor,
    explicit_path: Option<&Path>,
    env_sfx_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<PathBuf> {
    find_sfx_stub_with_target(
        flavor,
        explicit_path,
        env_sfx_dir,
        exe_dir,
        cwd,
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg!(feature = "foss"),
    )
}

fn is_cargo_workspace_root(dir: &Path) -> bool {
    dir.parent().is_some() && dir.join("Cargo.toml").is_file()
}

#[allow(clippy::too_many_arguments)]
fn find_sfx_stub_with_target(
    flavor: SfxFlavor,
    explicit_path: Option<&Path>,
    env_sfx_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    cwd: Option<&Path>,
    target_os: &str,
    target_arch: &str,
    foss: bool,
) -> Result<PathBuf> {
    if let Some(explicit) = explicit_path {
        return resolve_explicit_stub(flavor, explicit);
    }

    let stub_name = flavor.stub_filename();
    let subdirs = native_stub_subdirs_for(target_os, target_arch, foss);
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut push_unique = |path: PathBuf| {
        if !candidates.contains(&path) {
            candidates.push(path);
        }
    };

    if let Some(dir) = env_sfx_dir.filter(|d| !d.as_os_str().is_empty()) {
        push_unique(dir.join(stub_name));
    }

    if let Some(dir) = exe_dir.filter(|d| !d.as_os_str().is_empty()) {
        push_unique(dir.join(stub_name));

        for ancestor in dir.ancestors().skip(1).take(EXE_ANCESTOR_WORKSPACE_DEPTH) {
            if !is_cargo_workspace_root(ancestor) {
                continue;
            }
            let native_root = ancestor.join("build").join("native");
            for subdir in &subdirs {
                push_unique(native_root.join(subdir).join(stub_name));
            }
        }
    }

    if let Some(cwd_dir) = cwd.filter(|d| !d.as_os_str().is_empty()) {
        let native_root = cwd_dir.join("build").join("native");
        for subdir in &subdirs {
            push_unique(native_root.join(subdir).join(stub_name));
        }
        push_unique(cwd_dir.join(stub_name));
    }

    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(candidate.clone());
        }
    }

    Err(SealBoxError::NotFound(format!(
        "SFX stub '{}' not found (searched {} locations; set {} or build stubs under build/native/<os>-<arch>, e.g. scripts/build-7z.ps1 -BuildSfx)",
        stub_name,
        candidates.len(),
        SFX_DIR_ENV_VAR
    )))
}

/// Validates an SFX stub binary and returns its size in bytes.
///
/// Checks that `stub_path`:
/// - exists and is a regular file,
/// - is non-empty and strictly smaller than [`MAX_SFX_STUB_BYTES`] (4 MiB), and
/// - begins with a recognized executable header (`b"MZ"` for PE stubs, or `b"\x7fELF"` on Linux).
pub fn validate_sfx_stub(stub_path: &Path) -> Result<u64> {
    let (size, _magic) = validate_sfx_stub_with_magic(stub_path)?;
    Ok(size)
}

fn validate_sfx_stub_with_magic(stub_path: &Path) -> Result<(u64, &'static [u8])> {
    let meta = fs::metadata(stub_path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            SealBoxError::NotFound(format!("SFX stub not found: {}", stub_path.display()))
        } else {
            SealBoxError::Io(err)
        }
    })?;

    if !meta.is_file() {
        return Err(SealBoxError::UnsupportedFormat(format!(
            "SFX stub path is not a regular file: {}",
            stub_path.display()
        )));
    }

    let size = meta.len();
    if size == 0 {
        return Err(SealBoxError::UnsupportedFormat(format!(
            "SFX stub is empty: {}",
            stub_path.display()
        )));
    }

    if size >= MAX_SFX_STUB_BYTES {
        return Err(SealBoxError::LimitExceeded(format!(
            "SFX stub ({size} bytes) must be smaller than {MAX_SFX_STUB_BYTES} bytes: {}",
            stub_path.display()
        )));
    }

    let (header, read_len) = read_magic_header(stub_path)?;
    let magic = detect_stub_magic(&header[..read_len]).ok_or_else(|| {
        #[cfg(target_os = "linux")]
        let expected = "PE 'MZ' or ELF '\\x7fELF'";
        #[cfg(not(target_os = "linux"))]
        let expected = "PE 'MZ'";

        SealBoxError::UnsupportedFormat(format!(
            "invalid SFX stub header (expected {expected}): {}",
            stub_path.display()
        ))
    })?;

    Ok((size, magic))
}

fn detect_stub_magic(header: &[u8]) -> Option<&'static [u8]> {
    if header.starts_with(PE_MAGIC) {
        return Some(PE_MAGIC);
    }

    #[cfg(target_os = "linux")]
    if header.starts_with(ELF_MAGIC) {
        return Some(ELF_MAGIC);
    }

    None
}

fn read_magic_header_from_file(mut file: std::fs::File) -> Result<([u8; 4], usize)> {
    let mut header = [0u8; 4];
    let mut total_read = 0usize;
    while total_read < header.len() {
        match file.read(&mut header[total_read..]) {
            Ok(0) => break,
            Ok(n) => total_read += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(SealBoxError::Io(err)),
        }
    }
    Ok((header, total_read))
}

fn read_magic_header(path: &Path) -> Result<([u8; 4], usize)> {
    let file = crate::security::open_regular_file_read_nonblock(path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            SealBoxError::NotFound(format!("file not found: {}", path.display()))
        } else {
            SealBoxError::Io(err)
        }
    })?;
    read_magic_header_from_file(file)
}

fn read_magic_header_no_follow(path: &Path) -> Result<([u8; 4], usize)> {
    let file = crate::security::open_regular_file_read_no_follow(path)?;
    read_magic_header_from_file(file)
}

/// Builds a self-extracting 7z archive (`*.exe` / SFX) using the supplied [`ArchiveEngine`].
///
/// Behavior:
/// 1. Rejects multi-volume configurations (`base_options.volume_size_bytes.is_some()`).
/// 2. Resolves the SFX stub via [`find_sfx_stub`] and validates it via [`validate_sfx_stub`].
/// 3. Forces `format = ArchiveFormat::SevenZip` and sets `sfx_stub_path = Some(stub_path)`.
/// 4. Delegates archive creation to [`ArchiveEngine::compress`].
/// 5. When `verify_after_build` is `true`, verifies that `output_exe` begins with the validated
///    stub magic header and passes [`ArchiveEngine::test_archive`].
#[allow(clippy::too_many_arguments)]
pub fn create_sfx_archive(
    engine: &dyn ArchiveEngine,
    output_exe: &Path,
    items: &[CompressItem],
    base_options: &CompressOptions,
    flavor: SfxFlavor,
    explicit_stub: Option<&Path>,
    verify_after_build: bool,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<SfxBuildReport> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    if output_exe.as_os_str().is_empty() {
        return Err(SealBoxError::UnsafePath(
            "SFX output path cannot be empty".into(),
        ));
    }

    if base_options.volume_size_bytes.is_some() {
        return Err(SealBoxError::UnsupportedFormat(
            "SFX archives cannot be multi-volume (volume_size_bytes must be None)".into(),
        ));
    }

    crate::security::reject_if_symlink_or_reparse(output_exe)?;

    let stub_path = find_sfx_stub(flavor, explicit_stub)?;
    let (stub_size_bytes, expected_magic) = validate_sfx_stub_with_magic(&stub_path)?;

    let mut effective_options = base_options.clone();
    effective_options.format = ArchiveFormat::SevenZip;
    effective_options.sfx_stub_path = Some(stub_path.clone());
    effective_options.volume_size_bytes = None;

    engine.compress(output_exe, items, &effective_options, cancel, on_progress)?;

    let out_meta = fs::symlink_metadata(output_exe).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            SealBoxError::NotFound(format!(
                "SFX output archive was not created: {}",
                output_exe.display()
            ))
        } else {
            SealBoxError::Io(err)
        }
    })?;

    if crate::security::is_symlink_or_reparse(&out_meta) {
        return Err(SealBoxError::UnsafePath(format!(
            "SFX output path is a symlink or reparse point: {}",
            output_exe.display()
        )));
    }

    if !out_meta.is_file() {
        return Err(SealBoxError::CorruptArchive(format!(
            "SFX output path is not a regular file: {}",
            output_exe.display()
        )));
    }

    let total_size_bytes = out_meta.len();

    if verify_after_build {
        let verify_res = (|| -> Result<()> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }

            let (out_header, out_read) = read_magic_header_no_follow(output_exe)?;
            if out_read < expected_magic.len()
                || &out_header[..expected_magic.len()] != expected_magic
            {
                return Err(SealBoxError::CorruptArchive(format!(
                    "SFX output does not begin with expected stub magic header: {}",
                    output_exe.display()
                )));
            }

            let output_str = output_exe
                .to_str()
                .ok_or_else(|| SealBoxError::UnsafePath(output_exe.display().to_string()))?;
            let source = ArchiveSource::Path(output_str.to_string());

            engine.test_archive(
                &source,
                effective_options
                    .password
                    .as_ref()
                    .map(SecretPassword::expose),
                effective_options.threads,
                cancel,
                on_progress,
            )
        })();
        if let Err(err) = verify_res {
            let _ = fs::remove_file(output_exe);
            return Err(err);
        }
    }

    Ok(SfxBuildReport {
        output_path: output_exe.to_path_buf(),
        stub_path,
        stub_size_bytes,
        total_size_bytes,
        flavor,
        verified: verify_after_build,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs::File;
    use std::io::Write;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::archive::{ArchiveEntry, ArchiveSummary, ExtractOptions};

    static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "sealbox_sfx_{label}_{}_{seq}_{nanos}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create test temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_synthetic_pe_stub(path: &Path, total_len: usize) {
        assert!(total_len >= 2, "PE stub must be at least 2 bytes");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create stub parent dirs");
        }
        let mut bytes = vec![0x90u8; total_len];
        bytes[0] = b'M';
        bytes[1] = b'Z';
        if total_len >= 4 {
            bytes[2] = 0x90;
            bytes[3] = 0x00;
        }
        fs::write(path, bytes).expect("write synthetic PE stub");
    }

    #[derive(Debug, Clone)]
    struct RecordedCompressCall {
        output_archive: PathBuf,
        item_count: usize,
        format: ArchiveFormat,
        sfx_stub_path: Option<PathBuf>,
        volume_size_bytes: Option<u64>,
        threads: u32,
        has_password: bool,
    }

    #[derive(Debug, Clone)]
    struct RecordedTestCall {
        source_path: String,
        threads: u32,
        password_matched: bool,
    }

    enum MockCompressBehavior {
        /// Prepends the stub bytes from `options.sfx_stub_path` plus a synthetic 7z trailer.
        PrependStubAndPayload,
        /// Writes a raw 7z header WITHOUT the stub prefix (simulates broken SFX output).
        OmitStubPrefix,
    }

    struct MockSfxEngine {
        compress_behavior: MockCompressBehavior,
        expected_test_password: Option<String>,
        fail_test_with: Option<String>,
        compress_calls: Mutex<Vec<RecordedCompressCall>>,
        test_calls: Mutex<Vec<RecordedTestCall>>,
    }

    impl MockSfxEngine {
        fn new() -> Self {
            Self {
                compress_behavior: MockCompressBehavior::PrependStubAndPayload,
                expected_test_password: None,
                fail_test_with: None,
                compress_calls: Mutex::new(Vec::new()),
                test_calls: Mutex::new(Vec::new()),
            }
        }

        fn with_compress_behavior(mut self, behavior: MockCompressBehavior) -> Self {
            self.compress_behavior = behavior;
            self
        }

        fn with_expected_password(mut self, password: impl Into<String>) -> Self {
            self.expected_test_password = Some(password.into());
            self
        }

        fn with_test_failure(mut self, reason: impl Into<String>) -> Self {
            self.fail_test_with = Some(reason.into());
            self
        }

        fn recorded_compress_calls(&self) -> Vec<RecordedCompressCall> {
            self.compress_calls.lock().unwrap().clone()
        }

        fn recorded_test_calls(&self) -> Vec<RecordedTestCall> {
            self.test_calls.lock().unwrap().clone()
        }
    }

    impl ArchiveEngine for MockSfxEngine {
        fn inspect(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<ArchiveSummary> {
            Err(SealBoxError::UnsupportedFormat(
                "mock inspect unused".into(),
            ))
        }

        fn list_entries(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            Err(SealBoxError::UnsupportedFormat(
                "mock list_entries unused".into(),
            ))
        }

        fn test_password(
            &self,
            _source: &ArchiveSource,
            _password: &str,
            _target_entry_index: Option<u32>,
            _cancel: &CancelToken,
        ) -> Result<bool> {
            Err(SealBoxError::UnsupportedFormat(
                "mock test_password unused".into(),
            ))
        }

        fn extract(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
            _options: &ExtractOptions,
            _cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            Err(SealBoxError::UnsupportedFormat(
                "mock extract unused".into(),
            ))
        }

        fn compress(
            &self,
            output_archive: &Path,
            items: &[CompressItem],
            options: &CompressOptions,
            cancel: &CancelToken,
            on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }

            self.compress_calls
                .lock()
                .unwrap()
                .push(RecordedCompressCall {
                    output_archive: output_archive.to_path_buf(),
                    item_count: items.len(),
                    format: options.format.clone(),
                    sfx_stub_path: options.sfx_stub_path.clone(),
                    volume_size_bytes: options.volume_size_bytes,
                    threads: options.threads,
                    has_password: options.password.is_some(),
                });

            if let Some(parent) = output_archive.parent() {
                fs::create_dir_all(parent)?;
            }

            let mut out_bytes = Vec::new();
            match self.compress_behavior {
                MockCompressBehavior::PrependStubAndPayload => {
                    if let Some(stub_path) = &options.sfx_stub_path {
                        out_bytes.extend_from_slice(&fs::read(stub_path)?);
                    }
                    // Synthetic 7z signature + mock body
                    out_bytes.extend_from_slice(b"7z\xBC\xAF\x27\x1C\x00\x04MOCK_SFX_BODY");
                }
                MockCompressBehavior::OmitStubPrefix => {
                    out_bytes.extend_from_slice(b"7z\xBC\xAF\x27\x1C\x00\x04NO_STUB_PREFIX");
                }
            }

            fs::write(output_archive, &out_bytes)?;

            on_progress(ProgressEvent {
                completed_bytes: out_bytes.len() as u64,
                total_bytes: out_bytes.len() as u64,
                current_entry: items
                    .first()
                    .map(|i| i.archive_path.clone())
                    .unwrap_or_default(),
            });

            Ok(())
        }

        fn test_archive(
            &self,
            source: &ArchiveSource,
            password: Option<&str>,
            threads: u32,
            cancel: &CancelToken,
            on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }

            #[allow(clippy::infallible_destructuring_match)]
            let source_path = match source {
                ArchiveSource::Path(p) => p.clone(),
                #[cfg(unix)]
                ArchiveSource::FileDescriptor { .. } => {
                    return Err(SealBoxError::UnsupportedFormat(
                        "fd source unsupported in mock".into(),
                    ));
                }
            };

            let password_matched = match &self.expected_test_password {
                Some(expected) => password == Some(expected.as_str()),
                None => true,
            };

            self.test_calls.lock().unwrap().push(RecordedTestCall {
                source_path,
                threads,
                password_matched,
            });

            if !password_matched {
                return Err(SealBoxError::InvalidPassword);
            }

            if let Some(reason) = &self.fail_test_with {
                return Err(SealBoxError::CorruptArchive(reason.clone()));
            }

            on_progress(ProgressEvent {
                completed_bytes: 1,
                total_bytes: 1,
                current_entry: "verify".into(),
            });

            Ok(())
        }
    }

    fn sample_compress_item(dir: &Path) -> CompressItem {
        let src = dir.join("hello.txt");
        let payload = b"hello sealbox sfx";
        fs::write(&src, payload).expect("write sample source file");
        CompressItem {
            source_path: src,
            archive_path: "hello.txt".into(),
            size: payload.len() as u64,
            modified_unix_secs: 1_765_000_000,
            is_dir: false,
        }
    }

    #[test]
    fn sfx_flavor_filenames_parsing_and_serde() {
        assert_eq!(SfxFlavor::Gui.stub_filename(), "7z.sfx");
        assert_eq!(SfxFlavor::Console.stub_filename(), "7zCon.sfx");

        for raw in [
            "gui", "GUI", " Win ", "windows", "7z.sfx", "7Z.SFX", "7z", "sfxwin",
        ] {
            assert_eq!(
                SfxFlavor::from_name(raw),
                Some(SfxFlavor::Gui),
                "input={raw}"
            );
        }

        for raw in [
            "console",
            "CONSOLE",
            " con ",
            "cli",
            "7zCon.sfx",
            "7zcon.sfx",
            "7zcon",
            "sfxcon",
        ] {
            assert_eq!(
                SfxFlavor::from_name(raw),
                Some(SfxFlavor::Console),
                "input={raw}"
            );
        }

        for raw in ["", "   ", "zip", "rar", "unknown", "7z.dll"] {
            assert_eq!(SfxFlavor::from_name(raw), None, "input={raw}");
        }

        let report = SfxBuildReport {
            output_path: PathBuf::from("bundle.exe"),
            stub_path: PathBuf::from("7zCon.sfx"),
            stub_size_bytes: 256,
            total_size_bytes: 1024,
            flavor: SfxFlavor::Console,
            verified: true,
        };
        let encoded = serde_json::to_string(&report).expect("serialize report");
        let decoded: SfxBuildReport = serde_json::from_str(&encoded).expect("deserialize report");
        assert_eq!(decoded, report);
    }

    #[test]
    fn validate_sfx_stub_accepts_valid_pe_and_rejects_invalid_stubs() {
        let tmp = TestTempDir::new("validate");

        // Valid synthetic PE stub (256 bytes)
        let valid_stub = tmp.path().join("7z.sfx");
        write_synthetic_pe_stub(&valid_stub, 256);
        assert_eq!(validate_sfx_stub(&valid_stub).unwrap(), 256);

        // Minimal 2-byte PE stub
        let min_stub = tmp.path().join("min.sfx");
        write_synthetic_pe_stub(&min_stub, 2);
        assert_eq!(validate_sfx_stub(&min_stub).unwrap(), 2);

        // Missing file -> NotFound
        let missing = tmp.path().join("does_not_exist.sfx");
        assert!(matches!(
            validate_sfx_stub(&missing),
            Err(SealBoxError::NotFound(_))
        ));

        // Directory -> UnsupportedFormat
        assert!(matches!(
            validate_sfx_stub(tmp.path()),
            Err(SealBoxError::UnsupportedFormat(_))
        ));

        // Empty file -> UnsupportedFormat
        let empty = tmp.path().join("empty.sfx");
        fs::write(&empty, b"").unwrap();
        assert!(matches!(
            validate_sfx_stub(&empty),
            Err(SealBoxError::UnsupportedFormat(_))
        ));

        // Truncated 1-byte file -> UnsupportedFormat
        let one_byte = tmp.path().join("one.sfx");
        fs::write(&one_byte, b"M").unwrap();
        assert!(matches!(
            validate_sfx_stub(&one_byte),
            Err(SealBoxError::UnsupportedFormat(_))
        ));

        // Non-MZ magic -> UnsupportedFormat
        let non_mz = tmp.path().join("not_pe.sfx");
        fs::write(&non_mz, b"PK\x03\x04this is a zip not a pe stub").unwrap();
        assert!(matches!(
            validate_sfx_stub(&non_mz),
            Err(SealBoxError::UnsupportedFormat(_))
        ));

        // Oversized stub (>= 4 MiB) -> LimitExceeded
        let oversized = tmp.path().join("huge.sfx");
        {
            let mut file = File::create(&oversized).unwrap();
            file.write_all(b"MZ\x90\x00").unwrap();
            file.set_len(MAX_SFX_STUB_BYTES).unwrap();
        }
        assert!(matches!(
            validate_sfx_stub(&oversized),
            Err(SealBoxError::LimitExceeded(_))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn validate_sfx_stub_accepts_elf_on_linux() {
        let tmp = TestTempDir::new("validate_elf");
        let elf_stub = tmp.path().join("7zCon.sfx");
        fs::write(&elf_stub, b"\x7fELF\x02\x01\x01\x00SYNTHETIC_ELF").unwrap();
        assert_eq!(validate_sfx_stub(&elf_stub).unwrap(), 21);
    }

    #[test]
    fn find_sfx_stub_follows_exact_search_precedence() {
        let tmp = TestTempDir::new("search_order");
        let flavor = SfxFlavor::Console;
        let stub_name = flavor.stub_filename();

        let explicit_file = tmp.path().join("explicit").join("custom_console.sfx");
        let explicit_dir = tmp.path().join("explicit_dir");
        let env_dir = tmp.path().join("env_dir");
        let exe_dir = tmp.path().join("exe_dir");
        let cwd_dir = tmp.path().join("workspace");

        let explicit_dir_stub = explicit_dir.join(stub_name);
        let env_stub = env_dir.join(stub_name);
        let exe_stub = exe_dir.join(stub_name);
        let native_root = cwd_dir.join("build").join("native");
        let host_native_stubs: Vec<PathBuf> = native_stub_subdirs_for(
            std::env::consts::OS,
            std::env::consts::ARCH,
            cfg!(feature = "foss"),
        )
        .iter()
        .map(|subdir| native_root.join(subdir).join(stub_name))
        .collect();
        let cwd_stub = cwd_dir.join(stub_name);

        for path in [
            &explicit_file,
            &explicit_dir_stub,
            &env_stub,
            &exe_stub,
            &cwd_stub,
        ] {
            write_synthetic_pe_stub(path, 64);
        }
        for path in &host_native_stubs {
            write_synthetic_pe_stub(path, 64);
        }

        // 1. Direct explicit file path wins over everything
        let found = find_sfx_stub_with_context(
            flavor,
            Some(&explicit_file),
            Some(&env_dir),
            Some(&exe_dir),
            Some(&cwd_dir),
        )
        .unwrap();
        assert_eq!(found, explicit_file);

        // 1b. Public API with explicit file path and explicit directory path
        assert_eq!(
            find_sfx_stub(flavor, Some(&explicit_file)).unwrap(),
            explicit_file
        );
        assert_eq!(
            find_sfx_stub(flavor, Some(&explicit_dir)).unwrap(),
            explicit_dir_stub
        );

        // 1c. Missing explicit path fails immediately instead of silently falling back
        let missing_explicit = tmp.path().join("explicit").join("missing.sfx");
        assert!(matches!(
            find_sfx_stub_with_context(
                flavor,
                Some(&missing_explicit),
                Some(&env_dir),
                Some(&exe_dir),
                Some(&cwd_dir),
            ),
            Err(SealBoxError::NotFound(_))
        ));

        // 2. SEALBOX_SFX_DIR wins when explicit_path is None
        let found = find_sfx_stub_with_context(
            flavor,
            None,
            Some(&env_dir),
            Some(&exe_dir),
            Some(&cwd_dir),
        )
        .unwrap();
        assert_eq!(found, env_stub);

        // 3. Current exe dir wins when SEALBOX_SFX_DIR does not contain stub
        fs::remove_file(&env_stub).unwrap();
        let found = find_sfx_stub_with_context(
            flavor,
            None,
            Some(&env_dir),
            Some(&exe_dir),
            Some(&cwd_dir),
        )
        .unwrap();
        assert_eq!(found, exe_stub);

        // 4. cwd/build/native/<os>-<arch>/ candidates win in host precedence order
        fs::remove_file(&exe_stub).unwrap();
        for expected_stub in &host_native_stubs {
            let found = find_sfx_stub_with_context(
                flavor,
                None,
                Some(&env_dir),
                Some(&exe_dir),
                Some(&cwd_dir),
            )
            .unwrap();
            assert_eq!(found, *expected_stub);
            fs::remove_file(expected_stub).unwrap();
        }

        // 5. cwd/ wins last
        let found = find_sfx_stub_with_context(
            flavor,
            None,
            Some(&env_dir),
            Some(&exe_dir),
            Some(&cwd_dir),
        )
        .unwrap();
        assert_eq!(found, cwd_stub);

        // 6. None exist -> NotFound
        fs::remove_file(&cwd_stub).unwrap();
        assert!(matches!(
            find_sfx_stub_with_context(
                flavor,
                None,
                Some(&env_dir),
                Some(&exe_dir),
                Some(&cwd_dir),
            ),
            Err(SealBoxError::NotFound(_))
        ));
    }

    #[test]
    fn find_sfx_stub_searches_linux_macos_and_windows_native_subdirs() {
        let cases: &[(&str, &str, &[&str])] = &[
            (
                "linux",
                "x86_64",
                &["linux-x64", "linux-arm64", "win-x64", "win-arm64"],
            ),
            (
                "linux",
                "aarch64",
                &["linux-arm64", "linux-x64", "win-x64", "win-arm64"],
            ),
            (
                "macos",
                "aarch64",
                &["macos-arm64", "macos-x64", "win-x64", "win-arm64"],
            ),
            (
                "macos",
                "x86_64",
                &["macos-x64", "macos-arm64", "win-x64", "win-arm64"],
            ),
            ("windows", "x86_64", &["win-x64", "win-arm64"]),
            ("windows", "aarch64", &["win-arm64", "win-x64"]),
        ];

        let flavor = SfxFlavor::Console;
        let stub_name = flavor.stub_filename();

        for &(os, arch, expected_order) in cases {
            let tmp = TestTempDir::new(&format!("native_{os}_{arch}"));
            let cwd_dir = tmp.path().join("workspace");
            let native_root = cwd_dir.join("build").join("native");

            // Populate all 6 platform subdirs plus cwd root.
            for subdir in [
                "win-x64",
                "win-arm64",
                "linux-x64",
                "linux-arm64",
                "macos-arm64",
                "macos-x64",
            ] {
                write_synthetic_pe_stub(&native_root.join(subdir).join(stub_name), 64);
            }
            let cwd_stub = cwd_dir.join(stub_name);
            write_synthetic_pe_stub(&cwd_stub, 64);

            for &expected_subdir in expected_order {
                let expected_path = native_root.join(expected_subdir).join(stub_name);
                let found = find_sfx_stub_with_target(
                    flavor,
                    None,
                    None,
                    None,
                    Some(&cwd_dir),
                    os,
                    arch,
                    false,
                )
                .unwrap();
                assert_eq!(
                    found, expected_path,
                    "mismatch for target ({os}, {arch}) expecting {expected_subdir}"
                );
                fs::remove_file(&expected_path).unwrap();
            }

            // Once all target subdirs are removed, search falls back to <cwd>/<stub>
            // (and never picks up an unrelated OS's native subdir, e.g. linux-x64 on windows).
            let found = find_sfx_stub_with_target(
                flavor,
                None,
                None,
                None,
                Some(&cwd_dir),
                os,
                arch,
                false,
            )
            .unwrap();
            assert_eq!(found, cwd_stub, "expected cwd fallback for ({os}, {arch})");
        }
    }

    #[test]
    fn native_stub_subdirs_prefer_foss_variants_only_for_foss_builds() {
        assert_eq!(
            native_stub_subdirs_for("windows", "x86_64", false),
            vec!["win-x64", "win-arm64"]
        );
        assert_eq!(
            native_stub_subdirs_for("windows", "x86_64", true),
            vec!["win-x64-foss", "win-x64", "win-arm64-foss", "win-arm64"]
        );
        assert_eq!(
            native_stub_subdirs_for("linux", "aarch64", true),
            vec![
                "linux-arm64-foss",
                "linux-arm64",
                "linux-x64-foss",
                "linux-x64",
                "win-x64-foss",
                "win-x64",
                "win-arm64-foss",
                "win-arm64",
            ]
        );
        assert_eq!(
            native_stub_subdirs_for("macos", "x86_64", true)[0],
            "macos-x64-foss"
        );
    }

    #[test]
    fn find_sfx_stub_foss_prefers_foss_subdir_then_falls_back_to_full() {
        let flavor = SfxFlavor::Gui;
        let stub_name = flavor.stub_filename();
        let tmp = TestTempDir::new("foss_pref");
        let cwd_dir = tmp.path().join("workspace");
        let native_root = cwd_dir.join("build").join("native");
        let full_stub = native_root.join("win-x64").join(stub_name);
        let foss_stub = native_root.join("win-x64-foss").join(stub_name);
        write_synthetic_pe_stub(&full_stub, 64);
        write_synthetic_pe_stub(&foss_stub, 64);

        let find = |foss: bool| {
            find_sfx_stub_with_target(
                flavor,
                None,
                None,
                None,
                Some(&cwd_dir),
                "windows",
                "x86_64",
                foss,
            )
        };

        assert_eq!(find(true).unwrap(), foss_stub);
        assert_eq!(
            find(false).unwrap(),
            full_stub,
            "full builds must keep using the full native dir"
        );

        fs::remove_file(&full_stub).unwrap();
        assert!(
            matches!(find(false), Err(SealBoxError::NotFound(_))),
            "full builds must not probe -foss dirs"
        );

        fs::remove_file(&foss_stub).unwrap();
        write_synthetic_pe_stub(&full_stub, 64);
        assert_eq!(find(true).unwrap(), full_stub);
    }

    #[test]
    fn find_sfx_stub_walks_exe_ancestors_to_cargo_workspace_root() {
        let flavor = SfxFlavor::Console;
        let stub_name = flavor.stub_filename();
        let tmp = TestTempDir::new("ancestor_walk");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join("Cargo.toml"), "[workspace]\n").unwrap();
        let unrelated_cwd = tmp.path().join("downloads");
        fs::create_dir_all(&unrelated_cwd).unwrap();

        let native_root = repo.join("build").join("native");
        let full_stub = native_root.join("win-x64").join(stub_name);
        let foss_stub = native_root.join("win-x64-foss").join(stub_name);
        write_synthetic_pe_stub(&full_stub, 64);
        write_synthetic_pe_stub(&foss_stub, 64);

        let find = |exe_dir: &Path, foss: bool| {
            find_sfx_stub_with_target(
                flavor,
                None,
                None,
                Some(exe_dir),
                Some(&unrelated_cwd),
                "windows",
                "x86_64",
                foss,
            )
        };

        for profile in ["debug", "release"] {
            let exe_dir = repo.join("target").join(profile);
            fs::create_dir_all(&exe_dir).unwrap();
            assert_eq!(find(&exe_dir, false).unwrap(), full_stub, "{profile}");
            assert_eq!(find(&exe_dir, true).unwrap(), foss_stub, "{profile}");
        }

        // Cargo `--target-dir target/foss` layout still reaches the repo root.
        let foss_target_exe = repo.join("target").join("foss").join("debug");
        assert_eq!(find(&foss_target_exe, true).unwrap(), foss_stub);

        // Exactly 4 ancestors up reaches the repo (`target/<triple>/release/deps`).
        let deep_exe = repo
            .join("target")
            .join("x86_64-pc-windows-msvc")
            .join("release")
            .join("deps");
        assert_eq!(find(&deep_exe, false).unwrap(), full_stub);

        // 5+ ancestors are never walked.
        let too_deep_exe = deep_exe.join("nested");
        assert!(matches!(
            find(&too_deep_exe, false),
            Err(SealBoxError::NotFound(_))
        ));

        // A stub next to the executable still wins over workspace build outputs.
        let staged_exe_dir = repo.join("target").join("release");
        let staged_stub = staged_exe_dir.join(stub_name);
        write_synthetic_pe_stub(&staged_stub, 64);
        assert_eq!(find(&staged_exe_dir, true).unwrap(), staged_stub);
        fs::remove_file(&staged_stub).unwrap();

        // Ancestors without Cargo.toml are not treated as workspace roots.
        fs::remove_file(repo.join("Cargo.toml")).unwrap();
        assert!(matches!(
            find(&staged_exe_dir, false),
            Err(SealBoxError::NotFound(_))
        ));
    }

    #[test]
    fn create_sfx_archive_valid_build_forces_7z_and_verifies() {
        let tmp = TestTempDir::new("valid_build");
        let stub_path = tmp.path().join("7zCon.sfx");
        write_synthetic_pe_stub(&stub_path, 256);

        let item = sample_compress_item(tmp.path());
        let output_exe = tmp.path().join("out").join("installer.exe");
        let cancel = CancelToken::new();
        let progress_events = AtomicUsize::new(0);

        let engine = MockSfxEngine::new().with_expected_password("TopSecret#2026");

        // Deliberately pass ArchiveFormat::Zip to ensure orchestrator forces SevenZip.
        let base_options = CompressOptions {
            format: ArchiveFormat::Zip,
            threads: 4,
            password: Some(SecretPassword::new("TopSecret#2026")),
            encrypt_headers: true,
            volume_size_bytes: None,
            sfx_stub_path: None,
            ..CompressOptions::default()
        };

        let report = create_sfx_archive(
            &engine,
            &output_exe,
            &[item],
            &base_options,
            SfxFlavor::Console,
            Some(&stub_path),
            true,
            &cancel,
            &|_ev| {
                progress_events.fetch_add(1, Ordering::Relaxed);
            },
        )
        .expect("SFX build should succeed");

        assert_eq!(report.output_path, output_exe);
        assert_eq!(report.stub_path, stub_path);
        assert_eq!(report.stub_size_bytes, 256);
        assert_eq!(
            report.total_size_bytes,
            fs::metadata(&output_exe).unwrap().len()
        );
        assert!(report.total_size_bytes > report.stub_size_bytes);
        assert_eq!(report.flavor, SfxFlavor::Console);
        assert!(report.verified);
        assert!(progress_events.load(Ordering::Relaxed) >= 2);

        let compress_calls = engine.recorded_compress_calls();
        assert_eq!(compress_calls.len(), 1);
        assert_eq!(compress_calls[0].output_archive, output_exe);
        assert_eq!(compress_calls[0].item_count, 1);
        assert_eq!(compress_calls[0].format, ArchiveFormat::SevenZip);
        assert_eq!(compress_calls[0].sfx_stub_path, Some(stub_path));
        assert_eq!(compress_calls[0].volume_size_bytes, None);
        assert_eq!(compress_calls[0].threads, 4);
        assert!(compress_calls[0].has_password);

        let test_calls = engine.recorded_test_calls();
        assert_eq!(test_calls.len(), 1);
        assert_eq!(test_calls[0].source_path, output_exe.to_str().unwrap());
        assert_eq!(test_calls[0].threads, 4);
        assert!(test_calls[0].password_matched);
    }

    #[test]
    fn create_sfx_archive_skips_verification_when_disabled() {
        let tmp = TestTempDir::new("no_verify");
        let stub_path = tmp.path().join("7z.sfx");
        write_synthetic_pe_stub(&stub_path, 128);

        let item = sample_compress_item(tmp.path());
        let output_exe = tmp.path().join("package.exe");
        let cancel = CancelToken::new();
        let engine = MockSfxEngine::new();

        let report = create_sfx_archive(
            &engine,
            &output_exe,
            &[item],
            &CompressOptions::default(),
            SfxFlavor::Gui,
            Some(&stub_path),
            false,
            &cancel,
            &|_| {},
        )
        .expect("unverified SFX build should succeed");

        assert!(!report.verified);
        assert_eq!(report.flavor, SfxFlavor::Gui);
        assert_eq!(report.stub_size_bytes, 128);
        assert!(report.total_size_bytes > 128);
        assert_eq!(engine.recorded_compress_calls().len(), 1);
        assert!(engine.recorded_test_calls().is_empty());
    }

    #[test]
    fn create_sfx_archive_rejects_multi_volume() {
        let tmp = TestTempDir::new("reject_multivolume");
        let stub_path = tmp.path().join("7z.sfx");
        write_synthetic_pe_stub(&stub_path, 128);

        let item = sample_compress_item(tmp.path());
        let output_exe = tmp.path().join("split_sfx.exe");
        let cancel = CancelToken::new();
        let engine = MockSfxEngine::new();

        for vol_size in [1024 * 1024, 0] {
            let options = CompressOptions {
                volume_size_bytes: Some(vol_size),
                ..CompressOptions::default()
            };
            let res = create_sfx_archive(
                &engine,
                &output_exe,
                std::slice::from_ref(&item),
                &options,
                SfxFlavor::Gui,
                Some(&stub_path),
                true,
                &cancel,
                &|_| {},
            );
            assert!(
                matches!(res, Err(SealBoxError::UnsupportedFormat(_))),
                "expected UnsupportedFormat for volume_size_bytes=Some({vol_size}), got {res:?}"
            );
        }

        assert!(engine.recorded_compress_calls().is_empty());
        assert!(engine.recorded_test_calls().is_empty());
        assert!(!output_exe.exists());
    }

    #[test]
    fn create_sfx_archive_rejects_invalid_non_mz_stub() {
        let tmp = TestTempDir::new("reject_non_mz");
        let bad_stub = tmp.path().join("bad.sfx");
        fs::write(&bad_stub, b"NOT_A_VALID_PE_EXECUTABLE").unwrap();

        let item = sample_compress_item(tmp.path());
        let output_exe = tmp.path().join("bad_out.exe");
        let cancel = CancelToken::new();
        let engine = MockSfxEngine::new();

        let res = create_sfx_archive(
            &engine,
            &output_exe,
            &[item],
            &CompressOptions::default(),
            SfxFlavor::Gui,
            Some(&bad_stub),
            true,
            &cancel,
            &|_| {},
        );

        assert!(matches!(res, Err(SealBoxError::UnsupportedFormat(_))));
        assert!(engine.recorded_compress_calls().is_empty());
        assert!(!output_exe.exists());
    }

    #[test]
    fn create_sfx_archive_verification_detects_missing_stub_magic_and_test_failures() {
        let tmp = TestTempDir::new("verify_failures");
        let stub_path = tmp.path().join("7zCon.sfx");
        write_synthetic_pe_stub(&stub_path, 128);

        let item = sample_compress_item(tmp.path());
        let cancel = CancelToken::new();

        // 1. Engine forgot to prepend MZ stub -> CorruptArchive before calling test_archive
        let no_magic_exe = tmp.path().join("missing_magic.exe");
        let broken_engine =
            MockSfxEngine::new().with_compress_behavior(MockCompressBehavior::OmitStubPrefix);
        let res = create_sfx_archive(
            &broken_engine,
            &no_magic_exe,
            std::slice::from_ref(&item),
            &CompressOptions::default(),
            SfxFlavor::Console,
            Some(&stub_path),
            true,
            &cancel,
            &|_| {},
        );
        assert!(matches!(res, Err(SealBoxError::CorruptArchive(_))));
        assert!(broken_engine.recorded_test_calls().is_empty());
        assert!(
            !no_magic_exe.exists(),
            "unverified SFX missing magic header must be cleaned up on error"
        );

        // 2. Output has valid MZ stub, but test_archive reports corruption -> propagated & cleaned up
        let corrupt_exe = tmp.path().join("corrupt_body.exe");
        let failing_test_engine = MockSfxEngine::new().with_test_failure("CRC mismatch");
        let res = create_sfx_archive(
            &failing_test_engine,
            &corrupt_exe,
            &[item],
            &CompressOptions::default(),
            SfxFlavor::Console,
            Some(&stub_path),
            true,
            &cancel,
            &|_| {},
        );
        assert!(matches!(res, Err(SealBoxError::CorruptArchive(_))));
        assert_eq!(failing_test_engine.recorded_test_calls().len(), 1);
        assert!(
            !corrupt_exe.exists(),
            "corrupt SFX failing test_archive must be cleaned up on error"
        );
    }

    #[test]
    fn create_sfx_archive_respects_cancellation() {
        let tmp = TestTempDir::new("cancelled");
        let stub_path = tmp.path().join("7z.sfx");
        write_synthetic_pe_stub(&stub_path, 128);

        let item = sample_compress_item(tmp.path());
        let output_exe = tmp.path().join("cancelled.exe");
        let cancel = CancelToken::new();
        cancel.cancel();

        let engine = MockSfxEngine::new();
        let res = create_sfx_archive(
            &engine,
            &output_exe,
            &[item],
            &CompressOptions::default(),
            SfxFlavor::Gui,
            Some(&stub_path),
            true,
            &cancel,
            &|_| {},
        );

        assert!(matches!(res, Err(SealBoxError::Cancelled)));
        assert!(engine.recorded_compress_calls().is_empty());
        assert!(!output_exe.exists());
    }

    #[test]
    fn create_sfx_archive_rejects_symlink_or_reparse_output_target() {
        let tmp = TestTempDir::new("sfx_reparse_guard");
        let stub_path = tmp.path().join("7z.sfx");
        write_synthetic_pe_stub(&stub_path, 128);
        let item = sample_compress_item(tmp.path());

        let victim_file = tmp.path().join("victim.exe");
        fs::write(&victim_file, b"VICTIM-SFX-TARGET").unwrap();
        let trap_out = tmp.path().join("trap_out.exe");

        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim_file, &trap_out).unwrap();
        #[cfg(windows)]
        {
            let victim_dir = tmp.path().join("victim_dir");
            fs::create_dir(&victim_dir).unwrap();
            let mk = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &trap_out.to_string_lossy(),
                    &victim_dir.to_string_lossy(),
                ])
                .output()
                .expect("spawn mklink /J");
            assert!(mk.status.success());
        }

        let engine = MockSfxEngine::new();
        let res = create_sfx_archive(
            &engine,
            &trap_out,
            &[item],
            &CompressOptions::default(),
            SfxFlavor::Gui,
            Some(&stub_path),
            true,
            &CancelToken::new(),
            &|_| {},
        );

        #[cfg(windows)]
        let _ = fs::remove_dir(&trap_out);
        #[cfg(unix)]
        let _ = fs::remove_file(&trap_out);

        assert!(
            matches!(res, Err(SealBoxError::UnsafePath(_))),
            "create_sfx_archive MUST reject symlink/reparse output target, got: {res:?}"
        );
        assert!(engine.recorded_compress_calls().is_empty());
        assert_eq!(fs::read(&victim_file).unwrap(), b"VICTIM-SFX-TARGET");
    }
}
