//! Bandizip-grade **Smart Extract** decision logic.
//!
//! Analyzes sanitized archive entries to decide whether to:
//! - extract directly into `base_output_dir` ([`SmartExtractMode::ExtractFlat`]),
//! - create a clean archive-named subdirectory to avoid scattering multiple top-level items
//!   ([`SmartExtractMode::CreateArchiveSubdir`]), or
//! - strip a redundant single top-level directory prefix when configured
//!   ([`SmartExtractMode::ExtractAndStripTopDir`]).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::archive::ArchiveEntry;
use crate::security::{
    is_bidi_control, is_safe_path_component, is_symlink_or_reparse,
    is_trailing_unicode_whitespace, is_windows_reserved_device_name, sanitize_archive_path,
};
use crate::{Result, SealBoxError};

const DEFAULT_FALLBACK_FOLDER: &str = "extracted";
const MAX_COLLISION_ATTEMPTS: u32 = 10_000;

/// Policy controlling Bandizip-style Smart Extract planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartExtractPolicy {
    /// When an archive has a single root directory, strip that top-level directory prefix
    /// instead of keeping it nested (prevents double nesting such as `foo/foo/...`).
    pub strip_single_redundant_dir: bool,
    /// When `strip_single_redundant_dir` is `true`, only strip the single root directory
    /// if its name matches (case-insensitively) the cleaned archive stem or the
    /// `base_output_dir`'s directory name.
    pub strip_matching_stem_only: bool,
    /// Fallback subdirectory name used when a clean folder name cannot be derived from the
    /// archive filename.
    pub fallback_folder_name: String,
}

impl Default for SmartExtractPolicy {
    fn default() -> Self {
        Self {
            strip_single_redundant_dir: false,
            strip_matching_stem_only: true,
            fallback_folder_name: DEFAULT_FALLBACK_FOLDER.to_string(),
        }
    }
}

/// Selected extraction strategy produced by [`plan_smart_extract`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmartExtractMode {
    /// Extract entries directly into `base_output_dir`.
    ExtractFlat,
    /// Extract entries into `<base_output_dir>/<subdir>`.
    CreateArchiveSubdir(String),
    /// Extract entries into `base_output_dir` while stripping the single top-level directory prefix.
    ExtractAndStripTopDir { top_dir: String },
}

/// Concrete extraction plan computed from archive metadata and filesystem state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartExtractPlan {
    pub mode: SmartExtractMode,
    pub effective_output_dir: PathBuf,
    /// Forward-slash-terminated prefix (e.g. `"project/"`) to strip from sanitized entry paths
    /// when `mode` is [`SmartExtractMode::ExtractAndStripTopDir`].
    pub strip_prefix: Option<String>,
    /// Number of real (non-junk, non-empty) top-level entries discovered in the archive.
    pub root_item_count: usize,
    /// Name of the sole real top-level item when `root_item_count == 1`.
    pub single_root_name: Option<String>,
}

impl SmartExtractPlan {
    /// Maps a raw archive entry path to its safe destination path on disk according to this plan.
    ///
    /// - Rejects Zip-Slip / unsafe paths via [`sanitize_archive_path`].
    /// - Returns `Ok(None)` for empty root markers (e.g. `"."`, `"./"`) or for the redundant
    ///   top-level directory entry itself when [`SmartExtractMode::ExtractAndStripTopDir`] is active.
    pub fn resolve_entry_destination(&self, raw_entry_path: &str) -> Result<Option<PathBuf>> {
        if is_empty_root_marker(raw_entry_path) {
            return Ok(None);
        }

        let clean = sanitize_archive_path(raw_entry_path)?;
        if let Some(prefix) = &self.strip_prefix {
            let prefix_dir = prefix.trim_end_matches('/');
            let mut comps = clean.components();
            if let Some(Component::Normal(first)) = comps.next() {
                if names_match_case_insensitive(&first.to_string_lossy(), prefix_dir) {
                    let stripped = comps.as_path();
                    if stripped.as_os_str().is_empty() {
                        return Ok(None);
                    }
                    return Ok(Some(self.effective_output_dir.join(stripped)));
                }
            }
        }

        Ok(Some(self.effective_output_dir.join(clean)))
    }
}

/// Plans how an archive should be extracted using Bandizip-style Smart Extract heuristics.
///
/// Every entry path is validated through [`sanitize_archive_path`] to block Zip-Slip and
/// absolute/drive-prefixed paths before any decision is returned.
///
/// Decision rules:
/// - Empty archive (or only OS junk / empty root markers) -> [`SmartExtractMode::ExtractFlat`].
/// - Single file at root -> [`SmartExtractMode::ExtractFlat`].
/// - Single directory at root -> [`SmartExtractMode::ExtractFlat`], or
///   [`SmartExtractMode::ExtractAndStripTopDir`] when `policy.strip_single_redundant_dir` is
///   enabled (and, if `policy.strip_matching_stem_only` is set, the root directory matches the
///   cleaned archive stem or `base_output_dir` name).
/// - Multiple real top-level items -> [`SmartExtractMode::CreateArchiveSubdir`] using a cleaned
///   archive stem, automatically disambiguating if `<base_output_dir>/<stem>` already exists as
///   a non-directory file.
struct RootEntryState {
    display_name: String,
    has_file: bool,
    has_dir: bool,
}

pub fn plan_smart_extract(
    archive_path: &Path,
    entries: &[ArchiveEntry],
    base_output_dir: &Path,
    policy: &SmartExtractPolicy,
) -> Result<SmartExtractPlan> {
    // Maps each case-folded top-level component name -> first-seen display name and file/dir flags.
    let mut roots: BTreeMap<String, RootEntryState> = BTreeMap::new();

    for entry in entries {
        if is_empty_root_marker(&entry.path) {
            continue;
        }

        // Security invariant: validate EVERY archive entry before ignoring junk or planning.
        let clean = sanitize_archive_path(&entry.path)?;

        let mut comps = clean.components();
        let Some(Component::Normal(first)) = comps.next() else {
            return Err(SealBoxError::UnsafePath(entry.path.clone()));
        };

        let top_name = first.to_string_lossy().into_owned();
        if is_junk_root_name(&top_name) {
            continue;
        }

        let has_children = comps.next().is_some();
        let top_is_dir = has_children || entry.is_dir;
        let folded_key = top_name.to_lowercase();
        let state = roots.entry(folded_key).or_insert_with(|| RootEntryState {
            display_name: top_name,
            has_file: false,
            has_dir: false,
        });
        if top_is_dir {
            state.has_dir = true;
        } else {
            state.has_file = true;
        }
    }

    let root_item_count = roots.len();

    match root_item_count {
        0 => Ok(SmartExtractPlan {
            mode: SmartExtractMode::ExtractFlat,
            effective_output_dir: base_output_dir.to_path_buf(),
            strip_prefix: None,
            root_item_count: 0,
            single_root_name: None,
        }),
        1 => {
            let root = roots
                .into_values()
                .next()
                .expect("roots has exactly one element");
            let root_name = root.display_name;

            // Refuse stripping when the single root is a file OR collides as both a file and a dir.
            if !root.has_dir || root.has_file {
                return Ok(SmartExtractPlan {
                    mode: SmartExtractMode::ExtractFlat,
                    effective_output_dir: base_output_dir.to_path_buf(),
                    strip_prefix: None,
                    root_item_count: 1,
                    single_root_name: Some(root_name),
                });
            }

            let should_strip = if !policy.strip_single_redundant_dir {
                false
            } else if !policy.strip_matching_stem_only {
                true
            } else {
                let clean_stem = derive_archive_stem(archive_path, &policy.fallback_folder_name);
                let matches_stem = names_match_case_insensitive(&root_name, &clean_stem);
                let matches_target_dir = base_output_dir
                    .file_name()
                    .is_some_and(|name| names_match_case_insensitive(&root_name, &name.to_string_lossy()));
                matches_stem || matches_target_dir
            };

            if should_strip {
                let strip_prefix = format!("{root_name}/");
                Ok(SmartExtractPlan {
                    mode: SmartExtractMode::ExtractAndStripTopDir {
                        top_dir: root_name.clone(),
                    },
                    effective_output_dir: base_output_dir.to_path_buf(),
                    strip_prefix: Some(strip_prefix),
                    root_item_count: 1,
                    single_root_name: Some(root_name),
                })
            } else {
                Ok(SmartExtractPlan {
                    mode: SmartExtractMode::ExtractFlat,
                    effective_output_dir: base_output_dir.to_path_buf(),
                    strip_prefix: None,
                    root_item_count: 1,
                    single_root_name: Some(root_name),
                })
            }
        }
        _ => {
            let clean_stem = derive_archive_stem(archive_path, &policy.fallback_folder_name);
            let subdir_name = resolve_subdir_collision(base_output_dir, &clean_stem)?;
            let effective_output_dir = base_output_dir.join(&subdir_name);

            Ok(SmartExtractPlan {
                mode: SmartExtractMode::CreateArchiveSubdir(subdir_name),
                effective_output_dir,
                strip_prefix: None,
                root_item_count,
                single_root_name: None,
            })
        }
    }
}

/// Derives a clean, filesystem-safe folder stem from an archive path.
///
/// Properly handles compound and multi-volume extensions such as:
/// - `foo.tar.gz`, `foo.tar.zst`, `foo.tar.bz2`, `foo.tar.xz` -> `foo`
/// - `foo.part1.rar`, `foo.part01.rar`, `foo.part001.7z` -> `foo`
/// - `foo.7z.001`, `foo.zip.001`, `foo.tar.gz.001`, `foo.001` -> `foo`
/// - `foo.z01`, `foo.r00` -> `foo`
/// - `foo.zip` -> `foo`
pub fn derive_archive_stem(archive_path: &Path, fallback_folder_name: &str) -> String {
    let raw_stem = archive_path
        .file_name()
        .map(|name| name.to_string_lossy())
        .map(|name| strip_archive_extensions(&name).to_string());

    if let Some(stem) = raw_stem.as_deref().and_then(sanitize_folder_name) {
        return stem;
    }

    if let Some(fallback) = sanitize_folder_name(fallback_folder_name) {
        return fallback;
    }

    DEFAULT_FALLBACK_FOLDER.to_string()
}

fn strip_archive_extensions(file_name: &str) -> &str {
    let mut s = file_name;
    let mut stripped_split = false;
    let mut stripped_archive = false;

    // Step 1: Strip outer split-volume suffixes (e.g. `.001`, `.0001`, `.r00`, `.z01`).
    if let Some((prefix, ext)) = s.rsplit_once('.') {
        if is_split_volume_extension(ext) {
            s = prefix;
            stripped_split = true;
        }
    }

    // Step 2: Strip compound `.tar.<comp>` extensions (case-insensitive).
    if let Some(prefix) = strip_compound_tar_extension(s) {
        s = prefix;
        stripped_archive = true;
    } else if let Some((prefix, ext)) = s.rsplit_once('.') {
        if is_known_archive_extension(ext) {
            s = prefix;
            stripped_archive = true;
        } else if !stripped_split && !prefix.is_empty() {
            // Standard single-extension fallback when no split or known archive suffix matched.
            s = prefix;
        }
    }

    // Step 3: Strip multi-part markers like `.part1`, `.part01`, `.part001` when an archive or
    // split suffix was stripped (e.g. `foo.part1.rar` -> `foo`, `foo.part01.7z.001` -> `foo`).
    if stripped_archive || stripped_split {
        if let Some((prefix, part_seg)) = s.rsplit_once('.') {
            if is_part_volume_marker(part_seg) {
                s = prefix;
            }
        }
    }

    s
}

fn is_split_volume_extension(ext: &str) -> bool {
    let bytes = ext.as_bytes();
    // `.001`, `.002`, `.0001`, etc. (3+ ASCII digits)
    if bytes.len() >= 3 && bytes.iter().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // Classic multi-volume ZIP/RAR extensions: `.z01`, `.r00`, `.r01`, etc.
    if bytes.len() >= 3
        && matches!(bytes[0], b'r' | b'R' | b'z' | b'Z')
        && bytes[1..].iter().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

fn is_part_volume_marker(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() > 4
        && bytes[..4].eq_ignore_ascii_case(b"part")
        && bytes[4..].iter().all(|b| b.is_ascii_digit())
}

fn strip_compound_tar_extension(name: &str) -> Option<&str> {
    let (before_comp, comp_ext) = name.rsplit_once('.')?;
    if !is_tar_compression_extension(comp_ext) {
        return None;
    }
    let (before_tar, tar_ext) = before_comp.rsplit_once('.')?;
    if tar_ext.eq_ignore_ascii_case("tar") {
        Some(before_tar)
    } else {
        None
    }
}

fn is_tar_compression_extension(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "gz" | "gzip"
            | "bz2"
            | "bzip2"
            | "xz"
            | "zst"
            | "zstd"
            | "lz4"
            | "lz5"
            | "lzma"
            | "lz"
            | "lzo"
            | "br"
            | "brotli"
            | "z"
            | "lizard"
    )
}

fn is_known_archive_extension(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "7z" | "zip"
            | "zipx"
            | "rar"
            | "tar"
            | "gz"
            | "gzip"
            | "bz2"
            | "bzip2"
            | "xz"
            | "zst"
            | "zstd"
            | "br"
            | "brotli"
            | "lz4"
            | "lz5"
            | "lizard"
            | "lzma"
            | "lz"
            | "lzo"
            | "iso"
            | "cab"
            | "tgz"
            | "tbz"
            | "tbz2"
            | "txz"
            | "tzst"
            | "tzstd"
            | "tlz"
            | "exe"
            | "sfx"
            | "wim"
            | "esd"
            | "swm"
            | "dmg"
            | "rpm"
            | "deb"
            | "cpio"
            | "xar"
            | "arj"
            | "lzh"
            | "lha"
            | "chm"
            | "msi"
            | "apk"
            | "jar"
            | "war"
            | "ear"
            | "xpi"
            | "whl"
            | "ipa"
            | "epub"
            | "cbz"
            | "cbr"
            | "cb7"
    )
}

fn is_trim_whitespace(c: char) -> bool {
    c.is_whitespace() || is_trailing_unicode_whitespace(c)
}

fn sanitize_folder_name(raw: &str) -> Option<String> {
    // Reject path separators outright so fallback names like `../escape` cannot smuggle paths.
    if raw.contains(['/', '\\']) {
        return None;
    }

    let mut sanitized = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_control() || is_bidi_control(c) {
            continue;
        }
        if matches!(c, '<' | '>' | '"' | '|' | '?' | '*' | ':') {
            sanitized.push('_');
        } else {
            sanitized.push(c);
        }
    }

    let trimmed = sanitized
        .trim_start_matches(is_trim_whitespace)
        .trim_end_matches(|c| c == '.' || is_trim_whitespace(c));
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return None;
    }

    let candidate = if is_windows_reserved_device_name(trimmed) {
        let suffixed = format!("{trimmed}_extracted");
        if is_windows_reserved_device_name(&suffixed) {
            format!("_{trimmed}")
        } else {
            suffixed
        }
    } else {
        trimmed.to_string()
    };

    if !is_safe_path_component(&candidate) {
        return None;
    }

    // Double-check against the core Zip-Slip sanitizer as a single normal component.
    let clean = sanitize_archive_path(&candidate).ok()?;
    let mut comps = clean.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Some(candidate),
        _ => None,
    }
}

/// Returns `true` for harmless empty/current-directory archive markers (such as `""`, `"."`, `"./"`)
/// while strictly returning `false` for absolute paths (`"/"`), parent traversals (`".."`),
/// NUL bytes, or drive prefixes so those are always rejected by [`sanitize_archive_path`].
fn is_empty_root_marker(raw: &str) -> bool {
    if raw.contains('\0') {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return false;
    }
    let normalized = trimmed.replace('\\', "/");
    normalized.split('/').all(|seg| seg.is_empty() || seg == ".")
}

/// Returns `true` for OS-generated metadata noise at the archive root that should not inflate
/// the top-level item count.
fn is_junk_root_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("__MACOSX")
        || name.eq_ignore_ascii_case(".DS_Store")
        || name.eq_ignore_ascii_case("Thumbs.db")
        || name.eq_ignore_ascii_case("desktop.ini")
        || (name.starts_with("._") && name.len() > 2)
}

fn names_match_case_insensitive(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Resolves a subdirectory name under `base_output_dir`, avoiding collisions when
/// `<base_output_dir>/<desired>` already exists as a non-directory, symlink, or Windows
/// reparse point (e.g. NTFS junction) so extraction never follows a pre-existing symlink dir.
fn resolve_subdir_collision(base_output_dir: &Path, desired: &str) -> Result<String> {
    let primary = base_output_dir.join(desired);
    let primary_blocks_dir = match fs::symlink_metadata(&primary) {
        Ok(meta) => is_symlink_or_reparse(&meta) || !meta.is_dir(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    };
    if !primary_blocks_dir {
        return Ok(desired.to_string());
    }

    for index in 1..=MAX_COLLISION_ATTEMPTS {
        let candidate_name = format!("{desired}_{index}");
        let candidate_path = base_output_dir.join(&candidate_name);
        if matches!(
            fs::symlink_metadata(&candidate_path),
            Err(err) if err.kind() == io::ErrorKind::NotFound
        ) {
            return Ok(candidate_name);
        }
    }

    Err(SealBoxError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "cannot allocate non-colliding extraction folder for '{}' in '{}'",
            desired,
            base_output_dir.display()
        ),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_DIR_COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("sealbox_smart_extract_{label}_{pid}_{seq}"));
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

    fn make_entry(index: u32, path: &str, is_dir: bool) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir,
            size: if is_dir { 0 } else { 256 },
            packed_size: if is_dir { 0 } else { 128 },
            modified_unix_secs: None,
            crc32: None,
            is_encrypted: false,
            is_symlink: false,
        }
    }

    #[test]
    fn single_file_at_root_extracts_flat() {
        let entries = vec![make_entry(0, "README.md", false)];
        let base = Path::new("/tmp/downloads");
        let plan = plan_smart_extract(
            Path::new("docs.zip"),
            &entries,
            base,
            &SmartExtractPolicy::default(),
        )
        .unwrap();

        assert_eq!(plan.mode, SmartExtractMode::ExtractFlat);
        assert_eq!(plan.effective_output_dir, base);
        assert_eq!(plan.strip_prefix, None);
        assert_eq!(plan.root_item_count, 1);
        assert_eq!(plan.single_root_name.as_deref(), Some("README.md"));
        assert_eq!(
            plan.resolve_entry_destination("README.md").unwrap(),
            Some(base.join("README.md"))
        );
    }

    #[test]
    fn single_directory_at_root_extracts_flat_by_default() {
        // Note: no explicit directory entry for `my_project/` — inferred from children.
        let entries = vec![
            make_entry(0, "my_project/Cargo.toml", false),
            make_entry(1, "my_project/src/main.rs", false),
        ];
        let base = Path::new("/tmp/downloads");
        let plan = plan_smart_extract(
            Path::new("my_project.tar.gz"),
            &entries,
            base,
            &SmartExtractPolicy::default(),
        )
        .unwrap();

        assert_eq!(plan.mode, SmartExtractMode::ExtractFlat);
        assert_eq!(plan.effective_output_dir, base);
        assert_eq!(plan.strip_prefix, None);
        assert_eq!(plan.root_item_count, 1);
        assert_eq!(plan.single_root_name.as_deref(), Some("my_project"));
    }

    #[test]
    fn single_directory_strips_redundant_top_dir_when_matching_stem() {
        let entries = vec![
            make_entry(0, "Project/", true),
            make_entry(1, "Project/src/lib.rs", false),
        ];
        let base = Path::new("/tmp/out");
        let policy = SmartExtractPolicy {
            strip_single_redundant_dir: true,
            strip_matching_stem_only: true,
            ..Default::default()
        };

        // Case-insensitive match against cleaned archive stem `project`.
        let plan = plan_smart_extract(Path::new("project.tar.zst"), &entries, base, &policy).unwrap();
        assert_eq!(
            plan.mode,
            SmartExtractMode::ExtractAndStripTopDir {
                top_dir: "Project".to_string()
            }
        );
        assert_eq!(plan.effective_output_dir, base);
        assert_eq!(plan.strip_prefix.as_deref(), Some("Project/"));
        assert_eq!(plan.root_item_count, 1);
        assert_eq!(plan.single_root_name.as_deref(), Some("Project"));

        // Verify path resolution strips top dir and omits the redundant dir entry itself.
        assert_eq!(plan.resolve_entry_destination("Project/").unwrap(), None);
        assert_eq!(
            plan.resolve_entry_destination("Project/src/lib.rs").unwrap(),
            Some(base.join("src").join("lib.rs"))
        );
    }

    #[test]
    fn single_directory_strips_when_target_dir_matches_even_if_archive_stem_differs() {
        let entries = vec![make_entry(0, "app/bin/sealbox", false)];
        let base = Path::new("/tmp/app");
        let policy = SmartExtractPolicy {
            strip_single_redundant_dir: true,
            strip_matching_stem_only: true,
            ..Default::default()
        };

        let plan = plan_smart_extract(Path::new("release-2026.zip"), &entries, base, &policy).unwrap();
        assert_eq!(
            plan.mode,
            SmartExtractMode::ExtractAndStripTopDir {
                top_dir: "app".to_string()
            }
        );
        assert_eq!(plan.strip_prefix.as_deref(), Some("app/"));
    }

    #[test]
    fn single_directory_respects_strip_matching_stem_only_when_unmatched() {
        let entries = vec![make_entry(0, "inner_pkg/a.txt", false)];
        let base = Path::new("/tmp/downloads");

        let matching_only_policy = SmartExtractPolicy {
            strip_single_redundant_dir: true,
            strip_matching_stem_only: true,
            ..Default::default()
        };
        let plan = plan_smart_extract(
            Path::new("different_name.zip"),
            &entries,
            base,
            &matching_only_policy,
        )
        .unwrap();
        assert_eq!(plan.mode, SmartExtractMode::ExtractFlat);
        assert_eq!(plan.strip_prefix, None);

        // When `strip_matching_stem_only` is false, any single root directory is stripped.
        let always_strip_policy = SmartExtractPolicy {
            strip_single_redundant_dir: true,
            strip_matching_stem_only: false,
            ..Default::default()
        };
        let stripped_plan = plan_smart_extract(
            Path::new("different_name.zip"),
            &entries,
            base,
            &always_strip_policy,
        )
        .unwrap();
        assert_eq!(
            stripped_plan.mode,
            SmartExtractMode::ExtractAndStripTopDir {
                top_dir: "inner_pkg".to_string()
            }
        );
        assert_eq!(stripped_plan.strip_prefix.as_deref(), Some("inner_pkg/"));
    }

    #[test]
    fn multiple_root_items_create_archive_subdir() {
        let tmp = TestTempDir::new("multi_root");
        let entries = vec![
            make_entry(0, "README.md", false),
            make_entry(1, "src/lib.rs", false),
            make_entry(2, "LICENSE", false),
        ];

        let plan = plan_smart_extract(
            Path::new("/downloads/sealbox-v1.0.tar.gz"),
            &entries,
            tmp.path(),
            &SmartExtractPolicy::default(),
        )
        .unwrap();

        assert_eq!(
            plan.mode,
            SmartExtractMode::CreateArchiveSubdir("sealbox-v1.0".to_string())
        );
        assert_eq!(plan.effective_output_dir, tmp.path().join("sealbox-v1.0"));
        assert_eq!(plan.strip_prefix, None);
        assert_eq!(plan.root_item_count, 3);
        assert_eq!(plan.single_root_name, None);
    }

    #[test]
    fn multiple_root_items_disambiguate_when_target_path_exists_as_file() {
        let tmp = TestTempDir::new("file_collision");
        // Occupy `<base>/foo` and `<base>/foo_1` with regular files.
        fs::write(tmp.path().join("foo"), b"existing file").unwrap();
        fs::write(tmp.path().join("foo_1"), b"second existing file").unwrap();

        let entries = vec![
            make_entry(0, "a.txt", false),
            make_entry(1, "b.txt", false),
        ];

        let plan = plan_smart_extract(
            Path::new("foo.zip"),
            &entries,
            tmp.path(),
            &SmartExtractPolicy::default(),
        )
        .unwrap();

        assert_eq!(
            plan.mode,
            SmartExtractMode::CreateArchiveSubdir("foo_2".to_string())
        );
        assert_eq!(plan.effective_output_dir, tmp.path().join("foo_2"));
    }

    #[test]
    fn multiple_root_items_reuse_existing_directory_without_renaming() {
        let tmp = TestTempDir::new("existing_dir");
        fs::create_dir_all(tmp.path().join("foo")).unwrap();

        let entries = vec![
            make_entry(0, "a.txt", false),
            make_entry(1, "b.txt", false),
        ];

        let plan = plan_smart_extract(
            Path::new("foo.zip"),
            &entries,
            tmp.path(),
            &SmartExtractPolicy::default(),
        )
        .unwrap();

        assert_eq!(
            plan.mode,
            SmartExtractMode::CreateArchiveSubdir("foo".to_string())
        );
        assert_eq!(plan.effective_output_dir, tmp.path().join("foo"));
    }

    #[test]
    fn derives_clean_stems_for_compound_and_multipart_archives() {
        let cases = [
            ("foo.zip", "foo"),
            ("foo.7z", "foo"),
            ("foo.tar.gz", "foo"),
            ("foo.tar.zst", "foo"),
            ("foo.tar.bz2", "foo"),
            ("foo.tar.xz", "foo"),
            ("foo.TAR.GZ", "foo"),
            ("foo.part1.rar", "foo"),
            ("foo.part01.rar", "foo"),
            ("foo.PART001.RAR", "foo"),
            ("foo.7z.001", "foo"),
            ("foo.zip.001", "foo"),
            ("foo.tar.gz.001", "foo"),
            ("foo.tar.zst.001", "foo"),
            ("foo.part01.7z.001", "foo"),
            ("foo.001", "foo"),
            ("foo.z01", "foo"),
            ("foo.r00", "foo"),
            ("release.v1.2.3.tar.gz", "release.v1.2.3"),
            ("release.v1.2.3.7z.001", "release.v1.2.3"),
            ("release.v1.2.3.001", "release.v1.2.3"),
            ("backup.2026.part2.rar", "backup.2026"),
            ("/some/dir/My Archive (2026).tar.zst", "My Archive (2026)"),
            (".zip", "extracted"),
            (".tar.gz", "extracted"),
            ("CON.zip", "CON_extracted"),
        ];

        for (input, expected) in cases {
            assert_eq!(
                derive_archive_stem(Path::new(input), "extracted"),
                expected,
                "failed for input '{input}'"
            );
        }
    }

    #[test]
    fn ignores_macosx_ds_store_thumbs_and_empty_root_markers() {
        let entries = vec![
            make_entry(0, ".", true),
            make_entry(1, "./", true),
            make_entry(2, "__MACOSX/", true),
            make_entry(3, "__MACOSX/album/._track01.flac", false),
            make_entry(4, ".DS_Store", false),
            make_entry(5, "Thumbs.db", false),
            make_entry(6, "desktop.ini", false),
            make_entry(7, "._album", false),
            make_entry(8, "./album/track01.flac", false),
            make_entry(9, "./album/cover.jpg", false),
        ];

        let base = Path::new("/tmp/music");
        let plan = plan_smart_extract(
            Path::new("album.zip"),
            &entries,
            base,
            &SmartExtractPolicy::default(),
        )
        .unwrap();

        assert_eq!(plan.mode, SmartExtractMode::ExtractFlat);
        assert_eq!(plan.effective_output_dir, base);
        assert_eq!(plan.root_item_count, 1);
        assert_eq!(plan.single_root_name.as_deref(), Some("album"));
    }

    #[test]
    fn empty_archive_or_junk_only_archive_extracts_flat() {
        let base = Path::new("/tmp/out");
        let empty_plan = plan_smart_extract(
            Path::new("empty.zip"),
            &[],
            base,
            &SmartExtractPolicy::default(),
        )
        .unwrap();
        assert_eq!(empty_plan.mode, SmartExtractMode::ExtractFlat);
        assert_eq!(empty_plan.root_item_count, 0);
        assert_eq!(empty_plan.single_root_name, None);

        let junk_only = vec![
            make_entry(0, "__MACOSX/._file", false),
            make_entry(1, ".DS_Store", false),
        ];
        let junk_plan = plan_smart_extract(
            Path::new("junk.zip"),
            &junk_only,
            base,
            &SmartExtractPolicy::default(),
        )
        .unwrap();
        assert_eq!(junk_plan.mode, SmartExtractMode::ExtractFlat);
        assert_eq!(junk_plan.root_item_count, 0);
        assert_eq!(junk_plan.single_root_name, None);
    }

    #[test]
    fn rejects_zip_slip_and_unsafe_paths_even_inside_junk_entries() {
        let base = Path::new("/tmp/safe");
        let policy = SmartExtractPolicy::default();

        let malicious_cases = [
            vec![make_entry(0, "../evil.exe", false)],
            vec![make_entry(0, "ok/a.txt", false), make_entry(1, "ok/../../escape.sh", false)],
            vec![make_entry(0, "/etc/passwd", false)],
            vec![make_entry(0, "C:\\Windows\\System32\\cmd.exe", false)],
            vec![make_entry(0, "__MACOSX/../../pwned.txt", false)],
            vec![make_entry(0, "bad\0name.txt", false)],
        ];

        for entries in malicious_cases {
            let err = plan_smart_extract(Path::new("evil.zip"), &entries, base, &policy)
                .expect_err("unsafe path must be rejected");
            assert!(
                matches!(err, SealBoxError::UnsafePath(_)),
                "expected UnsafePath, got: {err:?}"
            );
        }
    }

    #[test]
    fn uses_custom_fallback_folder_name_and_sanitizes_unsafe_fallback() {
        let tmp = TestTempDir::new("fallback");
        let entries = vec![
            make_entry(0, "a.txt", false),
            make_entry(1, "b.txt", false),
        ];

        let custom_policy = SmartExtractPolicy {
            fallback_folder_name: "unpacked_archive".to_string(),
            ..Default::default()
        };
        let plan = plan_smart_extract(Path::new(".tar.gz"), &entries, tmp.path(), &custom_policy)
            .unwrap();
        assert_eq!(
            plan.mode,
            SmartExtractMode::CreateArchiveSubdir("unpacked_archive".to_string())
        );

        let unsafe_fallback_policy = SmartExtractPolicy {
            fallback_folder_name: "../escape".to_string(),
            ..Default::default()
        };
        let safe_plan = plan_smart_extract(
            Path::new(".zip"),
            &entries,
            tmp.path(),
            &unsafe_fallback_policy,
        )
        .unwrap();
        assert_eq!(
            safe_plan.mode,
            SmartExtractMode::CreateArchiveSubdir("extracted".to_string())
        );
    }

    #[test]
    fn sanitize_folder_name_hardens_illegal_chars_bidi_trailing_ws_and_reserved_names() {
        let stem_cases = [
            ("foo .zip", "foo"),
            ("CON .zip", "CON_extracted"),
            ("NUL.zip", "NUL_extracted"),
            ("CONIN$.zip", "CONIN$_extracted"),
            ("CONOUT$.zip", "CONOUT$_extracted"),
            ("CON.v1.zip", "_CON.v1"),
            ("NUL .v1.zip", "_NUL .v1"),
            ("report:2026<v1>\"a|b?c*.zip", "report_2026_v1__a_b_c_"),
            ("gpj.\u{202E}exe.zip", "gpj.exe"),
            ("bad\x07\x1fname\x7f.zip", "badname"),
            ("name\u{00A0}\u{3000}\u{200B}\u{FEFF}.zip", "name"),
            ("\u{202E}\x01...\u{200B}.zip", "extracted"),
        ];

        for (input, expected) in stem_cases {
            let derived = derive_archive_stem(Path::new(input), "extracted");
            assert_eq!(derived, expected, "unexpected stem for '{input}'");
            assert!(
                is_safe_path_component(&derived),
                "derived stem '{derived}' for '{input}' must satisfy is_safe_path_component"
            );
        }

        // Direct `sanitize_folder_name` checks (including single-letter colon and separators).
        assert_eq!(sanitize_folder_name("a:b"), Some("a_b".to_string()));
        assert_eq!(sanitize_folder_name("../escape"), None);
        assert_eq!(sanitize_folder_name("a\\b"), None);
        assert_eq!(sanitize_folder_name("...   \u{00A0}\u{FEFF}"), None);
    }

    #[test]
    fn resolve_subdir_collision_refuses_preexisting_symlink_or_junction_dir() {
        let tmp = TestTempDir::new("symlink_collision");
        let output_base = tmp.path().join("out");
        let victim = tmp.path().join("victim");
        fs::create_dir_all(&output_base).unwrap();
        fs::create_dir_all(&victim).unwrap();

        let link_path = output_base.join("foo");
        let created = create_test_dir_link(&link_path, &victim);
        if created {
            let entries = vec![
                make_entry(0, "a.txt", false),
                make_entry(1, "b.txt", false),
            ];
            let plan = plan_smart_extract(
                Path::new("foo.zip"),
                &entries,
                &output_base,
                &SmartExtractPolicy::default(),
            )
            .unwrap();

            assert_eq!(
                plan.mode,
                SmartExtractMode::CreateArchiveSubdir("foo_1".to_string())
            );
            assert_eq!(plan.effective_output_dir, output_base.join("foo_1"));

            // Remove the symlink/junction cleanly before drop.
            let _ = fs::remove_file(&link_path).or_else(|_| fs::remove_dir(&link_path));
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
                .is_ok_and(|o| o.status.success())
        }
    }

    #[test]
    fn plan_smart_extract_folds_case_variants_into_single_root_preserving_first_display_name() {
        let entries = vec![
            make_entry(0, "Project/a.txt", false),
            make_entry(1, "project/sub/b.txt", false),
            make_entry(2, "PROJECT/", true),
        ];
        let base = Path::new("/tmp/out");
        let policy = SmartExtractPolicy {
            strip_single_redundant_dir: true,
            strip_matching_stem_only: true,
            ..Default::default()
        };

        let plan = plan_smart_extract(Path::new("project.zip"), &entries, base, &policy).unwrap();
        assert_eq!(plan.root_item_count, 1);
        assert_eq!(plan.single_root_name.as_deref(), Some("Project"));
        assert_eq!(
            plan.mode,
            SmartExtractMode::ExtractAndStripTopDir {
                top_dir: "Project".to_string()
            }
        );
        assert_eq!(
            plan.resolve_entry_destination("Project/a.txt").unwrap(),
            Some(base.join("a.txt"))
        );
        assert_eq!(
            plan.resolve_entry_destination("project/sub/b.txt").unwrap(),
            Some(base.join("sub").join("b.txt"))
        );
        assert_eq!(plan.resolve_entry_destination("PROJECT/").unwrap(), None);
    }

    #[test]
    fn plan_smart_extract_refuses_strip_when_single_root_collides_as_file_and_dir() {
        let base = Path::new("/tmp/out");
        let always_strip = SmartExtractPolicy {
            strip_single_redundant_dir: true,
            strip_matching_stem_only: false,
            ..Default::default()
        };

        // Exact file + dir collision (`foo` file and `foo/bar.txt`).
        let exact_collision = vec![
            make_entry(0, "foo", false),
            make_entry(1, "foo/bar.txt", false),
        ];
        let plan_exact =
            plan_smart_extract(Path::new("foo.zip"), &exact_collision, base, &always_strip)
                .unwrap();
        assert_eq!(plan_exact.mode, SmartExtractMode::ExtractFlat);
        assert_eq!(plan_exact.strip_prefix, None);
        assert_eq!(plan_exact.root_item_count, 1);
        assert_eq!(plan_exact.single_root_name.as_deref(), Some("foo"));

        // Case-insensitive file + dir collision (`Foo` file and `foo/bar.txt`).
        let ci_collision = vec![
            make_entry(0, "Foo", false),
            make_entry(1, "foo/bar.txt", false),
        ];
        let plan_ci =
            plan_smart_extract(Path::new("foo.zip"), &ci_collision, base, &always_strip).unwrap();
        assert_eq!(plan_ci.mode, SmartExtractMode::ExtractFlat);
        assert_eq!(plan_ci.strip_prefix, None);
        assert_eq!(plan_ci.root_item_count, 1);
        assert_eq!(plan_ci.single_root_name.as_deref(), Some("Foo"));
    }
}
