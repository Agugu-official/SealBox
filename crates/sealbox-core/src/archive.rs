use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArchiveFormat {
    SevenZip,
    Zip,
    Rar,
    Rar5,
    Tar,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    Brotli,
    Lz4,
    Lz5,
    Lizard,
    Iso,
    Cab,
    Other(String),
    Unknown,
}

impl ArchiveFormat {
    pub fn from_7z_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "7z" => Self::SevenZip,
            "zip" => Self::Zip,
            "rar" => Self::Rar,
            "rar5" => Self::Rar5,
            "tar" => Self::Tar,
            "gzip" | "gz" => Self::Gzip,
            "bzip2" | "bz2" => Self::Bzip2,
            "xz" => Self::Xz,
            "zstd" | "zst" => Self::Zstd,
            "brotli" | "br" => Self::Brotli,
            "lz4" => Self::Lz4,
            "lz5" => Self::Lz5,
            "lizard" => Self::Lizard,
            "iso" => Self::Iso,
            "cab" => Self::Cab,
            "" => Self::Unknown,
            other => Self::Other(other.to_string()),
        }
    }

    pub fn to_7z_name(&self) -> Option<&str> {
        match self {
            Self::SevenZip => Some("7z"),
            Self::Zip => Some("zip"),
            Self::Tar => Some("tar"),
            Self::Gzip => Some("gzip"),
            Self::Bzip2 => Some("bzip2"),
            Self::Xz => Some("xz"),
            Self::Zstd => Some("zstd"),
            Self::Brotli => Some("brotli"),
            Self::Lz4 => Some("lz4"),
            Self::Lz5 => Some("lz5"),
            Self::Lizard => Some("lizard"),
            Self::Other(s) if !s.is_empty() => Some(s.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CompressionMethod {
    #[default]
    Default,
    Store,
    Lzma2,
    FastLzma2,
    Deflate,
    Zstd,
    Brotli,
    Lz4,
    Lz5,
    Lizard,
    Custom(String),
}

impl CompressionMethod {
    pub fn to_7z_method(&self, format: &ArchiveFormat) -> Option<&str> {
        match self {
            Self::Default => None,
            Self::Store => match format {
                ArchiveFormat::Zip => Some("Store"),
                _ => Some("Copy"),
            },
            Self::Lzma2 => Some("LZMA2"),
            Self::FastLzma2 => Some("FLZMA2"),
            Self::Deflate => Some("Deflate"),
            Self::Zstd => match format {
                ArchiveFormat::Zip => Some("ZSTD"),
                _ => Some("zstd"),
            },
            Self::Brotli => Some("brotli"),
            Self::Lz4 => Some("lz4"),
            Self::Lz5 => Some("lz5"),
            Self::Lizard => Some("lizard"),
            Self::Custom(s) if !s.is_empty() => Some(s.as_str()),
            Self::Custom(_) => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompressItem {
    pub source_path: std::path::PathBuf,
    /// Relative path stored inside the archive using `/` separators.
    pub archive_path: String,
    pub size: u64,
    pub modified_unix_secs: i64,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub enum UpdateOperation {
    Keep(u32),
    Rename { old_index: u32, new_path: String },
    Add(CompressItem),
}

#[derive(Debug, Clone)]
pub struct CompressOptions {
    pub format: ArchiveFormat,
    pub method: CompressionMethod,
    pub level: Option<u32>,
    pub threads: u32,
    pub password: Option<crate::password::SecretPassword>,
    pub encrypt_headers: bool,
    pub solid: bool,
    pub dict_size_bytes: Option<u64>,
    pub word_size: Option<u32>,
    pub volume_size_bytes: Option<u64>,
    pub zip_encryption: Option<String>,
    pub comment: Option<String>,
    pub sfx_stub_path: Option<std::path::PathBuf>,
}

impl Default for CompressOptions {
    fn default() -> Self {
        Self {
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Default,
            level: Some(5),
            threads: 0,
            password: None,
            encrypt_headers: true,
            solid: true,
            dict_size_bytes: None,
            word_size: None,
            volume_size_bytes: None,
            zip_encryption: None,
            comment: None,
            sfx_stub_path: None,
        }
    }
}

/// Recursively collects filesystem files & directories into normalized `CompressItem` entries.
///
/// Uses `symlink_metadata` to skip symlinks (and Windows reparse points / NTFS junctions) as well
/// as non-regular special files (FIFOs, sockets, device nodes) so directory symlink loops cannot
/// stack-overflow and special files cannot hang archiving.
pub fn collect_compress_items(inputs: &[std::path::PathBuf]) -> crate::Result<Vec<CompressItem>> {
    use std::time::UNIX_EPOCH;

    fn is_skipped_entry(meta: &std::fs::Metadata) -> bool {
        if meta.file_type().is_symlink() || crate::security::is_symlink_or_reparse(meta) {
            return true;
        }
        !meta.is_dir() && !meta.is_file()
    }

    fn push_recursive(
        disk_path: &std::path::Path,
        rel_prefix: &str,
        out: &mut Vec<CompressItem>,
    ) -> crate::Result<()> {
        let meta = std::fs::symlink_metadata(disk_path)?;
        if is_skipped_entry(&meta) {
            return Ok(());
        }

        let modified_unix_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        if meta.is_dir() {
            out.push(CompressItem {
                source_path: disk_path.to_path_buf(),
                archive_path: rel_prefix.to_string(),
                size: 0,
                modified_unix_secs,
                is_dir: true,
            });
            let mut entries: Vec<_> = std::fs::read_dir(disk_path)?
                .collect::<std::io::Result<Vec<_>>>()?;
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let name = entry.file_name().to_string_lossy().into_owned();
                let child_rel = format!("{rel_prefix}/{name}");
                push_recursive(&entry.path(), &child_rel, out)?;
            }
        } else {
            out.push(CompressItem {
                source_path: disk_path.to_path_buf(),
                archive_path: rel_prefix.to_string(),
                size: meta.len(),
                modified_unix_secs,
                is_dir: false,
            });
        }
        Ok(())
    }

    let mut items = Vec::new();
    for input in inputs {
        match std::fs::symlink_metadata(input) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(crate::SealBoxError::NotFound(input.display().to_string()));
            }
            Err(err) => return Err(crate::SealBoxError::Io(err)),
        }
        let base_name = input
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| crate::SealBoxError::UnsafePath(input.display().to_string()))?;
        push_recursive(input, &base_name, &mut items)?;
    }
    Ok(items)
}

/// Returns `true` if `path` looks like a multi-volume archive segment (`.001`, `.part1.rar`,
/// `.part01.rar`, `.z01`, `.r00`, etc.) or has a companion split volume on disk (`foo.zip` with
/// `foo.z01`, or `foo.rar` with `foo.r00`).
pub fn is_multi_volume_archive(path: &std::path::Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Some((before_ext, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if before_ext.is_empty() || ext.is_empty() {
        return false;
    }

    let ext_bytes = ext.as_bytes();
    if ext_bytes.len() >= 3 && ext_bytes.iter().all(u8::is_ascii_digit) {
        return true;
    }
    if ext_bytes.len() >= 3
        && matches!(ext_bytes[0], b'z' | b'Z' | b'r' | b'R')
        && ext_bytes[1..].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    if let Some((prefix, part_seg)) = before_ext.rsplit_once('.') {
        let part_bytes = part_seg.as_bytes();
        if !prefix.is_empty()
            && part_bytes.len() > 4
            && part_bytes[..4].eq_ignore_ascii_case(b"part")
            && part_bytes[4..].iter().all(u8::is_ascii_digit)
        {
            return true;
        }
    }

    if ext.eq_ignore_ascii_case("zip") {
        let sibling_z01 = path.with_extension("z01");
        if std::fs::symlink_metadata(&sibling_z01).is_ok() {
            return true;
        }
    } else if ext.eq_ignore_ascii_case("rar") {
        let sibling_r00 = path.with_extension("r00");
        if std::fs::symlink_metadata(&sibling_r00).is_ok() {
            return true;
        }
    }

    false
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub index: u32,
    /// Normalized UTF-8 path using `/` separators.
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed_size: u64,
    pub modified_unix_secs: Option<i64>,
    pub crc32: Option<u32>,
    pub is_encrypted: bool,
    #[serde(default)]
    pub is_symlink: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveSummary {
    pub format: ArchiveFormat,
    pub entry_count: u32,
    pub total_uncompressed_size: u64,
    pub total_packed_size: u64,
    pub has_encrypted_headers: bool,
    pub has_encrypted_entries: bool,
    pub is_solid: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
    Ask,
    Overwrite,
    Skip,
    AutoRename,
    OverwriteOlder,
}

/// Optional parameters controlling how an archive is opened (password and legacy filename code page).
#[derive(Debug, Clone, Default)]
pub struct OpenOptions<'a> {
    pub password: Option<&'a str>,
    pub code_page: Option<u32>,
}

/// Parses a human-friendly code page specification into a Windows code page ID.
///
/// Returns `None` for `"auto"`, `"0"`, empty input, or unrecognized names.
pub fn parse_code_page(spec: &str) -> Option<u32> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(cp) = crate::encoding::CodepageId::from_name(trimmed) {
        return cp.to_windows_cp();
    }
    trimmed.parse::<u32>().ok().filter(|&cp| cp > 0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractOptions {
    pub output_dir: String,
    /// Empty means extract all entries.
    pub selected_indices: Vec<u32>,
    pub conflict_policy: ConflictPolicy,
    pub preserve_paths: bool,
    pub threads: u32,
    /// Optional hard cumulative uncompressed output byte cap enforced before disk writes.
    #[serde(default)]
    pub max_total_uncompressed_bytes: Option<u64>,
    /// Skip OS metadata junk entries (`.DS_Store`, `__MACOSX/`, `Thumbs.db`, `desktop.ini`, etc.).
    #[serde(default)]
    pub filter_junk: bool,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            output_dir: String::new(),
            selected_indices: Vec::new(),
            conflict_policy: ConflictPolicy::Ask,
            preserve_paths: true,
            threads: 0, // 0 = auto
            max_total_uncompressed_bytes: None,
            filter_junk: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub completed_bytes: u64,
    pub total_bytes: u64,
    pub current_entry: String,
}

/// Cooperative cancellation token shared across UI, scheduler, and native C++ engine callbacks.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    use super::*;
    use crate::password::SecretPassword;

    struct TestDir {
        path: PathBuf,
        links_to_remove: Vec<PathBuf>,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, AtomicOrdering::Relaxed);
            // Keep path short so Unix domain socket paths stay well below macOS's 104-byte sun_path limit.
            let path =
                std::env::temp_dir().join(format!("sb-arc-{}-{label}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create test temp dir");
            Self {
                path,
                links_to_remove: Vec::new(),
            }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn track_link(&mut self, link: PathBuf) {
            self.links_to_remove.push(link);
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            for link in self.links_to_remove.drain(..).rev() {
                let _ = fs::remove_file(&link).or_else(|_| fs::remove_dir(&link));
            }
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn create_dir_link(link_path: &Path, target_dir: &Path) -> bool {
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
    fn compress_options_debug_redacts_password() {
        let opts = CompressOptions {
            password: Some(SecretPassword::new("TopSecret")),
            ..CompressOptions::default()
        };
        let rendered = format!("{opts:?}");
        assert!(
            !rendered.contains("TopSecret"),
            "Debug output leaked plaintext password: {rendered}"
        );
        assert!(
            rendered.contains("[REDACTED]"),
            "Debug output missing [REDACTED] marker: {rendered}"
        );
    }

    #[test]
    fn collect_compress_items_skips_symlink_loops_and_non_regular_files() {
        let mut sandbox = TestDir::new("loop");
        let root = sandbox.path().join("root");
        let sub = root.join("sub");
        fs::create_dir_all(&sub).expect("create root/sub");

        let keep_file = root.join("keep.txt");
        let nested_file = sub.join("nested.txt");
        fs::write(&keep_file, b"hello").expect("write keep.txt");
        fs::write(&nested_file, b"nested").expect("write nested.txt");

        // Self-referential directory symlink / NTFS junction loop: root/loop_self -> root.
        let loop_link = root.join("loop_self");
        assert!(
            create_dir_link(&loop_link, &root),
            "failed to create directory symlink/junction loop for test"
        );
        sandbox.track_link(loop_link.clone());

        // Best-effort file symlink (always works on Unix; works on Windows with Developer Mode).
        let file_link = root.join("linked_keep.txt");
        #[cfg(unix)]
        let file_link_created = std::os::unix::fs::symlink(&keep_file, &file_link).is_ok();
        #[cfg(windows)]
        let file_link_created = std::os::windows::fs::symlink_file(&keep_file, &file_link).is_ok();
        if file_link_created {
            sandbox.track_link(file_link.clone());
        }

        // Non-regular special file (Unix domain socket: !is_dir && !is_file && !is_symlink).
        #[cfg(unix)]
        let _unix_socket_guard = {
            let sock_path = root.join("s.sock");
            let listener = std::os::unix::net::UnixListener::bind(&sock_path)
                .expect("create unix domain socket");
            sandbox.track_link(sock_path);
            listener
        };

        let items = collect_compress_items(std::slice::from_ref(&root))
            .expect("collect_compress_items must succeed without looping or hanging");
        let rel_paths: Vec<&str> = items.iter().map(|i| i.archive_path.as_str()).collect();
        assert_eq!(
            rel_paths,
            vec!["root", "root/keep.txt", "root/sub", "root/sub/nested.txt"]
        );

        // Passing a symlink/junction directly as a top-level input is safely skipped.
        let direct_link_items = collect_compress_items(std::slice::from_ref(&loop_link))
            .expect("direct symlink input should be skipped, not fail");
        assert!(direct_link_items.is_empty());

        // Missing inputs still return NotFound.
        let missing = sandbox.path().join("does_not_exist.txt");
        assert!(matches!(
            collect_compress_items(&[missing]),
            Err(crate::SealBoxError::NotFound(_))
        ));
    }

    #[test]
    fn parse_code_page_handles_aliases_and_numeric_ids() {
        assert_eq!(parse_code_page("auto"), None);
        assert_eq!(parse_code_page("AUTO"), None);
        assert_eq!(parse_code_page("0"), None);
        assert_eq!(parse_code_page(""), None);
        assert_eq!(parse_code_page("utf8"), Some(65001));
        assert_eq!(parse_code_page("UTF-8"), Some(65001));
        assert_eq!(parse_code_page("65001"), Some(65001));
        assert_eq!(parse_code_page("gbk"), Some(936));
        assert_eq!(parse_code_page("GB18030"), Some(936));
        assert_eq!(parse_code_page("cp936"), Some(936));
        assert_eq!(parse_code_page("936"), Some(936));
        assert_eq!(parse_code_page("shift-jis"), Some(932));
        assert_eq!(parse_code_page("shift_jis"), Some(932));
        assert_eq!(parse_code_page("sjis"), Some(932));
        assert_eq!(parse_code_page("cp932"), Some(932));
        assert_eq!(parse_code_page("932"), Some(932));
        assert_eq!(parse_code_page("big5"), Some(950));
        assert_eq!(parse_code_page("cp950"), Some(950));
        assert_eq!(parse_code_page("950"), Some(950));
        assert_eq!(parse_code_page("euc-kr"), Some(949));
        assert_eq!(parse_code_page("cp949"), Some(949));
        assert_eq!(parse_code_page("949"), Some(949));
        assert_eq!(parse_code_page("437"), Some(437));
        assert_eq!(parse_code_page("invalid-cp"), None);
    }
}
