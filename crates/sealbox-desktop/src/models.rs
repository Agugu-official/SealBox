//! Desktop view state, image cache and nested archives. Slint's lazy row models
//! live in [`crate::state`] and read only the requested rows from the active tab.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use sealbox_sdk::{
    ArchiveEntry, ArchiveFormat, ArchiveSummary, CodepageId, DecodedImage, SecretPassword,
    SecureTempDir, SortColumn, SortOrder, TreeNode, VirtualTree, is_likely_text_ext,
    is_nested_archive_entry, is_supported_image_ext, list_image_entry_indices,
    remap_mojibake_entry_name,
};
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

/// Default hard memory cap for [`ByteCappedImageCache`] (32 MiB across full + thumbnails).
pub const DEFAULT_IMAGE_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;

const SECS_PER_DAY: i64 = 86_400;

// ============================================================================
// 1. Formatting Helpers
// ============================================================================

/// Formats a byte count using binary IEC units (e.g. `512 B`, `3.80 KiB`, `1.42 MiB`).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.2} {}", UNITS[unit])
}

/// Formats the packed-to-uncompressed compression ratio as a rounded percentage (e.g. `64%`, `-`).
///
/// Returns `"-"` when `size == 0`. Uses `u128` cross-arithmetic to stay exact and overflow-free.
pub fn format_ratio(size: u64, packed: u64) -> String {
    if size == 0 {
        return "-".to_string();
    }
    let size_u128 = u128::from(size);
    let pct = (u128::from(packed) * 100 + size_u128 / 2) / size_u128;
    format!("{pct}%")
}

/// Formats an optional Unix timestamp (seconds since 1970-01-01 UTC) as `YYYY-MM-DD HH:MM`
/// using pure-Rust proleptic Gregorian civil-from-days arithmetic (no `chrono` dependency).
///
/// Returns `"-"` for `None` or out-of-range timestamps outside years `0001..=9999`.
pub fn format_unix_secs(unix_secs: Option<i64>) -> String {
    format_unix_secs_with_offset(unix_secs, 0)
}

/// Formats an optional Unix timestamp shifted by `utc_offset_secs` as `YYYY-MM-DD HH:MM`.
///
/// Returns `"-"` for `None`, arithmetic overflow, or years outside `0001..=9999`.
pub fn format_unix_secs_with_offset(unix_secs: Option<i64>, utc_offset_secs: i32) -> String {
    let Some(secs) = unix_secs else {
        return "-".to_string();
    };
    let Some(adjusted) = secs.checked_add(i64::from(utc_offset_secs)) else {
        return "-".to_string();
    };

    let days = adjusted.div_euclid(SECS_PER_DAY);
    let sec_of_day = adjusted.rem_euclid(SECS_PER_DAY);

    let Some((year, month, day)) = civil_from_days(days) else {
        return "-".to_string();
    };
    if !(1..=9999).contains(&year) {
        return "-".to_string();
    }

    let hour = (sec_of_day / 3600) as u32;
    let minute = ((sec_of_day % 3600) / 60) as u32;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}")
}

/// Converts days since `1970-01-01` into `(year, month, day)` using Howard Hinnant's
/// branch-free proleptic Gregorian `civil_from_days` algorithm.
fn civil_from_days(days_since_unix_epoch: i64) -> Option<(i64, u32, u32)> {
    let z = days_since_unix_epoch.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64; // [0, 146_096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64).checked_add(era.checked_mul(400)?)?;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y.checked_add(i64::from(m <= 2))?;
    Some((year, m as u32, d as u32))
}

/// Formats an optional CRC-32 checksum as uppercase 8-hex-digit text (`08X`) or `"-"`.
pub fn format_crc32(crc: Option<u32>) -> String {
    match crc {
        Some(value) => format!("{value:08X}"),
        None => "-".to_string(),
    }
}

/// Returns a compact uppercase type badge for list rows (`"LNK"`, `"DIR"`, `"IMG"`, `"ARC"`,
/// `"TXT"`, or `"BIN"`).
///
/// Symlinks take precedence over directories and extensions so unsafe link entries remain
/// visually unmistakable in the desktop UI.
pub fn file_type_badge(name: &str, is_dir: bool, is_symlink: bool) -> &'static str {
    if is_symlink {
        "LNK"
    } else if is_dir {
        "DIR"
    } else if is_supported_image_ext(name) {
        "IMG"
    } else if is_nested_archive_entry(name) {
        "ARC"
    } else if is_likely_text_ext(name) {
        "TXT"
    } else {
        "BIN"
    }
}

/// Returns a semantic file-icon category for Explorer rows.
///
/// Exact 11 values: `"symlink"`, `"folder"`, `"archive"`, `"image"`, `"code"`, `"config"`,
/// `"doc"`, `"media"`, `"font"`, `"exec"`, `"file"`.
pub fn file_icon_kind(name: &str, is_dir: bool, is_symlink: bool) -> &'static str {
    if is_symlink {
        return "symlink";
    }
    if is_dir {
        return "folder";
    }
    if is_nested_archive_entry(name) {
        return "archive";
    }

    let leaf = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let lower_leaf = leaf.to_ascii_lowercase();

    if is_supported_image_ext(leaf) {
        return "image";
    }

    match lower_leaf.as_str() {
        ".gitignore" | ".editorconfig" | ".gitattributes" | ".env" | "cmakelists.txt"
        | "dockerfile" | "makefile" => return "config",
        "license" | "readme" => return "doc",
        _ => {}
    }

    let ext = lower_leaf
        .rsplit_once('.')
        .filter(|(stem, _)| !stem.is_empty())
        .map(|(_, ext)| ext)
        .unwrap_or("");

    match ext {
        "svg" | "ico" | "tiff" | "tif" => "image",
        "rs" | "py" | "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "c" | "h" | "cc" | "cpp"
        | "hpp" | "cs" | "go" | "java" | "kt" | "gd" | "gdscript" | "lua" | "sh" | "ps1"
        | "bat" | "cmd" | "sql" | "css" | "scss" | "html" | "htm" | "php" | "rb" | "swift" => {
            "code"
        }
        "json" | "toml" | "yaml" | "yml" | "xml" | "ini" | "cfg" | "conf" | "env" | "lock"
        | "props" | "targets" | "cmake" => "config",
        "md" | "txt" | "rst" | "log" | "csv" | "tsv" | "pdf" | "doc" | "docx" | "rtf"
        | "license" | "readme" => "doc",
        "mp3" | "wav" | "ogg" | "flac" | "m4a" | "aac" | "mp4" | "mkv" | "avi" | "mov" | "webm" => {
            "media"
        }
        "ttf" | "otf" | "woff" | "woff2" => "font",
        "exe" | "dll" | "so" | "dylib" | "msi" | "appimage" | "deb" | "rpm" | "apk" | "wasm"
        | "bin" => "exec",
        _ => "file",
    }
}

/// Formats an [`ArchiveFormat`] into a compact uppercase badge (e.g. `"7Z"`, `"ZIP"`, `"RAR5"`).
pub fn format_archive_badge(format: &ArchiveFormat) -> String {
    match format {
        ArchiveFormat::SevenZip => "7Z".to_string(),
        ArchiveFormat::Zip => "ZIP".to_string(),
        ArchiveFormat::Rar => "RAR".to_string(),
        ArchiveFormat::Rar5 => "RAR5".to_string(),
        ArchiveFormat::Tar => "TAR".to_string(),
        ArchiveFormat::Gzip => "GZ".to_string(),
        ArchiveFormat::Bzip2 => "BZ2".to_string(),
        ArchiveFormat::Xz => "XZ".to_string(),
        ArchiveFormat::Zstd => "ZST".to_string(),
        ArchiveFormat::Brotli => "BR".to_string(),
        ArchiveFormat::Lz4 => "LZ4".to_string(),
        ArchiveFormat::Lz5 => "LZ5".to_string(),
        ArchiveFormat::Lizard => "LIZ".to_string(),
        ArchiveFormat::Iso => "ISO".to_string(),
        ArchiveFormat::Cab => "CAB".to_string(),
        ArchiveFormat::Other(name) if !name.trim().is_empty() => name.trim().to_ascii_uppercase(),
        ArchiveFormat::Other(_) | ArchiveFormat::Unknown => "ARC".to_string(),
    }
}

// ============================================================================
// 2. Archive Row Data & Virtualized View Controller
// ============================================================================

/// Pure-Rust presentation row produced lazily by [`ArchiveViewController::get_row`].
///
/// Maps directly onto Slint's generated `FileRow` struct in `main.rs` without pre-formatting
/// strings for off-screen archive entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveRowData {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub entry_index: Option<u32>,
    pub size_bytes: u64,
    pub packed_bytes: u64,
    pub size_text: String,
    pub packed_text: String,
    pub ratio_text: String,
    pub modified_text: String,
    pub crc_text: String,
    pub is_encrypted: bool,
    pub is_symlink: bool,
    pub is_image: bool,
    pub is_nested_archive: bool,
    pub badge: &'static str,
    pub icon_kind: &'static str,
    pub icon_index: i32,
    pub selected: bool,
}

impl ArchiveRowData {
    /// Materializes a single presentation row from a [`TreeNode`] and its selection flag.
    pub fn from_tree_node(node: &TreeNode, selected: bool) -> Self {
        let size_text = if node.is_dir && node.size == 0 {
            "-".to_string()
        } else {
            format_bytes(node.size)
        };
        let packed_text = if node.is_dir && node.packed_size == 0 {
            "-".to_string()
        } else {
            format_bytes(node.packed_size)
        };
        let ratio_text = if node.is_dir {
            "-".to_string()
        } else {
            format_ratio(node.size, node.packed_size)
        };

        let is_regular = !node.is_dir && !node.is_symlink;
        let is_image = is_regular && is_supported_image_ext(&node.name);
        let is_nested_archive = is_regular && is_nested_archive_entry(&node.name);
        let badge = file_type_badge(&node.name, node.is_dir, node.is_symlink);
        let icon_kind = file_icon_kind(&node.name, node.is_dir, node.is_symlink);
        let icon_index = crate::file_icons::classify_file_icon_index(
            &node.full_path,
            &node.name,
            node.is_dir,
            node.is_symlink,
        );

        Self {
            name: node.name.clone(),
            full_path: node.full_path.clone(),
            is_dir: node.is_dir,
            entry_index: node.entry_index,
            size_bytes: node.size,
            packed_bytes: node.packed_size,
            size_text,
            packed_text,
            ratio_text,
            modified_text: format_unix_secs(node.modified_unix_secs),
            crc_text: format_crc32(node.crc32),
            is_encrypted: node.is_encrypted,
            is_symlink: node.is_symlink,
            is_image,
            is_nested_archive,
            badge,
            icon_kind,
            icon_index,
            selected,
        }
    }
}

/// Visible row (directory or file) for the VS Code-style Explorer tree sidebar.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExplorerNodeData {
    pub path: String,
    pub name: String,
    pub depth: usize,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub entry_index: Option<u32>,
    pub active: bool,
    pub has_children: bool,
    pub expanded: bool,
    pub active_guide_depth: i32,
    pub icon_index: i32,
}

// Folder names and icons live once per directory, outside the file rows.
#[derive(Debug, Default)]
struct ExplorerDir {
    path: String,
    display_name: String,
    icon_closed: i32,
    icon_open: i32,
    has_children: bool,
    expanded: bool,
}

#[derive(Debug)]
struct ExplorerRowRef {
    dir_id: u32,
    /// None identifies the directory itself, Some its file at this offset.
    child_idx: Option<u32>,
    depth: u16,
    active: bool,
    active_guide_depth: i8,
}

#[derive(Debug, Default)]
struct ExplorerTreeIndex {
    dirs: Vec<ExplorerDir>,
    rows: Vec<ExplorerRowRef>,
}

/// Compact indexed projection into [`VirtualTree`] that avoids cloning `TreeNode`s or
/// formatting strings for off-screen rows even in 100,000+ entry archives.
#[derive(Debug)]
enum VisibleRows {
    /// Fast path: direct children of `current_dir` in `VirtualTree`'s native order
    /// (empty filter, `SortColumn::Name`, `SortOrder::Asc`). Zero heap allocation.
    LocalNatural(usize),
    /// Filtered and/or custom-sorted indices into `tree.list_dir_page(&current_dir, 0, usize::MAX)`.
    LocalIndices(Vec<usize>),
    /// Cross-directory global search matches stored as `(dir_table_idx, child_idx)`.
    GlobalRefs(NodeRefs),
}

impl Default for VisibleRows {
    fn default() -> Self {
        Self::LocalNatural(0)
    }
}

/// Share directory names between rows, both for global search and archive-order lookup.
#[derive(Debug, Default)]
struct NodeRefs {
    dirs: Vec<String>,
    refs: Vec<(u32, u32)>,
}

impl NodeRefs {
    fn get<'a>(&self, tree: &'a VirtualTree, idx: usize) -> Option<&'a TreeNode> {
        let &(dir_idx, child_idx) = self.refs.get(idx)?;
        let dir = self.dirs.get(dir_idx as usize)?;
        tree.list_dir_page(dir, child_idx as usize, 1).first()
    }
}

#[derive(Debug)]
enum EntryLookup {
    Indexed(NodeRefs),
    Original(Vec<ArchiveEntry>),
}

impl Default for EntryLookup {
    fn default() -> Self {
        Self::Indexed(NodeRefs::default())
    }
}

impl EntryLookup {
    /// Most archives have one tree node per raw entry. Keep originals whenever
    /// remapping, duplicate names, path normalization or sparse IDs would lose data.
    fn new(entries: Vec<ArchiveEntry>, tree: &VirtualTree, codepage: CodepageId) -> Self {
        if codepage != CodepageId::Auto {
            return Self::Original(entries);
        }
        let mut dirs = Vec::new();
        let mut refs = vec![(0, 0); entries.len()];
        let mut count = 0;
        for dir in tree.list_dir_sidebar() {
            if dir.child_count == 0 {
                continue;
            }
            let children = tree.list_dir_page(&dir.path, 0, usize::MAX);
            for (offset, node) in children.iter().enumerate() {
                let Some(idx) = node.entry_index else {
                    continue;
                };
                let Some(raw) = entries.get(idx as usize) else {
                    return Self::Original(entries);
                };
                if raw.index != idx || raw.path != node.full_path {
                    return Self::Original(entries);
                }
                refs[idx as usize] = (dirs.len() as u32, offset as u32);
                count += 1;
            }
            dirs.push(dir.path);
        }
        if count == entries.len() {
            Self::Indexed(NodeRefs { dirs, refs })
        } else {
            Self::Original(entries)
        }
    }
}

/// Stateful controller managing a single open archive's [`VirtualTree`], navigation,
/// codepage remapping, sorting, local/global filtering, and multi-selection.
#[derive(Debug, Default)]
pub struct ArchiveViewController {
    entries: EntryLookup,
    image_indices: Vec<u32>,
    tree: VirtualTree,
    codepage: CodepageId,
    current_dir: String,
    filter_query: String,
    global_search: bool,
    sort_col: SortColumn,
    sort_order: SortOrder,
    visible: VisibleRows,
    selected_entry_indices: BTreeSet<u32>,
    selected_dir_paths: BTreeSet<String>,
    expanded_dirs: BTreeSet<String>,
    active_explorer_file: Option<String>,
    explorer: ExplorerTreeIndex,
}

impl ArchiveViewController {
    /// Builds a controller from raw archive entries using [`CodepageId::Auto`].
    #[cfg(test)]
    fn from_entries(entries: Vec<ArchiveEntry>) -> Self {
        Self::from_entries_with_codepage(entries, CodepageId::Auto)
    }

    /// Builds a controller from raw archive entries under an initial [`CodepageId`].
    pub fn from_entries_with_codepage(entries: Vec<ArchiveEntry>, codepage: CodepageId) -> Self {
        let tree = VirtualTree::from_entries_with_codepage(&entries, codepage);
        let mut controller = Self {
            image_indices: list_image_entry_indices(&entries),
            entries: EntryLookup::new(entries, &tree, codepage),
            tree,
            codepage,
            ..Self::default()
        };
        controller.init_default_expanded_dirs();
        controller.refresh_visible();
        controller.refresh_explorer();
        controller
    }

    /// Materialize only entries requested for preview, rename or drag-out.
    pub fn entry_by_index(&self, index: u32) -> Option<ArchiveEntry> {
        match &self.entries {
            EntryLookup::Original(entries) => entries
                .get(index as usize)
                .filter(|e| e.index == index)
                .or_else(|| entries.iter().find(|e| e.index == index))
                .cloned(),
            EntryLookup::Indexed(refs) => {
                let node = refs.get(&self.tree, index as usize)?;
                Some(ArchiveEntry {
                    index,
                    path: node.full_path.clone(),
                    is_dir: node.is_dir,
                    size: node.size,
                    packed_size: node.packed_size,
                    modified_unix_secs: node.modified_unix_secs,
                    crc32: node.crc32,
                    is_encrypted: node.is_encrypted,
                    is_symlink: node.is_symlink,
                })
            }
        }
    }

    /// Never target an invisible selection when previewing or renaming a single item.
    pub fn focused_entry(&self, row: i32) -> Option<ArchiveEntry> {
        if row >= 0 {
            return self.entry_by_index(self.get_node(row as usize)?.entry_index?);
        }
        if !self.filter_query.is_empty() {
            return None;
        }
        let entry = self.entry_by_index(*self.selected_entry_indices.first()?)?;
        (parent_dir_of(&self.display_path_for_entry(&entry)) == self.current_dir).then_some(entry)
    }

    /// Returns the codepage-remapped normalized display path for an archive entry.
    pub fn display_path_for_entry(&self, entry: &ArchiveEntry) -> String {
        if self.codepage == CodepageId::Auto {
            normalize_dir_path(&entry.path)
        } else {
            remap_normalized_path(&entry.path, self.codepage)
        }
    }

    pub fn codepage(&self) -> CodepageId {
        self.codepage
    }

    pub fn current_dir(&self) -> &str {
        &self.current_dir
    }

    pub fn filter_query(&self) -> &str {
        &self.filter_query
    }

    pub fn searching_archive(&self) -> bool {
        self.global_search
    }

    pub fn sort_col(&self) -> SortColumn {
        self.sort_col
    }

    pub fn sort_order(&self) -> SortOrder {
        self.sort_order
    }

    pub fn selected_count(&self) -> usize {
        self.selected_entry_indices.len()
    }

    pub fn has_selection(&self) -> bool {
        !self.selected_entry_indices.is_empty()
    }

    /// Live-switches the filename codepage without re-reading disk.
    ///
    /// Preserves `selected_entry_indices` (since entry indices are codepage-invariant) and
    /// resets `current_dir` to root if the previously open directory name changed under remapping.
    pub fn set_codepage(&mut self, codepage: CodepageId) {
        if self.codepage == codepage {
            return;
        }
        let entries = match &mut self.entries {
            EntryLookup::Original(entries) => std::mem::take(entries),
            EntryLookup::Indexed(rows) => (0..rows.refs.len())
                .map(|i| {
                    self.entry_by_index(i as u32)
                        .expect("complete raw entry index")
                })
                .collect(),
        };
        self.tree = VirtualTree::default();
        self.tree = VirtualTree::from_entries_with_codepage(&entries, codepage);
        self.entries = EntryLookup::new(entries, &self.tree, codepage);
        self.codepage = codepage;
        self.selected_dir_paths.clear();
        self.active_explorer_file = None;
        let had_non_root_expanded = self.expanded_dirs.iter().any(|d| !d.is_empty());
        let current_survived = self.current_dir.is_empty() || self.dir_exists(&self.current_dir);
        if !current_survived {
            self.current_dir.clear();
        }
        self.prune_expanded_dirs();
        let has_non_root_after = self.expanded_dirs.iter().any(|d| !d.is_empty());
        if !current_survived || (had_non_root_expanded && !has_non_root_after) {
            self.init_default_expanded_dirs();
        } else {
            let cur = self.current_dir.clone();
            self.expand_ancestors_of(&cur);
        }
        self.refresh_visible();
        self.refresh_explorer();
    }

    /// Navigates into `dir_path` (normalized for `/` and `\` separators).
    ///
    /// Returns `true` if `dir_path` exists as root or a directory in the virtual tree, or
    /// `false` without mutating state if the target does not exist.
    pub fn navigate_to(&mut self, dir_path: &str) -> bool {
        let normalized = normalize_dir_path(dir_path);
        if !self.dir_exists(&normalized) {
            return false;
        }
        self.active_explorer_file = None;
        self.expand_ancestors_of(&normalized);
        self.show_directory(normalized, self.global_search);
        self.refresh_explorer();
        true
    }

    fn show_directory(&mut self, dir: String, clear_filter: bool) {
        if self.current_dir == dir && (!clear_filter || self.filter_query.is_empty()) {
            return;
        }
        self.current_dir = dir;
        if clear_filter {
            self.filter_query.clear();
            self.global_search = false;
        }
        self.refresh_visible();
    }

    /// Returns to the original directory from archive search, otherwise navigates one level up toward the archive root (`""`).
    ///
    /// Returns `false` if already at root.
    pub fn navigate_up(&mut self) -> bool {
        if self.global_search {
            self.set_filter("", false);
            return true;
        }
        if self.current_dir.is_empty() {
            return false;
        }
        self.active_explorer_file = None;
        match self.current_dir.rfind('/') {
            Some(pos) => self.current_dir.truncate(pos),
            None => self.current_dir.clear(),
        }
        self.refresh_visible();
        self.refresh_explorer();
        true
    }

    /// Updates the filter query and local/global search scope, recomputing visible indices.
    pub fn set_filter(&mut self, query: impl Into<String>, global_search: bool) {
        let new_query = query.into();
        let global_search = global_search && !new_query.trim().is_empty();
        if self.filter_query == new_query && self.global_search == global_search {
            return;
        }
        self.filter_query = new_query;
        self.global_search = global_search;
        self.refresh_visible();
    }

    /// Toggles sorting on `col`: clicking the active column flips `Asc <-> Desc`; clicking a
    /// different column switches to it with `SortOrder::Asc`.
    pub fn toggle_sort(&mut self, col: SortColumn) {
        if self.sort_col == col {
            self.sort_order = match self.sort_order {
                SortOrder::Asc => SortOrder::Desc,
                SortOrder::Desc => SortOrder::Asc,
            };
        } else {
            self.sort_col = col;
            self.sort_order = SortOrder::Asc;
        }
        self.refresh_visible();
    }

    /// Toggles selection for visible row `idx`, returning its new selected state.
    ///
    /// Selecting a directory adds its entire subtree's archive entry indices so "Extract Selected"
    /// includes all nested files (even for implicit directories with `entry_index == None`).
    pub fn toggle_select(&mut self, idx: usize) -> bool {
        let Some(node) = self.get_node(idx) else {
            return false;
        };
        let is_dir = node.is_dir;
        let entry_index = node.entry_index;
        let full_path = node.full_path.clone();

        if !is_dir {
            let Some(entry_idx) = entry_index else {
                return false;
            };
            if self.selected_entry_indices.remove(&entry_idx) {
                self.deselect_ancestors(&full_path);
                return false;
            }
            self.selected_entry_indices.insert(entry_idx);
            return true;
        }

        let (subtree_indices, subtree_dirs) =
            self.collect_subtree_indices_and_dirs(&full_path, entry_index);
        let currently_selected = self.selected_dir_paths.contains(&full_path)
            || entry_index.is_some_and(|i| self.selected_entry_indices.contains(&i));

        if currently_selected {
            for entry_idx in subtree_indices {
                self.selected_entry_indices.remove(&entry_idx);
            }
            for dir in subtree_dirs {
                self.selected_dir_paths.remove(&dir);
            }
            self.deselect_ancestors(&full_path);
            false
        } else {
            self.selected_entry_indices.extend(subtree_indices);
            self.selected_dir_paths.extend(subtree_dirs);
            true
        }
    }

    /// Toggles selection for a specific archive `entry_index`, returning its new selected state.
    pub fn toggle_select_entry(&mut self, entry_index: u32) -> bool {
        if self.selected_entry_indices.remove(&entry_index) {
            let entry_path = if self.selected_dir_paths.is_empty() {
                None
            } else {
                self.entry_by_index(entry_index).map(|entry| {
                    let normalized = if self.codepage == CodepageId::Auto {
                        normalize_dir_path(&entry.path)
                    } else {
                        remap_normalized_path(&entry.path, self.codepage)
                    };
                    (entry.is_dir, normalized)
                })
            };
            if let Some((is_dir, normalized)) = entry_path {
                if is_dir {
                    self.selected_dir_paths.remove(&normalized);
                }
                self.deselect_ancestors(&normalized);
            }
            return false;
        }
        self.selected_entry_indices.insert(entry_index);
        true
    }

    /// Clears all selected entries and directories.
    pub fn clear_selection(&mut self) {
        self.selected_entry_indices.clear();
        self.selected_dir_paths.clear();
    }

    /// Returns all selected archive entry indices sorted ascending and deduplicated.
    pub fn selected_indices_vec(&self) -> Vec<u32> {
        self.selected_entry_indices.iter().copied().collect()
    }

    /// Number of raw archive entries, independent of navigation and filtering.
    pub fn entry_count(&self) -> usize {
        self.tree.total_entries()
    }

    /// Returns the number of rows currently visible in the list viewport.
    pub fn row_count(&self) -> usize {
        match &self.visible {
            VisibleRows::LocalNatural(len) => *len,
            VisibleRows::LocalIndices(indices) => indices.len(),
            VisibleRows::GlobalRefs(rows) => rows.refs.len(),
        }
    }

    /// Borrows the underlying [`TreeNode`] at visible row `idx` without allocating strings.
    pub fn get_node(&self, idx: usize) -> Option<&TreeNode> {
        match &self.visible {
            VisibleRows::LocalNatural(len) => {
                if idx >= *len {
                    return None;
                }
                self.tree.list_dir_page(&self.current_dir, idx, 1).first()
            }
            VisibleRows::LocalIndices(indices) => {
                let &child_idx = indices.get(idx)?;
                self.tree
                    .list_dir_page(&self.current_dir, child_idx, 1)
                    .first()
            }
            VisibleRows::GlobalRefs(rows) => rows.get(&self.tree, idx),
        }
    }

    pub fn is_row_selected(&self, row: i32) -> bool {
        row >= 0
            && self
                .get_node(row as usize)
                .is_some_and(|node| self.is_node_selected(node))
    }

    /// Materializes the formatted [`ArchiveRowData`] for visible row `idx` on demand.
    pub fn get_row(&self, idx: usize) -> Option<ArchiveRowData> {
        let node = self.get_node(idx)?;
        let selected = self.is_node_selected(node);
        Some(ArchiveRowData::from_tree_node(node, selected))
    }

    /// Returns navigation breadcrumbs `[(label, normalized_path)]` for `current_dir`.
    pub fn breadcrumbs(&self) -> Vec<(String, String)> {
        VirtualTree::breadcrumbs(&self.current_dir)
    }

    /// Returns the number of visible rows (dirs + files) in the Explorer tree sidebar.
    pub fn explorer_row_count(&self) -> usize {
        self.explorer.rows.len()
    }

    /// Materializes a single visible Explorer tree row on demand.
    pub fn get_explorer_row(&self, idx: usize) -> Option<ExplorerNodeData> {
        let row = self.explorer.rows.get(idx)?;
        let dir = self.explorer.dirs.get(row.dir_id as usize)?;
        let mut data = ExplorerNodeData {
            depth: row.depth as usize,
            active: row.active,
            active_guide_depth: i32::from(row.active_guide_depth),
            ..Default::default()
        };
        if let Some(offset) = row.child_idx {
            let node = self
                .tree
                .list_dir_page(&dir.path, offset as usize, 1)
                .first()?;
            data.path = node.full_path.clone();
            data.name = node.name.clone();
            data.is_symlink = node.is_symlink;
            data.entry_index = node.entry_index;
            data.icon_index = crate::file_icons::classify_file_icon_index(
                &node.full_path,
                &node.name,
                false,
                node.is_symlink,
            );
        } else {
            data.path = dir.path.clone();
            data.name = dir.display_name.clone();
            data.is_dir = true;
            data.has_children = dir.has_children;
            data.expanded = dir.expanded;
            data.icon_index = if dir.expanded {
                dir.icon_open
            } else {
                dir.icon_closed
            };
        }
        Some(data)
    }

    /// Toggles the expanded state of `dir` (normalized). Returns `true` if state changed.
    ///
    /// Root `""`, empty directories, and unknown paths are ignored and return `false`.
    pub fn toggle_dir_expanded(&mut self, dir: &str) -> bool {
        let normalized = normalize_dir_path(dir);
        if normalized.is_empty() || !self.dir_is_non_empty(&normalized) {
            return false;
        }
        if !self.expanded_dirs.remove(&normalized) {
            self.expanded_dirs.insert(normalized);
        }
        self.refresh_explorer();
        true
    }

    /// Handles a VS Code-style click on a directory row in the Explorer tree (or pane header root `""`).
    ///
    /// Returns `(dir_changed, explorer_changed)`.
    pub fn click_explorer_dir(&mut self, dir: &str) -> (bool, bool) {
        let normalized = normalize_dir_path(dir);
        if !self.dir_exists(&normalized) {
            return (false, false);
        }
        let had_active_file = self.active_explorer_file.take().is_some();
        if self.current_dir != normalized || self.global_search {
            self.expand_ancestors_of(&normalized);
            if !normalized.is_empty() && self.dir_is_non_empty(&normalized) {
                self.expanded_dirs.insert(normalized.clone());
            }
            self.show_directory(normalized, self.global_search);
            self.refresh_explorer();
            return (true, true);
        }

        let toggled = if !normalized.is_empty() && self.dir_is_non_empty(&normalized) {
            if !self.expanded_dirs.remove(&normalized) {
                self.expanded_dirs.insert(normalized);
            }
            true
        } else {
            false
        };
        let explorer_changed = had_active_file || toggled;
        if explorer_changed {
            self.refresh_explorer();
        }
        (false, explorer_changed)
    }

    /// Reveal and select a file clicked in the Explorer tree, clearing any filter.
    pub fn select_explorer_file(
        &mut self,
        full_path: &str,
        entry_index: Option<u32>,
    ) -> Option<usize> {
        let row = self.focus_in_parent(normalize_dir_path(full_path), false)?;
        self.clear_selection();
        if let Some(idx) = entry_index {
            self.selected_entry_indices.insert(idx);
        }
        Some(row)
    }

    /// Reveal a hit without replacing selections from other folders.
    pub fn locate_result(&mut self, row: usize) -> Option<usize> {
        if !self.global_search {
            return None;
        }
        let node = self.get_node(row)?;
        self.focus_in_parent(node.full_path.clone(), node.is_dir)
    }

    fn focus_in_parent(&mut self, normalized: String, is_dir: bool) -> Option<usize> {
        let parent = parent_dir_of(&normalized).to_string();
        if !self.dir_exists(&parent) {
            return None;
        }
        self.expand_ancestors_of(&parent);
        if self.dir_is_non_empty(&parent) {
            self.expanded_dirs.insert(parent.clone());
        }
        self.show_directory(parent, true);
        self.active_explorer_file = (!is_dir).then(|| normalized.clone());
        self.refresh_explorer();

        let count = self.row_count();
        (0..count).find(|&row_idx| {
            self.get_node(row_idx)
                .is_some_and(|node| node.full_path == normalized)
        })
    }

    /// Collapses all directories under the pane-header root.
    ///
    /// Returns `true` if the expanded set changed.
    pub fn collapse_all_dirs(&mut self) -> bool {
        if self.expanded_dirs.is_empty() {
            return false;
        }
        self.expanded_dirs.clear();
        self.refresh_explorer();
        true
    }

    /// Expands every non-empty non-root directory (including leaf directories that hold only files).
    ///
    /// Returns `true` if the expanded set changed.
    pub fn expand_all_dirs(&mut self) -> bool {
        let entries = self.tree.list_dir_sidebar();
        let mut changed = false;
        for entry in entries {
            if !entry.path.is_empty()
                && self.tree.dir_len(&entry.path) > 0
                && self.expanded_dirs.insert(entry.path)
            {
                changed = true;
            }
        }
        if changed {
            self.refresh_explorer();
        }
        changed
    }

    /// Returns sorted, deduplicated entry indices of all supported previewable images.
    pub fn image_entry_indices(&self) -> &[u32] {
        &self.image_indices
    }

    fn is_node_selected(&self, node: &TreeNode) -> bool {
        if node.is_dir {
            self.selected_dir_paths.contains(&node.full_path)
                || node
                    .entry_index
                    .is_some_and(|i| self.selected_entry_indices.contains(&i))
        } else {
            node.entry_index
                .is_some_and(|i| self.selected_entry_indices.contains(&i))
        }
    }

    fn dir_is_non_empty(&self, normalized_dir: &str) -> bool {
        self.tree.dir_len(normalized_dir) > 0
    }

    fn compact_folder_chain(&self, start_path: &str, start_name: &str) -> ExplorerDir {
        let mut leaf_path = start_path.to_string();
        let mut display_name = start_name.to_string();
        let (mut icon_closed, mut icon_open) =
            crate::file_icons::classify_folder_icon_pair(start_path, start_name);

        loop {
            let children = self.tree.list_dir_page(&leaf_path, 0, usize::MAX);
            if children.len() == 1 && children[0].is_dir {
                let child = &children[0];
                display_name.push('/');
                display_name.push_str(&child.name);
                let (c_closed, c_open) =
                    crate::file_icons::classify_folder_icon_pair(&child.full_path, &child.name);
                if (c_closed, c_open) != crate::file_icons::FOLDER_DEFAULT {
                    icon_closed = c_closed;
                    icon_open = c_open;
                }
                leaf_path = child.full_path.clone();
            } else {
                break;
            }
        }

        let has_children = self.dir_is_non_empty(&leaf_path);
        ExplorerDir {
            has_children,
            expanded: has_children && self.expanded_dirs.contains(&leaf_path),
            path: leaf_path,
            display_name,
            icon_closed,
            icon_open,
        }
    }

    fn refresh_explorer(&mut self) {
        // Reserve root_id = 0 for "" so top-level files share parent_dir_id: 0,
        // without emitting a depth-0 root row (the archive root lives in the pane header).
        let mut dirs = vec![ExplorerDir::default()];
        let mut rows = Vec::with_capacity(self.tree.dir_len(""));
        self.push_explorer_children(0, 0, &mut dirs, &mut rows);
        apply_active_guide_depths(&mut rows, &dirs);
        self.explorer = ExplorerTreeIndex { dirs, rows };
    }

    fn push_explorer_children(
        &self,
        parent_dir_id: u32,
        parent_depth: u16,
        dirs: &mut Vec<ExplorerDir>,
        rows: &mut Vec<ExplorerRowRef>,
    ) {
        let parent_path = &dirs[parent_dir_id as usize].path;
        let children = self.tree.list_dir_page(parent_path, 0, usize::MAX);
        let child_depth = parent_depth.saturating_add(1);

        // Emit directories first (already sorted dirs-before-files in VirtualTree).
        for (child_idx, node) in children.iter().enumerate() {
            if !node.is_dir {
                let active = self
                    .active_explorer_file
                    .as_deref()
                    .is_some_and(|p| p == node.full_path);
                rows.push(ExplorerRowRef {
                    dir_id: parent_dir_id,
                    child_idx: Some(child_idx as u32),
                    depth: child_depth,
                    active,
                    active_guide_depth: -1,
                });
                continue;
            }

            let dir = self.compact_folder_chain(&node.full_path, &node.name);
            let expanded = dir.expanded;
            let chain_matches_current = self.active_explorer_file.is_none()
                && (self.current_dir == dir.path
                    || (self.current_dir.starts_with(node.full_path.as_str())
                        && dir.path.starts_with(self.current_dir.as_str())
                        && (self.current_dir == node.full_path
                            || self.current_dir.as_bytes().get(node.full_path.len())
                                == Some(&b'/'))));

            let dir_id = dirs.len() as u32;
            dirs.push(dir);
            rows.push(ExplorerRowRef {
                dir_id,
                child_idx: None,
                depth: child_depth,
                active: chain_matches_current,
                active_guide_depth: -1,
            });

            if expanded {
                self.push_explorer_children(dir_id, child_depth, dirs, rows);
            }
        }
    }

    fn expand_ancestors_of(&mut self, normalized_dir: &str) {
        let mut cur = parent_dir_of(normalized_dir);
        while !cur.is_empty() {
            if self.dir_is_non_empty(cur) {
                self.expanded_dirs.insert(cur.to_string());
            }
            cur = parent_dir_of(cur);
        }
    }

    fn init_default_expanded_dirs(&mut self) {
        self.expanded_dirs.clear();
        let root_children = self.tree.list_dir_page("", 0, usize::MAX);
        if root_children.len() == 1 && root_children[0].is_dir {
            let dir =
                self.compact_folder_chain(&root_children[0].full_path, &root_children[0].name);
            if dir.has_children {
                self.expanded_dirs.insert(dir.path);
            }
        }
    }

    fn prune_expanded_dirs(&mut self) {
        let entries = self.tree.list_dir_sidebar();
        let valid_branches: BTreeSet<&str> = entries
            .iter()
            .filter_map(|entry| {
                (!entry.path.is_empty() && self.tree.dir_len(&entry.path) > 0)
                    .then_some(entry.path.as_str())
            })
            .collect();
        self.expanded_dirs
            .retain(|path| valid_branches.contains(path.as_str()));
    }

    fn dir_exists(&self, normalized_dir: &str) -> bool {
        normalized_dir.is_empty()
            || self.tree.dir_len(normalized_dir) > 0
            || self.find_dir_node(normalized_dir).is_some()
    }

    fn find_dir_node(&self, normalized_dir: &str) -> Option<&TreeNode> {
        if normalized_dir.is_empty() {
            return None;
        }
        let (parent, leaf) = normalized_dir
            .rsplit_once('/')
            .unwrap_or(("", normalized_dir));
        let siblings = self.tree.list_dir_page(parent, 0, usize::MAX);
        let pos = siblings
            .binary_search_by(|cand| {
                true.cmp(&cand.is_dir)
                    .then_with(|| cmp_lowercase_str(&cand.name, leaf))
                    .then_with(|| cand.name.as_str().cmp(leaf))
            })
            .ok()?;
        siblings.get(pos)
    }

    fn collect_subtree_indices_and_dirs(
        &self,
        dir_path: &str,
        own_index: Option<u32>,
    ) -> (Vec<u32>, Vec<String>) {
        let mut indices = Vec::new();
        let mut dir_paths = vec![dir_path.to_string()];
        if let Some(idx) = own_index {
            indices.push(idx);
        }

        let mut stack = vec![dir_path.to_string()];
        while let Some(current) = stack.pop() {
            for child in self.tree.list_dir_page(&current, 0, usize::MAX) {
                if let Some(idx) = child.entry_index {
                    indices.push(idx);
                }
                if child.is_dir {
                    dir_paths.push(child.full_path.clone());
                    stack.push(child.full_path.clone());
                }
            }
        }

        (indices, dir_paths)
    }

    fn deselect_ancestors(&mut self, path: &str) {
        let mut cur = parent_dir_of(path);
        while !cur.is_empty() {
            self.selected_dir_paths.remove(cur);
            if let Some(idx) = self.find_dir_node(cur).and_then(|node| node.entry_index) {
                self.selected_entry_indices.remove(&idx);
            }
            cur = parent_dir_of(cur);
        }
    }

    fn refresh_visible(&mut self) {
        // Ordinary typing only filters the current, already name-sorted slice.
        if !self.global_search
            && self.sort_col == SortColumn::Name
            && self.sort_order == SortOrder::Asc
        {
            let children = self.tree.list_dir_page(&self.current_dir, 0, usize::MAX);
            let needle = self.filter_query.trim().to_lowercase();
            self.visible = if needle.is_empty() {
                VisibleRows::LocalNatural(children.len())
            } else {
                VisibleRows::LocalIndices(
                    children
                        .iter()
                        .enumerate()
                        .filter_map(|(i, node)| {
                            contains_case_insensitive(&node.name, &needle).then_some(i)
                        })
                        .collect(),
                )
            };
            return;
        }

        let query = self.filter_query.replace('\\', "/");
        let hits = self.tree.list_dir_filtered_indexed(
            &self.current_dir,
            &query,
            self.sort_col,
            self.sort_order,
            self.global_search,
        );
        if !self.global_search {
            self.visible = VisibleRows::LocalIndices(hits.map(|(idx, _)| idx).collect());
            return;
        }

        // Share the parent path between hits. Only two integers survive per result.
        let mut dirs = Vec::new();
        let mut dir_ids = HashMap::new();
        let mut refs = Vec::with_capacity(hits.len());
        for (idx, node) in hits {
            let parent = parent_dir_of(&node.full_path);
            let id = dir_ids.entry(parent).or_insert_with(|| {
                dirs.push(parent.to_owned());
                (dirs.len() - 1) as u32
            });
            refs.push((*id, idx as u32));
        }
        self.visible = VisibleRows::GlobalRefs(NodeRefs { dirs, refs });
    }
}

fn apply_active_guide_depths(rows: &mut [ExplorerRowRef], dirs: &[ExplorerDir]) {
    let Some(active_idx) = rows.iter().position(|row| row.active) else {
        return;
    };
    let active = &rows[active_idx];
    let scope_idx = if active.child_idx.is_none() && dirs[active.dir_id as usize].expanded {
        active_idx
    } else {
        let Some(parent) = rows[..active_idx]
            .iter()
            .rposition(|row| row.depth < active.depth)
        else {
            return;
        };
        parent
    };
    let depth = rows[scope_idx].depth;
    for row in &mut rows[scope_idx + 1..] {
        if row.depth <= depth {
            break;
        }
        row.active_guide_depth = depth.min(i8::MAX as u16) as i8;
    }
}

fn normalize_dir_path(raw: &str) -> String {
    raw.split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

fn remap_normalized_path(raw: &str, codepage: CodepageId) -> String {
    raw.split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .map(|part| remap_mojibake_entry_name(part, codepage))
        .collect::<Vec<_>>()
        .join("/")
}

fn parent_dir_of(full_path: &str) -> &str {
    full_path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn cmp_lowercase_str(a: &str, b: &str) -> Ordering {
    if a.is_ascii() && b.is_ascii() {
        a.as_bytes()
            .iter()
            .map(u8::to_ascii_lowercase)
            .cmp(b.as_bytes().iter().map(u8::to_ascii_lowercase))
    } else {
        a.to_lowercase().cmp(&b.to_lowercase())
    }
}

fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_lower.as_bytes();
        if n.len() > h.len() {
            return false;
        }
        return h.windows(n.len()).any(|window| {
            window
                .iter()
                .zip(n.iter())
                .all(|(&a, &b)| a.to_ascii_lowercase() == b)
        });
    }
    haystack.to_lowercase().contains(needle_lower)
}

// ============================================================================
// 3. Byte-Capped Image LRU Cache
// ============================================================================

/// Cache key: `(tab_id, entry_index, is_thumbnail)`.
pub type ImageCacheKey = (u64, u32, bool);

/// Validate the SDK frame before copying its pixels to Slint.
pub fn to_slint_image(frame: &DecodedImage) -> Option<Image> {
    let bytes = u64::from(frame.width)
        .checked_mul(u64::from(frame.height))?
        .checked_mul(4)?;
    if bytes == 0 || bytes != frame.rgba8.len() as u64 {
        return None;
    }
    Some(Image::from_rgba8(
        SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&frame.rgba8, frame.width, frame.height),
    ))
}

#[derive(Debug)]
struct CacheSlot {
    frame: DecodedImage,
    last_used_tick: u64,
}

/// Strictly byte-bounded LRU cache for decoded preview images and gallery thumbnails.
///
/// Honors SealBox's desktop memory budget (`docs/ENHANCEMENT_PLAN.md`) by enforcing a hard
/// byte cap (`max_bytes`, default 32 MiB) across all full images and thumbnails combined,
/// evicting least-recently-used entries **before** inserting new ones and releasing memory
/// immediately on [`Self::purge_tab`].
#[derive(Debug)]
pub struct ByteCappedImageCache {
    entries: HashMap<ImageCacheKey, CacheSlot>,
    lru_order: BTreeMap<u64, ImageCacheKey>,
    next_tick: u64,
    current_bytes: usize,
    max_bytes: usize,
}

impl Default for ByteCappedImageCache {
    fn default() -> Self {
        Self::new(DEFAULT_IMAGE_CACHE_MAX_BYTES)
    }
}

impl ByteCappedImageCache {
    /// Creates an empty cache capped at `max_bytes` total pixel buffer bytes.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            lru_order: BTreeMap::new(),
            next_tick: 0,
            current_bytes: 0,
            max_bytes,
        }
    }

    /// Fetches a cached frame and marks it as most-recently-used.
    pub fn get(&mut self, key: ImageCacheKey) -> Option<&DecodedImage> {
        let new_tick = self.bump_tick();
        let slot = self.entries.get_mut(&key)?;
        let old_tick = slot.last_used_tick;
        slot.last_used_tick = new_tick;
        self.lru_order.remove(&old_tick);
        self.lru_order.insert(new_tick, key);
        Some(&slot.frame)
    }

    /// Return the cached frame or, when it exceeds the budget, the original frame
    /// for one-time display. The gallery uses the evicted keys to update its rows.
    pub fn insert(
        &mut self,
        key: ImageCacheKey,
        frame: DecodedImage,
    ) -> (Cow<'_, DecodedImage>, Vec<ImageCacheKey>) {
        let frame_bytes = frame.rgba8.len();
        if frame_bytes > self.max_bytes {
            let mut evicted = Vec::new();
            if self.remove(key).is_some() {
                evicted.push(key);
            }
            return (Cow::Owned(frame), evicted);
        }

        // Remove any previous frame stored under the same key before computing remaining budget.
        let _ = self.remove(key);

        let mut evicted_keys = Vec::new();
        // Overflow-safe check (even when `max_bytes == usize::MAX`) because `frame_bytes <= max_bytes`.
        while self.current_bytes > self.max_bytes - frame_bytes {
            let Some((_tick, oldest_key)) = self.lru_order.pop_first() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest_key) {
                self.current_bytes = self.current_bytes.saturating_sub(evicted.frame.rgba8.len());
                evicted_keys.push(oldest_key);
            }
        }

        let tick = self.bump_tick();
        self.lru_order.insert(tick, key);
        self.current_bytes = self.current_bytes.saturating_add(frame_bytes);
        self.entries.insert(
            key,
            CacheSlot {
                frame,
                last_used_tick: tick,
            },
        );

        (Cow::Borrowed(&self.entries[&key].frame), evicted_keys)
    }

    /// Removes and returns a single cached frame if present.
    pub fn remove(&mut self, key: ImageCacheKey) -> Option<DecodedImage> {
        let slot = self.entries.remove(&key)?;
        self.lru_order.remove(&slot.last_used_tick);
        self.current_bytes = self.current_bytes.saturating_sub(slot.frame.rgba8.len());
        Some(slot.frame)
    }

    /// Immediately frees all cached frames (both thumbnails and full images) belonging to
    /// `tab_id`, returning the number of frames purged.
    pub fn purge_tab(&mut self, tab_id: u64) -> usize {
        let keys_to_remove: Vec<ImageCacheKey> = self
            .entries
            .keys()
            .copied()
            .filter(|&(tid, _, _)| tid == tab_id)
            .collect();
        let removed = keys_to_remove.len();

        for key in keys_to_remove {
            let _ = self.remove(key);
        }
        if self.entries.is_empty() {
            self.entries.shrink_to_fit();
        }
        removed
    }

    /// Clears all cached frames and releases backing map capacity.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.lru_order.clear();
        self.current_bytes = 0;
    }

    fn bump_tick(&mut self) -> u64 {
        self.next_tick = self.next_tick.wrapping_add(1);
        self.next_tick
    }
}

// ============================================================================
// 4. Multi-Tab & Nested Archive Stack State
// ============================================================================

/// A tab receives an already indexed view. Installing it never rebuilds the tree.
#[derive(Debug)]
pub struct OpenArchivePayload {
    pub archive_path: PathBuf,
    pub display_title: String,
    pub summary: ArchiveSummary,
    pub view: ArchiveViewController,
    pub comment: Option<String>,
    pub bomb_warning: Option<String>,
    pub password: Option<SecretPassword>,
    pub root_temp_dir: Option<SecureTempDir>,
}

impl OpenArchivePayload {
    /// Creates a payload deriving `display_title` from `archive_path`'s filename.
    pub fn new(archive_path: PathBuf, summary: ArchiveSummary, entries: Vec<ArchiveEntry>) -> Self {
        Self::from_view(
            archive_path,
            summary,
            ArchiveViewController::from_entries_with_codepage(entries, CodepageId::Auto),
        )
    }

    pub(crate) fn from_view(
        archive_path: PathBuf,
        summary: ArchiveSummary,
        view: ArchiveViewController,
    ) -> Self {
        let display_title = archive_path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| archive_path.display().to_string());

        Self {
            archive_path,
            display_title,
            summary,
            view,
            comment: None,
            bomb_warning: None,
            password: None,
            root_temp_dir: None,
        }
    }

    pub fn with_display_title(mut self, title: impl Into<String>) -> Self {
        self.display_title = title.into();
        self
    }

    pub fn with_comment(mut self, comment: Option<String>) -> Self {
        self.comment = comment;
        self
    }

    pub fn with_bomb_warning(mut self, warning: Option<String>) -> Self {
        self.bomb_warning = warning;
        self
    }

    pub fn with_password(mut self, password: Option<SecretPassword>) -> Self {
        self.password = password;
        self
    }

    pub fn with_root_temp_dir(mut self, temp_dir: Option<SecureTempDir>) -> Self {
        self.root_temp_dir = temp_dir;
        self
    }
}

/// Parent archive state saved when descending into a nested archive within the same tab.
///
/// Owns `temp_dir` — the [`SecureTempDir`] holding the currently active **child** archive —
/// so popping this layer restores the parent view in O(1) and returns `temp_dir` for
/// non-blocking background shredding.
#[derive(Debug)]
pub struct NestedLayer {
    pub parent_archive_path: PathBuf,
    pub parent_display_title: String,
    pub parent_summary: ArchiveSummary,
    pub parent_comment: Option<String>,
    pub parent_bomb_warning: Option<String>,
    pub parent_password: Option<SecretPassword>,
    pub parent_view: ArchiveViewController,
    /// Staging directory owning the extracted child archive on disk.
    pub temp_dir: SecureTempDir,
    /// Inner archives and reloads can add multiple staging directories per layer.
    pub extra_temp_dirs: Vec<SecureTempDir>,
}

/// Complete runtime state for a single open archive tab.
#[derive(Debug)]
pub struct TabEntry {
    pub tab_id: u64,
    pub archive_path: PathBuf,
    pub display_title: String,
    pub summary: ArchiveSummary,
    pub comment: Option<String>,
    pub bomb_warning: Option<String>,
    pub password: Option<SecretPassword>,
    pub view: ArchiveViewController,
    pub nested_stack: Vec<NestedLayer>,
    /// Optional staging directory owned by the root archive of this tab (e.g. a nested archive
    /// opened in a new tab or transparent `.tar.gz`/`.tar.zst` inner `.tar` extraction).
    pub root_temp_dir: Option<SecureTempDir>,
}

impl TabEntry {
    fn from_payload(tab_id: u64, payload: OpenArchivePayload) -> Self {
        Self {
            tab_id,
            archive_path: payload.archive_path,
            display_title: payload.display_title,
            summary: payload.summary,
            comment: payload.comment,
            bomb_warning: payload.bomb_warning,
            password: payload.password,
            view: payload.view,
            nested_stack: Vec::new(),
            root_temp_dir: payload.root_temp_dir,
        }
    }

    /// Number of nested archive levels currently pushed onto `nested_stack`.
    pub fn nested_depth(&self) -> usize {
        self.nested_stack.len()
    }

    /// Returns `true` if this tab is currently viewing a nested archive inside a parent archive.
    pub fn is_nested(&self) -> bool {
        !self.nested_stack.is_empty()
    }

    /// Returns the archive title chain from outermost root to current active archive.
    pub fn nested_breadcrumb_titles(&self) -> Vec<String> {
        let mut titles = Vec::with_capacity(self.nested_stack.len() + 1);
        for layer in &self.nested_stack {
            titles.push(layer.parent_display_title.clone());
        }
        titles.push(self.display_title.clone());
        titles
    }

    /// Formats the full title chain (e.g. `"outer.7z › inner.zip"` when nested).
    pub fn full_title(&self) -> String {
        if self.nested_stack.is_empty() {
            return self.display_title.clone();
        }
        self.nested_breadcrumb_titles().join(" \u{203A} ")
    }

    /// Pushes the current archive onto `nested_stack` and switches this tab to the extracted
    /// child archive stored inside `temp_dir`.
    pub fn push_nested(
        &mut self,
        temp_dir: SecureTempDir,
        child: OpenArchivePayload,
    ) {
        let OpenArchivePayload {
            archive_path: child_archive_path,
            display_title: child_display_title,
            summary: child_summary,
            view: child_view,
            comment: child_comment,
            bomb_warning: child_bomb_warning,
            password: child_password,
            root_temp_dir: child_extra_temp_dir,
        } = child;

        let parent_archive_path = std::mem::replace(&mut self.archive_path, child_archive_path);
        let parent_display_title = std::mem::replace(&mut self.display_title, child_display_title);
        let parent_summary = std::mem::replace(&mut self.summary, child_summary);
        let parent_comment = std::mem::replace(&mut self.comment, child_comment);
        let parent_bomb_warning = std::mem::replace(&mut self.bomb_warning, child_bomb_warning);
        let parent_password = std::mem::replace(&mut self.password, child_password);
        let parent_view = std::mem::replace(&mut self.view, child_view);

        self.nested_stack.push(NestedLayer {
            parent_archive_path,
            parent_display_title,
            parent_summary,
            parent_comment,
            parent_bomb_warning,
            parent_password,
            parent_view,
            temp_dir,
            extra_temp_dirs: child_extra_temp_dir.into_iter().collect(),
        });
    }

    /// Pops one nested archive level, restoring the parent archive's exact state and returning
    /// the discarded child's [`SecureTempDir`] handle(s) for background shredding.
    ///
    /// Returns `None` if already at the root archive.
    pub fn pop_nested(&mut self) -> Option<Vec<SecureTempDir>> {
        let layer = self.nested_stack.pop()?;
        self.archive_path = layer.parent_archive_path;
        self.display_title = layer.parent_display_title;
        self.summary = layer.parent_summary;
        self.comment = layer.parent_comment;
        self.bomb_warning = layer.parent_bomb_warning;
        self.password = layer.parent_password;
        self.view = layer.parent_view;

        let mut temps = layer.extra_temp_dirs;
        temps.reverse();
        temps.push(layer.temp_dir);
        Some(temps)
    }

    /// Extracts all owned [`SecureTempDir`] handles in LIFO order (innermost nested layer first,
    /// then `root_temp_dir`) so dropping this tab afterward performs zero synchronous shredding.
    pub fn take_temp_dirs(&mut self) -> Vec<SecureTempDir> {
        let mut temps = Vec::with_capacity(self.nested_stack.len() + 1);
        for layer in self.nested_stack.drain(..).rev() {
            temps.extend(layer.extra_temp_dirs.into_iter().rev());
            temps.push(layer.temp_dir);
        }
        temps.extend(self.root_temp_dir.take());
        temps
    }
}

/// Lightweight tab descriptor suitable for mapping directly into Slint's `TabRow`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabSummary {
    pub tab_id: u64,
    pub title: String,
    pub full_title: String,
    pub format_badge: String,
    pub active: bool,
    pub is_nested: bool,
    pub nested_depth: usize,
    pub has_bomb_warning: bool,
    pub is_encrypted: bool,
}

/// Multi-tab state manager for open archive sessions in the desktop shell.
#[derive(Debug, Default)]
pub struct TabManager {
    tabs: Vec<TabEntry>,
    active_tab_id: Option<u64>,
    next_tab_id: u64,
}

impl TabManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens a new archive tab, activates it, and returns its unique non-zero `tab_id`.
    pub fn open_tab(&mut self, payload: OpenArchivePayload) -> u64 {
        self.next_tab_id = self.next_tab_id.saturating_add(1);
        let tab_id = self.next_tab_id;
        self.tabs.push(TabEntry::from_payload(tab_id, payload));
        self.active_tab_id = Some(tab_id);
        tab_id
    }

    /// Finds an existing non-nested, non-temporary tab already open for `archive_path`.
    pub fn find_tab_by_path(&self, archive_path: &Path) -> Option<u64> {
        self.tabs
            .iter()
            .find(|tab| {
                tab.nested_stack.is_empty()
                    && tab.root_temp_dir.is_none()
                    && tab.archive_path == archive_path
            })
            .map(|tab| tab.tab_id)
    }

    /// Activates the tab matching `tab_id`, returning `true` if found.
    pub fn activate_tab(&mut self, tab_id: u64) -> bool {
        if self.tabs.iter().any(|tab| tab.tab_id == tab_id) {
            self.active_tab_id = Some(tab_id);
            true
        } else {
            false
        }
    }

    /// Closes `tab_id`, updates active focus, and returns all [`SecureTempDir`] handles owned by
    /// the closed tab for cleanup after the archive handles have been released.
    ///
    /// Returns `None` if `tab_id` does not exist.
    pub fn close_tab(&mut self, tab_id: u64) -> Option<Vec<SecureTempDir>> {
        let pos = self.tabs.iter().position(|tab| tab.tab_id == tab_id)?;
        let mut removed = self.tabs.remove(pos);
        let temps = removed.take_temp_dirs();

        if self.active_tab_id == Some(tab_id) {
            self.active_tab_id = if self.tabs.is_empty() {
                None
            } else {
                let next_pos = pos.min(self.tabs.len() - 1);
                Some(self.tabs[next_pos].tab_id)
            };
        }

        Some(temps)
    }

    /// Closes every open tab and returns all owned [`SecureTempDir`] handles for background cleanup.
    pub fn close_all_tabs(&mut self) -> Vec<SecureTempDir> {
        let mut all_temps = Vec::new();
        for mut tab in self.tabs.drain(..) {
            all_temps.extend(tab.take_temp_dirs());
        }
        self.active_tab_id = None;
        all_temps
    }

    /// Pops one nested archive layer from the active tab, returning discarded [`SecureTempDir`]
    /// handle(s) for background cleanup.
    pub fn pop_nested_in_active(&mut self) -> Option<Vec<SecureTempDir>> {
        self.active_tab_mut()?.pop_nested()
    }

    pub fn active_tab_id(&self) -> Option<u64> {
        self.active_tab_id
    }

    pub fn active_tab(&self) -> Option<&TabEntry> {
        self.tab(self.active_tab_id?)
    }

    pub fn active_tab_mut(&mut self) -> Option<&mut TabEntry> {
        self.tab_mut(self.active_tab_id?)
    }

    pub fn tab(&self, tab_id: u64) -> Option<&TabEntry> {
        self.tabs.iter().find(|tab| tab.tab_id == tab_id)
    }

    pub fn tab_mut(&mut self, tab_id: u64) -> Option<&mut TabEntry> {
        self.tabs.iter_mut().find(|tab| tab.tab_id == tab_id)
    }

    pub fn tabs(&self) -> &[TabEntry] {
        &self.tabs
    }

    /// Builds lightweight [`TabSummary`] rows for rendering the desktop tab bar.
    pub fn tab_summaries(&self) -> Vec<TabSummary> {
        self.tabs
            .iter()
            .map(|tab| TabSummary {
                tab_id: tab.tab_id,
                title: tab.display_title.clone(),
                full_title: tab.full_title(),
                format_badge: format_archive_badge(&tab.summary.format),
                active: self.active_tab_id == Some(tab.tab_id),
                is_nested: tab.is_nested(),
                nested_depth: tab.nested_depth(),
                has_bomb_warning: tab.bomb_warning.is_some(),
                is_encrypted: tab.summary.has_encrypted_headers
                    || tab.summary.has_encrypted_entries,
            })
            .collect()
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{Duration, Instant};

    use super::*;

    fn make_entry(
        index: u32,
        path: &str,
        is_dir: bool,
        size: u64,
        packed_size: u64,
        modified_unix_secs: Option<i64>,
        crc32: Option<u32>,
    ) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir,
            size,
            packed_size,
            modified_unix_secs,
            crc32,
            is_encrypted: false,
            is_symlink: false,
        }
    }

    fn make_summary(entry_count: u32, encrypted: bool) -> ArchiveSummary {
        ArchiveSummary {
            format: ArchiveFormat::SevenZip,
            entry_count,
            total_uncompressed_size: u64::from(entry_count) * 1024,
            total_packed_size: u64::from(entry_count) * 512,
            has_encrypted_headers: encrypted,
            has_encrypted_entries: encrypted,
            is_solid: true,
        }
    }

    fn make_frame(byte_len: usize, width: u32, height: u32, fill: u8) -> DecodedImage {
        DecodedImage {
            width,
            height,
            original_width: width,
            original_height: height,
            format_name: "PNG".to_string(),
            rgba8: vec![fill; byte_len],
        }
    }

    fn wait_until_removed(path: &Path) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if !path.exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        !path.exists()
    }

    #[test]
    fn formatting_helpers_handle_bytes_ratios_crc_and_badges() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.00 KiB");
        assert_eq!(format_bytes(3_891), "3.80 KiB");
        assert_eq!(format_bytes(1_488_978), "1.42 MiB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.00 GiB");
        assert_eq!(format_bytes(u64::MAX), "16.00 EiB");

        assert_eq!(format_ratio(0, 0), "-");
        assert_eq!(format_ratio(0, 128), "-");
        assert_eq!(format_ratio(1_000, 640), "64%");
        assert_eq!(format_ratio(1_000, 0), "0%");
        assert_eq!(format_ratio(1_000, 1_000), "100%");
        assert_eq!(format_ratio(100, 105), "105%");
        assert_eq!(format_ratio(u64::MAX, u64::MAX), "100%");

        assert_eq!(format_crc32(None), "-");
        assert_eq!(format_crc32(Some(0)), "00000000");
        assert_eq!(format_crc32(Some(0x00AB_CD01)), "00ABCD01");
        assert_eq!(format_crc32(Some(0xDEAD_BEEF)), "DEADBEEF");

        // Symlinks always display LNK regardless of dir flag or extension.
        assert_eq!(file_type_badge("photo.png", false, true), "LNK");
        assert_eq!(file_type_badge("folder", true, true), "LNK");
        assert_eq!(file_type_badge("folder", true, false), "DIR");
        assert_eq!(file_type_badge("cover.JPG", false, false), "IMG");
        assert_eq!(file_type_badge("sprite.webp", false, false), "IMG");
        assert_eq!(file_type_badge("inner.7z", false, false), "ARC");
        assert_eq!(file_type_badge("backup.tar.gz", false, false), "ARC");
        assert_eq!(file_type_badge("README.md", false, false), "TXT");
        assert_eq!(file_type_badge("main.rs", false, false), "TXT");
        // Office / APK ZIP containers stay BIN, never ARC.
        assert_eq!(file_type_badge("report.docx", false, false), "BIN");
        assert_eq!(file_type_badge("app.apk", false, false), "BIN");
        assert_eq!(file_type_badge("payload.bin", false, false), "BIN");
        assert_eq!(file_type_badge("LICENSE", false, false), "BIN");

        assert_eq!(format_archive_badge(&ArchiveFormat::SevenZip), "7Z");
        assert_eq!(format_archive_badge(&ArchiveFormat::Zip), "ZIP");
        assert_eq!(format_archive_badge(&ArchiveFormat::Rar5), "RAR5");
        assert_eq!(format_archive_badge(&ArchiveFormat::Zstd), "ZST");
        assert_eq!(
            format_archive_badge(&ArchiveFormat::Other("wim".into())),
            "WIM"
        );
        assert_eq!(format_archive_badge(&ArchiveFormat::Unknown), "ARC");
    }

    #[test]
    fn format_unix_secs_civil_dates_leap_years_negative_and_bounds() {
        assert_eq!(format_unix_secs(None), "-");
        assert_eq!(format_unix_secs(Some(0)), "1970-01-01 00:00");
        assert_eq!(format_unix_secs(Some(-1)), "1969-12-31 23:59");
        assert_eq!(format_unix_secs(Some(-86_400)), "1969-12-31 00:00");

        // Leap year divisible by 400 (2000-02-29 -> 2000-03-01).
        assert_eq!(format_unix_secs(Some(951_782_400)), "2000-02-29 00:00");
        assert_eq!(format_unix_secs(Some(951_868_800)), "2000-03-01 00:00");

        // Modern leap day with hours & minutes (2024-02-29 14:35 UTC).
        assert_eq!(format_unix_secs(Some(1_709_217_300)), "2024-02-29 14:35");

        // Non-leap century (2100-02-28 -> 2100-03-01, no Feb 29).
        assert_eq!(format_unix_secs(Some(4_107_456_000)), "2100-02-28 00:00");
        assert_eq!(format_unix_secs(Some(4_107_542_400)), "2100-03-01 00:00");

        // Custom UTC offsets.
        assert_eq!(
            format_unix_secs_with_offset(Some(0), 8 * 3600),
            "1970-01-01 08:00"
        );
        assert_eq!(
            format_unix_secs_with_offset(Some(0), -5 * 3600),
            "1969-12-31 19:00"
        );

        // Corrupt/extreme timestamps never overflow or panic.
        assert_eq!(format_unix_secs(Some(i64::MIN)), "-");
        assert_eq!(format_unix_secs(Some(i64::MAX)), "-");
    }

    #[test]
    fn archive_view_controller_matches_virtual_tree_sorting_filtering_and_selection() {
        let mut sym = make_entry(
            6,
            "docs/link.png",
            false,
            10,
            10,
            Some(1_709_217_300),
            Some(0x1122_3344),
        );
        sym.is_symlink = true;

        let mut enc_arc = make_entry(
            7,
            "nested.7z",
            false,
            2_048,
            1_024,
            Some(1_709_217_300),
            Some(0xCAFE_BABE),
        );
        enc_arc.is_encrypted = true;

        let entries = vec![
            make_entry(0, "docs", true, 0, 0, Some(2_000), None),
            make_entry(
                1,
                "docs/alpha.txt",
                false,
                500,
                200,
                Some(3_000),
                Some(0x10),
            ),
            make_entry(
                2,
                "docs/sub/photo.PNG",
                false,
                4_096,
                4_000,
                Some(4_000),
                Some(0x20),
            ),
            make_entry(3, "Alpha_tie.txt", false, 500, 450, None, None),
            make_entry(4, "mid.jpg", false, 500, 400, Some(1_500), Some(0xFF)),
            make_entry(5, "empty.dat", false, 0, 0, Some(5_000), Some(0x01)),
            sym,
            enc_arc,
        ];

        let mut ctrl = ArchiveViewController::from_entries(entries);
        assert_eq!(ctrl.tree.total_entries(), 8);
        assert_eq!(ctrl.current_dir(), "");
        assert_eq!(ctrl.breadcrumbs(), vec![("/".into(), "".into())]);
        assert_eq!(ctrl.tree.list_dir_sidebar().len(), 3); // "", "docs", "docs/sub"

        // Symlinked .png must NOT be listed as a previewable image.
        assert_eq!(ctrl.image_entry_indices(), vec![2, 4]);

        // Cross-check EVERY (SortColumn, SortOrder) pair against VirtualTree directly.
        let all_cols = [
            SortColumn::Name,
            SortColumn::Size,
            SortColumn::PackedSize,
            SortColumn::Ratio,
            SortColumn::Modified,
            SortColumn::Crc,
        ];
        for col in all_cols {
            for order in [SortOrder::Asc, SortOrder::Desc] {
                if ctrl.sort_col() != col || ctrl.sort_order() != order {
                    ctrl.toggle_sort(col);
                }
                assert_eq!((ctrl.sort_col(), ctrl.sort_order()), (col, order));
                let expected: Vec<&str> = ctrl
                    .tree
                    .list_dir_filtered_sorted("", "", col, order, false)
                    .into_iter()
                    .map(|n| n.full_path.as_str())
                    .collect();
                let actual: Vec<String> = (0..ctrl.row_count())
                    .map(|i| ctrl.get_row(i).unwrap().full_path)
                    .collect();
                let actual_refs: Vec<&str> = actual.iter().map(String::as_str).collect();
                assert_eq!(actual_refs, expected, "mismatch for ({col:?}, {order:?})");
            }
        }

        // Reset to Name Asc and inspect row metadata fields.
        ctrl.toggle_sort(SortColumn::Name);
        let dir_row = ctrl.get_row(0).expect("docs dir row");
        assert_eq!(dir_row.name, "docs");
        assert!(dir_row.is_dir);
        assert_eq!(dir_row.size_text, "-");
        assert_eq!(dir_row.ratio_text, "-");
        assert_eq!(dir_row.badge, "DIR");

        let nested_idx = (0..ctrl.row_count())
            .find(|&i| ctrl.get_row(i).unwrap().name == "nested.7z")
            .expect("nested.7z row");
        let nested_row = ctrl.get_row(nested_idx).unwrap();
        assert!(nested_row.is_nested_archive);
        assert!(!nested_row.is_image);
        assert!(nested_row.is_encrypted);
        assert_eq!(nested_row.badge, "ARC");
        assert_eq!(nested_row.ratio_text, "50%");
        assert_eq!(nested_row.crc_text, "CAFEBABE");
        assert_eq!(nested_row.modified_text, "2024-02-29 14:35");

        // Selecting "docs" selects explicit dir (0) + all descendants (1, 2, 6).
        assert!(ctrl.toggle_select(0));
        assert!(ctrl.get_row(0).unwrap().selected);
        assert_eq!(ctrl.selected_indices_vec(), vec![0, 1, 2, 6]);

        // Navigate into "docs/sub" (implicit dir) with unnormalized separators, then back up.
        assert!(!ctrl.navigate_to("nested.7z"));
        assert!(!ctrl.navigate_to("missing/dir"));
        assert!(ctrl.navigate_to("/docs\\sub/"));
        assert_eq!(ctrl.current_dir(), "docs/sub");
        assert_eq!(
            ctrl.breadcrumbs(),
            vec![
                ("/".into(), "".into()),
                ("docs".into(), "docs".into()),
                ("sub".into(), "docs/sub".into()),
            ]
        );
        let photo_row = ctrl.get_row(0).unwrap();
        assert_eq!(photo_row.name, "photo.PNG");
        assert!(photo_row.is_image);
        assert!(photo_row.selected);

        // Unchecking a child clears ancestor dir selection ("docs" and "docs/sub").
        assert!(!ctrl.toggle_select(0));
        assert_eq!(ctrl.selected_indices_vec(), vec![1, 6]);

        assert!(ctrl.navigate_up());
        assert_eq!(ctrl.current_dir(), "docs");
        assert!(ctrl.navigate_up());
        assert_eq!(ctrl.current_dir(), "");
        assert!(!ctrl.navigate_up());
        assert!(!ctrl.get_row(0).unwrap().selected);

        // Selecting the global result uses its original archive index.
        ctrl.clear_selection();
        ctrl.set_filter("photo", true);
        assert_eq!(ctrl.row_count(), 1);
        assert_eq!(ctrl.get_row(0).unwrap().full_path, "docs/sub/photo.PNG");
        assert!(ctrl.toggle_select(0));
        assert_eq!(ctrl.selected_indices_vec(), vec![2]);

        // Toggle sort flips order on same column and resets to Asc on new column.
        ctrl.set_filter("", false);
        ctrl.toggle_sort(SortColumn::Name);
        assert_eq!(ctrl.sort_col(), SortColumn::Name);
        assert_eq!(ctrl.sort_order(), SortOrder::Desc);
        ctrl.toggle_sort(SortColumn::Size);
        assert_eq!(ctrl.sort_col(), SortColumn::Size);
        assert_eq!(ctrl.sort_order(), SortOrder::Asc);
        ctrl.toggle_sort(SortColumn::Size);
        assert_eq!(ctrl.sort_order(), SortOrder::Desc);
    }

    #[test]
    fn archive_view_controller_live_codepage_remap_preserves_selection() {
        // Exact GBK (CP936) byte sequences for "文档" and "说明.txt".
        const GBK_DIR_BYTES: &[u8] = &[0xCE, 0xC4, 0xB5, 0xB5];
        const GBK_FILE_BYTES: &[u8] = &[0xCB, 0xB5, 0xC3, 0xF7, b'.', b't', b'x', b't'];
        let decode_latin1 = |bytes: &[u8]| -> String { bytes.iter().map(|&b| b as char).collect() };
        let garbled_dir = decode_latin1(GBK_DIR_BYTES);
        let garbled_file = decode_latin1(GBK_FILE_BYTES);

        let entries = vec![make_entry(
            0,
            &format!("{garbled_dir}/{garbled_file}"),
            false,
            128,
            64,
            None,
            None,
        )];

        let mut ctrl = ArchiveViewController::from_entries(entries);
        assert!(ctrl.navigate_to(&garbled_dir));
        assert!(ctrl.toggle_select(0));
        assert_eq!(ctrl.selected_indices_vec(), vec![0]);

        ctrl.set_codepage(CodepageId::Gbk);
        assert_eq!(ctrl.codepage(), CodepageId::Gbk);
        // Old garbled folder no longer exists under GBK, so view cleanly resets to root.
        assert_eq!(ctrl.current_dir(), "");
        assert_eq!(ctrl.get_row(0).unwrap().name, "文档");
        // Entry index selection survives codepage switch.
        assert_eq!(ctrl.selected_indices_vec(), vec![0]);
        assert!(ctrl.navigate_to("文档"));
        assert_eq!(ctrl.get_row(0).unwrap().name, "说明.txt");
        assert!(ctrl.get_row(0).unwrap().selected);
        ctrl.set_codepage(CodepageId::Auto);
        assert!(ctrl.navigate_to(&garbled_dir));
        let original = ctrl.focused_entry(0).unwrap();
        assert_eq!(original.path, format!("{garbled_dir}/{garbled_file}"));
    }

    #[test]
    fn raw_lookup_keeps_hidden_duplicates_original_spelling_and_sparse_ids() {
        for (index, path) in [(1, "a/x"), (1, "b//y"), (17, "b/y")] {
            let ctrl = ArchiveViewController::from_entries(vec![
                make_entry(0, "a/x", false, 10, 4, None, None),
                make_entry(index, path, false, 20, 5, None, None),
            ]);
            assert_eq!(ctrl.entry_by_index(0).unwrap().size, 10);
            let second = ctrl.entry_by_index(index).unwrap();
            assert_eq!((second.path.as_str(), second.size), (path, 20));
        }
    }

    #[test]
    fn archive_view_controller_handles_100k_entries_sort_and_filter() {
        const TOTAL: u32 = 100_000;
        const FOLDERS: u32 = 10;
        const PER_FOLDER: u32 = TOTAL / FOLDERS;

        let mut entries = Vec::with_capacity(TOTAL as usize);
        for i in 0..TOTAL {
            let folder = i / PER_FOLDER;
            let local = i % PER_FOLDER;
            let ext = match i % 4 {
                0 => "bin",
                1 => "txt",
                2 => "png",
                _ => "7z",
            };
            // Deterministic varied sizes so sorting exercises non-trivial permutations.
            let size = u64::from(i.wrapping_mul(2_654_435_761) % 1_000_000) + 1;
            let packed = size / 2;
            entries.push(make_entry(
                i,
                &format!("folder_{folder:02}/item_{local:05}.{ext}"),
                false,
                size,
                packed,
                Some(1_700_000_000 + i64::from(i)),
                Some(i),
            ));
        }

        let mut ctrl = ArchiveViewController::from_entries(entries);
        assert_eq!(ctrl.tree.total_entries(), TOTAL as usize);
        assert_eq!(ctrl.row_count(), FOLDERS as usize);
        assert_eq!(ctrl.tree.list_dir_sidebar().len(), FOLDERS as usize + 1);
        assert_eq!(ctrl.image_entry_indices().len(), (TOTAL / 4) as usize);

        // Enter a 10,000-entry directory and sort by Size descending without cloning off-screen rows.
        assert!(ctrl.navigate_to("folder_05"));
        assert_eq!(ctrl.row_count(), PER_FOLDER as usize);

        ctrl.toggle_sort(SortColumn::Size);
        ctrl.toggle_sort(SortColumn::Size);
        assert_eq!(ctrl.row_count(), PER_FOLDER as usize);
        let first = ctrl.get_row(0).unwrap();
        let mid = ctrl.get_row(PER_FOLDER as usize / 2).unwrap();
        let last = ctrl.get_row(PER_FOLDER as usize - 1).unwrap();
        assert!(first.size_bytes >= mid.size_bytes);
        assert!(mid.size_bytes >= last.size_bytes);

        // Local filter inside 10,000-entry folder.
        ctrl.set_filter("item_0999", false);
        assert_eq!(ctrl.row_count(), 10); // item_09990..=item_09999

        // Global search across all 100,000 entries.
        ctrl.set_filter("item_09999", true);
        assert_eq!(ctrl.row_count(), FOLDERS as usize);
        for row_idx in 0..ctrl.row_count() {
            let row = ctrl.get_row(row_idx).unwrap();
            assert!(row.name.starts_with("item_09999."));
        }
        // Locate one of two identically named hits without losing either selection.
        assert!(ctrl.toggle_select(0));
        assert!(ctrl.toggle_select(1));
        let selection = ctrl.selected_indices_vec();
        assert_eq!(selection.len(), 2);
        let hit = ctrl.get_node(1).unwrap().full_path.clone();
        let row = ctrl.locate_result(1).unwrap();
        assert!(!ctrl.searching_archive());
        assert_eq!(ctrl.current_dir(), parent_dir_of(&hit));
        assert_eq!(ctrl.get_node(row).unwrap().full_path, hit);
        assert_eq!(ctrl.selected_indices_vec(), selection);

        ctrl.set_filter(r"FOLDER_05\item_09999", true);
        assert_eq!(ctrl.row_count(), 1);
        assert!(ctrl.focused_entry(-1).is_none());
        assert_eq!(ctrl.focused_entry(0).unwrap().index, 59_999);
        assert!(ctrl.navigate_up());
        assert_eq!(ctrl.current_dir(), parent_dir_of(&hit));
        assert!(ctrl.navigate_to(""));
        assert!(ctrl.focused_entry(-1).is_none());
        ctrl.clear_selection();
        assert!(!ctrl.has_selection());
        assert!(ctrl.navigate_to("folder_05"));
        ctrl.set_filter("  ", true);
        assert!(!ctrl.searching_archive());
        assert_eq!(ctrl.row_count(), PER_FOLDER as usize);
    }

    #[test]
    fn byte_capped_image_cache_enforces_lru_oversize_rejection_and_purge_tab() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<DecodedImage>();

        let default_cache = ByteCappedImageCache::default();
        assert_eq!(default_cache.max_bytes, 32 * 1024 * 1024);
        assert_eq!(default_cache.current_bytes, 0);
        assert!(default_cache.entries.is_empty());

        let mut cache = ByteCappedImageCache::new(1_000);

        // Insert A (400 B) and B (400 B) for tab 1.
        assert!(matches!(
            cache.insert((1, 10, true), make_frame(400, 10, 10, 1)).0,
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            cache.insert((1, 20, false), make_frame(400, 10, 10, 2)).0,
            Cow::Borrowed(_)
        ));
        assert_eq!(cache.current_bytes, 800);
        assert_eq!(cache.entries.len(), 2);

        // Touch A so B becomes least-recently-used.
        assert_eq!(cache.get((1, 10, true)).unwrap().rgba8[0], 1);

        // Inserting C (400 B) for tab 2 must evict B before insertion, leaving A + C = 800 B.
        assert!(matches!(
            cache.insert((2, 30, true), make_frame(400, 10, 10, 3)).0,
            Cow::Borrowed(_)
        ));
        assert_eq!(cache.current_bytes, 800);
        assert_eq!(cache.entries.len(), 2);
        assert!(cache.entries.contains_key(&(1, 10, true)));
        assert!(!cache.entries.contains_key(&(1, 20, false)));
        assert!(cache.entries.contains_key(&(2, 30, true)));

        // Single frame exceeding max_bytes (1001 > 1000) is returned uncached without evicting A/C.
        let (oversized, _) = cache.insert((2, 99, false), make_frame(1_001, 1, 1, 9));
        assert!(matches!(oversized, Cow::Owned(_)));
        assert_eq!(oversized.rgba8.len(), 1_001);
        assert_eq!(cache.current_bytes, 800);
        assert_eq!(cache.entries.len(), 2);

        // Replacing an existing key with an oversized frame clears stale key but keeps others.
        let (replaced_err, _) = cache.insert((1, 10, true), make_frame(1_001, 1, 1, 8));
        assert!(matches!(replaced_err, Cow::Owned(_)));
        assert_eq!(replaced_err.rgba8[0], 8);
        assert!(!cache.entries.contains_key(&(1, 10, true)));
        assert_eq!(cache.current_bytes, 400);

        // Add two more frames to tab 1 and verify purge_tab frees only tab 1.
        assert!(matches!(
            cache.insert((1, 1, true), make_frame(200, 5, 10, 4)).0,
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            cache.insert((1, 2, false), make_frame(300, 5, 15, 5)).0,
            Cow::Borrowed(_)
        ));
        assert_eq!(cache.current_bytes, 900);
        assert_eq!(cache.purge_tab(1), 2);
        assert_eq!(cache.current_bytes, 400);
        assert_eq!(cache.entries.len(), 1);
        assert!(cache.entries.contains_key(&(2, 30, true)));

        cache.clear();
        assert_eq!(cache.current_bytes, 0);
        assert!(cache.entries.is_empty());
        assert!(cache.lru_order.is_empty());

        let image = to_slint_image(&make_frame(16, 2, 2, 0xAA)).unwrap();
        assert_eq!((image.size().width, image.size().height), (2, 2));
        assert!(to_slint_image(&make_frame(12, 2, 2, 0xAA)).is_none());
    }

    #[test]
    fn tab_manager_nested_stack_lifecycle_and_background_cleanup() {
        let mut mgr = TabManager::new();
        assert!(mgr.tabs().is_empty());

        let outer_entries = vec![
            make_entry(0, "sub/inner.zip", false, 512, 256, None, None),
            make_entry(1, "readme.txt", false, 64, 32, None, None),
        ];
        let outer_payload = OpenArchivePayload::new(
            PathBuf::from("archives/outer.7z"),
            make_summary(2, true),
            outer_entries,
        )
        .with_comment(Some("outer comment".into()))
        .with_password(Some(SecretPassword::new("TopSecretVaultPass!42")));

        let tab1 = mgr.open_tab(outer_payload);
        assert_eq!(tab1, 1);
        assert_eq!(mgr.active_tab_id(), Some(tab1));
        assert_eq!(
            mgr.find_tab_by_path(Path::new("archives/outer.7z")),
            Some(tab1)
        );

        // Debug representation of TabEntry must never leak SecretPassword plaintext.
        let debug_str = format!("{:?}", mgr.tab(tab1).unwrap());
        assert!(!debug_str.contains("TopSecretVaultPass!42"));
        assert!(debug_str.contains("[REDACTED]"));

        // Open a second tab and test tab cycling.
        let tab2 = mgr.open_tab(OpenArchivePayload::new(
            PathBuf::from("archives/other.zip"),
            make_summary(0, false),
            Vec::new(),
        ));
        assert_eq!(tab2, 2);
        assert_eq!(mgr.active_tab_id(), Some(tab2));
        assert!(!mgr.activate_tab(u64::MAX));
        assert_eq!(mgr.active_tab_id(), Some(tab2));
        assert!(mgr.activate_tab(tab1));

        // Navigate inside outer tab before pushing nested layers so we verify full state restoration.
        assert!(mgr.active_tab_mut().unwrap().view.navigate_to("sub"));

        // Push nested layer 1: inner.zip
        let temp_l1 = SecureTempDir::with_prefix("test-nested-l1").expect("create l1 temp dir");
        let temp_l1_path = temp_l1.path().to_path_buf();
        let inner_zip_path = temp_l1_path.join("inner.zip");
        fs::write(&inner_zip_path, b"mock-inner-zip").expect("write inner.zip");

        let inner_payload = OpenArchivePayload::new(
            inner_zip_path.clone(),
            make_summary(1, false),
            vec![make_entry(0, "deep.rar", false, 128, 64, None, None)],
        );
        mgr.active_tab_mut()
            .unwrap()
            .push_nested(temp_l1, inner_payload);

        // Push nested layer 2: deep.rar
        let temp_l2 = SecureTempDir::with_prefix("test-nested-l2").expect("create l2 temp dir");
        let temp_l2_path = temp_l2.path().to_path_buf();
        let deep_rar_path = temp_l2_path.join("deep.rar");
        fs::write(&deep_rar_path, b"mock-deep-rar").expect("write deep.rar");

        let deep_payload = OpenArchivePayload::new(
            deep_rar_path,
            make_summary(1, false),
            vec![make_entry(0, "leaf.txt", false, 16, 16, None, None)],
        );
        mgr.active_tab_mut()
            .unwrap()
            .push_nested(temp_l2, deep_payload);

        {
            let active = mgr.active_tab().unwrap();
            assert_eq!(active.nested_depth(), 2);
            assert!(active.is_nested());
            assert_eq!(
                active.nested_breadcrumb_titles(),
                vec!["outer.7z", "inner.zip", "deep.rar"]
            );
            assert_eq!(
                active.full_title(),
                "outer.7z \u{203A} inner.zip \u{203A} deep.rar"
            );
            assert_eq!(active.view.get_row(0).unwrap().name, "leaf.txt");
        }

        // Summaries reflect nested depth, format badge, and active flag.
        let summaries = mgr.tab_summaries();
        assert_eq!(summaries.len(), 2);
        assert!(summaries[0].active);
        assert!(summaries[0].is_nested);
        assert_eq!(summaries[0].nested_depth, 2);
        assert_eq!(summaries[0].format_badge, "7Z");

        // Pop layer 2 -> restores inner.zip; temp_l2 returned for background cleanup, temp_l1 stays.
        let popped_l2 = mgr
            .pop_nested_in_active()
            .expect("should pop deepest nested layer");
        assert_eq!(popped_l2.len(), 1);
        assert!(temp_l2_path.exists());
        assert!(temp_l1_path.exists());
        assert_eq!(mgr.active_tab().unwrap().display_title, "inner.zip");
        assert_eq!(mgr.active_tab().unwrap().nested_depth(), 1);

        popped_l2
            .into_iter()
            .for_each(crate::win_native::spawn_background_temp_cleanup);
        assert!(
            wait_until_removed(&temp_l2_path),
            "background cleanup should remove popped l2 temp dir"
        );
        assert!(
            temp_l1_path.exists(),
            "parent l1 temp dir must remain alive while viewing inner.zip"
        );

        // Pop layer 1 -> restores outer.7z with original current_dir ("sub"), comment, and password.
        let popped_l1 = mgr
            .pop_nested_in_active()
            .expect("should pop back to outer archive");
        assert_eq!(popped_l1.len(), 1);
        {
            let restored = mgr.active_tab().unwrap();
            assert_eq!(restored.display_title, "outer.7z");
            assert_eq!(restored.archive_path, PathBuf::from("archives/outer.7z"));
            assert_eq!(restored.nested_depth(), 0);
            assert!(!restored.is_nested());
            assert_eq!(restored.view.current_dir(), "sub");
            assert_eq!(restored.comment.as_deref(), Some("outer comment"));
            assert!(restored.password.is_some());
        }
        assert!(mgr.pop_nested_in_active().is_none());

        popped_l1
            .into_iter()
            .for_each(crate::win_native::spawn_background_temp_cleanup);
        assert!(
            wait_until_removed(&temp_l1_path),
            "background cleanup should remove popped l1 temp dir"
        );

        // Push a fresh nested layer again, then close tab1 directly -> drains nested temp dir
        // cleanly for background cleanup and focuses tab2.
        let temp_close =
            SecureTempDir::with_prefix("test-nested-close").expect("create close temp dir");
        let temp_close_path = temp_close.path().to_path_buf();
        let close_child_path = temp_close_path.join("child.zip");
        fs::write(&close_child_path, b"mock-close-child").expect("write child.zip");
        mgr.active_tab_mut().unwrap().push_nested(
            temp_close,
            OpenArchivePayload::new(close_child_path, make_summary(0, false), Vec::new()),
        );

        let closed_temps = mgr.close_tab(tab1).expect("close tab1");
        assert_eq!(closed_temps.len(), 1);
        assert_eq!(mgr.active_tab_id(), Some(tab2));
        assert_eq!(mgr.tabs().len(), 1);

        closed_temps
            .into_iter()
            .for_each(crate::win_native::spawn_background_temp_cleanup);
        assert!(
            wait_until_removed(&temp_close_path),
            "background cleanup should remove closed tab's temp dir"
        );
    }

    #[test]
    fn installing_a_worker_view_preserves_search_order_and_entry_identity() {
        let view = std::thread::spawn(|| {
            let mut view = ArchiveViewController::from_entries(vec![
                make_entry(0, "A/same.txt", false, 111, 12, None, None),
                make_entry(1, "B/same.txt", false, 11, 9, None, None),
                make_entry(2, "A/icon.png", false, 88, 62, None, None),
            ]);
            view.set_filter("same.txt", true);
            view.toggle_sort(SortColumn::Size);
            assert!(view.toggle_select(0));
            view
        })
        .join()
        .unwrap();

        let mut tabs = TabManager::new();
        let empty = tabs.open_tab(OpenArchivePayload::new(
            PathBuf::from("empty.7z"),
            make_summary(0, false),
            vec![],
        ));
        let indexed = tabs.open_tab(OpenArchivePayload::from_view(
            PathBuf::from("目录.7z"),
            make_summary(3, false),
            view,
        ));
        let view = &tabs.active_tab().unwrap().view;
        assert_eq!(view.entry_count(), 3);
        assert_eq!(view.row_count(), 2);
        assert_eq!(view.get_row(0).unwrap().full_path, "B/same.txt");
        assert_eq!(view.selected_indices_vec(), vec![1]);
        assert_eq!(view.image_entry_indices(), &[2]);

        assert!(tabs.activate_tab(empty));
        assert_eq!(tabs.active_tab().unwrap().view.row_count(), 0);
        assert!(tabs.activate_tab(indexed));
        let view = &mut tabs.active_tab_mut().unwrap().view;
        view.set_filter("", false);
        assert!(view.navigate_to("B"));
        assert!(view.get_row(0).unwrap().selected);
        assert_eq!(view.focused_entry(0).unwrap().index, 1);
    }

    #[test]
    fn installing_a_prepared_view_preserves_codepage_and_sparse_ids() {
        let legacy: String = [0xce_u8, 0xc4, 0xb5, 0xb5]
            .into_iter()
            .map(char::from)
            .collect();
        let raw = format!("{legacy}/notes.txt");
        let view = ArchiveViewController::from_entries_with_codepage(
            vec![make_entry(17, &raw, false, 42, 29, None, Some(0x45))],
            CodepageId::Gbk,
        );
        let mut tabs = TabManager::new();
        tabs.open_tab(OpenArchivePayload::from_view(
            PathBuf::from("legacy.7z"),
            make_summary(1, false),
            view,
        ));
        let view = &mut tabs.active_tab_mut().unwrap().view;
        assert_eq!(view.codepage(), CodepageId::Gbk);
        assert!(view.navigate_to("文档"));
        assert_eq!(view.get_row(0).unwrap().name, "notes.txt");
        assert_eq!(view.focused_entry(0).unwrap().index, 17);
        assert_eq!(view.entry_by_index(17).unwrap().path, raw);
        assert!(view.entry_by_index(0).is_none());
    }

    #[test]
    fn lazy_file_table_tracks_selection_and_active_tab() {
        use crate::state::LazyFileTableModel;
        use slint::Model;
        use std::cell::RefCell;
        use std::rc::Rc;

        let tabs = Rc::new(RefCell::new(TabManager::new()));
        let model = LazyFileTableModel::new(Rc::clone(&tabs));
        assert_eq!(model.row_count(), 0);

        let first = tabs.borrow_mut().open_tab(OpenArchivePayload::new(
            PathBuf::from("a.zip"),
            make_summary(2, false),
            vec![
                make_entry(0, "cover.png", false, 2_048, 2_000, None, None),
                make_entry(1, "notes.txt", false, 512, 256, None, None),
            ],
        ));
        model.notify_reset();
        assert_eq!(model.row_count(), 2);
        let row = model.row_data(0).unwrap();
        assert_eq!((row.row_index, row.entry_index), (0, 0));
        assert_eq!(row.name.as_str(), "cover.png");
        assert_eq!(row.badge.as_str(), "IMG");
        assert!(!row.selected);
        assert_eq!(model.row_data(1).unwrap().name.as_str(), "notes.txt");
        assert!(model.row_data(2).is_none());
        tabs.borrow_mut()
            .active_tab_mut()
            .unwrap()
            .view
            .toggle_select(0);
        model.notify_row_changed(0);
        assert!(model.row_data(0).unwrap().selected);

        tabs.borrow_mut().open_tab(OpenArchivePayload::new(
            PathBuf::from("b.zip"),
            make_summary(1, false),
            vec![make_entry(0, "second.7z", false, 100, 90, None, None)],
        ));
        model.notify_reset();
        assert_eq!(model.row_count(), 1);
        assert_eq!(model.row_data(0).unwrap().name.as_str(), "second.7z");
        assert!(!model.row_data(0).unwrap().selected);
        assert!(tabs.borrow_mut().activate_tab(first));
        model.notify_reset();
        assert_eq!(model.row_count(), 2);
        assert!(model.row_data(0).unwrap().selected);
    }

    #[test]
    fn byte_capped_image_cache_reports_evictions_and_handles_max_usize_cap() {
        let mut cache = ByteCappedImageCache::new(64);
        let mk = |tag: u8, bytes: usize| DecodedImage {
            width: 1,
            height: (bytes / 4) as u32,
            original_width: 1,
            original_height: (bytes / 4) as u32,
            format_name: "RAW".into(),
            rgba8: vec![tag; bytes],
        };

        let (res1, ev1) = cache.insert((1, 0, true), mk(1, 32));
        assert!(matches!(res1, Cow::Borrowed(_)));
        assert!(ev1.is_empty());

        let (res2, ev2) = cache.insert((1, 1, true), mk(2, 32));
        assert!(matches!(res2, Cow::Borrowed(_)));
        assert!(ev2.is_empty());
        assert_eq!(cache.current_bytes, 64);

        // Touch key (1, 0, true) so (1, 1, true) becomes LRU.
        assert!(cache.get((1, 0, true)).is_some());

        let (res3, ev3) = cache.insert((1, 2, true), mk(3, 32));
        assert!(matches!(res3, Cow::Borrowed(_)));
        assert_eq!(ev3, vec![(1, 1, true)]);
        assert_eq!(cache.current_bytes, 64);
        assert!(!cache.entries.contains_key(&(1, 1, true)));

        // Overflow-safe check when `max_bytes == usize::MAX`.
        let mut unbounded = ByteCappedImageCache::new(usize::MAX);
        let (res_max, ev_max) = unbounded.insert((9, 0, false), mk(9, 16));
        assert!(matches!(res_max, Cow::Borrowed(_)));
        assert!(ev_max.is_empty());
        assert_eq!(unbounded.current_bytes, 16);
    }

    #[test]
    fn file_icon_kind_covers_all_eleven_categories_and_precedence() {
        // 1. symlink (always wins)
        assert_eq!(file_icon_kind("photo.png", false, true), "symlink");
        assert_eq!(file_icon_kind("folder", true, true), "symlink");
        // 2. folder (wins over extension)
        assert_eq!(file_icon_kind("assets.png", true, false), "folder");
        // 3. archive
        assert_eq!(file_icon_kind("nested.zip", false, false), "archive");
        assert_eq!(file_icon_kind("backup.tar.gz", false, false), "archive");
        assert_eq!(file_icon_kind("pack.7Z", false, false), "archive");
        // 4. image
        assert_eq!(file_icon_kind("tile.png", false, false), "image");
        assert_eq!(file_icon_kind("sprite.WEBP", false, false), "image");
        assert_eq!(file_icon_kind("icon.svg", false, false), "image");
        assert_eq!(file_icon_kind("app.ico", false, false), "image");
        assert_eq!(file_icon_kind("scan.tiff", false, false), "image");
        assert_eq!(file_icon_kind("alt.tif", false, false), "image");
        // 5. code
        for name in [
            "src/main.rs",
            "tool.py",
            "app.js",
            "mod.mjs",
            "mod.cjs",
            "index.ts",
            "view.tsx",
            "view.jsx",
            "a.c",
            "a.h",
            "a.cc",
            "a.cpp",
            "a.hpp",
            "a.cs",
            "a.go",
            "A.java",
            "A.kt",
            "main.gd",
            "main.gdscript",
            "script.lua",
            "run.sh",
            "stage.ps1",
            "build.bat",
            "build.cmd",
            "q.sql",
            "style.css",
            "style.scss",
            "index.html",
            "old.htm",
            "api.php",
            "rake.rb",
            "App.swift",
        ] {
            assert_eq!(file_icon_kind(name, false, false), "code", "for {name}");
        }
        // 6. config (including dotfiles and special build filenames)
        for name in [
            "config.json",
            "Cargo.toml",
            "ci.yaml",
            "ci.yml",
            "pom.xml",
            "app.ini",
            "app.cfg",
            "nginx.conf",
            ".env",
            "prod.env",
            "Cargo.lock",
            ".gitignore",
            ".editorconfig",
            ".gitattributes",
            "dir.props",
            "dir.targets",
            "helper.cmake",
            "CMakeLists.txt",
            "sub/Dockerfile",
            "Makefile",
        ] {
            assert_eq!(file_icon_kind(name, false, false), "config", "for {name}");
        }
        // 7. doc
        for name in [
            "README.md",
            "notes.txt",
            "guide.rst",
            "app.log",
            "data.csv",
            "data.tsv",
            "manual.pdf",
            "old.doc",
            "report.docx",
            "letter.rtf",
            "LICENSE",
            "README",
            "thirdparty.license",
        ] {
            assert_eq!(file_icon_kind(name, false, false), "doc", "for {name}");
        }
        // 8. media
        for name in [
            "audio.mp3",
            "hit.wav",
            "sfx.ogg",
            "lossless.flac",
            "voice.m4a",
            "clip.aac",
            "demo.mp4",
            "movie.mkv",
            "old.avi",
            "rec.mov",
            "loop.webm",
        ] {
            assert_eq!(file_icon_kind(name, false, false), "media", "for {name}");
        }
        // 9. font
        for name in ["font.ttf", "font.otf", "font.woff", "font.woff2"] {
            assert_eq!(file_icon_kind(name, false, false), "font", "for {name}");
        }
        // 10. exec
        for name in [
            "app.exe",
            "7z.dll",
            "lib7z.so",
            "lib7z.dylib",
            "setup.msi",
            "pkg.appimage",
            "pkg.deb",
            "pkg.rpm",
            "app.apk",
            "mod.wasm",
            "payload.bin",
        ] {
            assert_eq!(file_icon_kind(name, false, false), "exec", "for {name}");
        }
        // 11. fallback file
        assert_eq!(file_icon_kind("unknown.xyz", false, false), "file");
        assert_eq!(file_icon_kind("NOEXT", false, false), "file");
        assert_eq!(file_icon_kind(".hidden", false, false), "file");

        // ArchiveRowData populates icon_kind while keeping badge intact.
        let ctrl = ArchiveViewController::from_entries(vec![make_entry(
            0,
            "src/main.rs",
            false,
            100,
            50,
            None,
            None,
        )]);
        let dir_row = ctrl.get_row(0).unwrap();
        assert_eq!(dir_row.badge, "DIR");
        assert_eq!(dir_row.icon_kind, "folder");

        let mut ctrl = ctrl;
        assert!(ctrl.navigate_to("src"));
        let file_row = ctrl.get_row(0).unwrap();
        assert_eq!(file_row.badge, "TXT");
        assert_eq!(file_row.icon_kind, "code");
    }

    #[test]
    fn explorer_tree_mixed_dirs_files_compact_folders_and_guides() {
        // Empty controller emits zero tree rows (archive root lives in the pane header).
        let empty = ArchiveViewController::from_entries(Vec::new());
        assert_eq!(empty.explorer_row_count(), 0);

        // Single-wrapper nested tree with files, compactable chains, and semantic icons.
        let entries = vec![
            make_entry(0, "SealBox_Sample/README.md", false, 10, 5, None, None),
            make_entry(1, "SealBox_Sample/Godot/main.gd", false, 10, 5, None, None),
            make_entry(
                2,
                "SealBox_Sample/engine/sealbox-engine-7z/src/core.cpp",
                false,
                10,
                5,
                None,
                None,
            ),
            make_entry(
                3,
                "SealBox_Sample/.github/workflows/ci.yml",
                false,
                10,
                5,
                None,
                None,
            ),
            make_entry(
                4,
                "SealBox_Sample/images/farm/franuka/tile.png",
                false,
                10,
                5,
                None,
                None,
            ),
            make_entry(
                5,
                "SealBox_Sample/images/farm/limezu/sprites.png",
                false,
                10,
                5,
                None,
                None,
            ),
        ];

        let mut ctrl = ArchiveViewController::from_entries(entries);
        // Default: root lives in pane header; wrapper "SealBox_Sample" (depth 1) expanded, children collapsed.
        let rows: Vec<ExplorerNodeData> = (0..ctrl.explorer_row_count())
            .map(|i| ctrl.get_explorer_row(i).unwrap())
            .collect();
        let summary: Vec<(&str, &str, usize, bool, bool, bool, i32)> = rows
            .iter()
            .map(|r| {
                (
                    r.path.as_str(),
                    r.name.as_str(),
                    r.depth,
                    r.is_dir,
                    r.has_children,
                    r.expanded,
                    r.active_guide_depth,
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("SealBox_Sample", "SealBox_Sample", 1, true, true, true, -1),
                (
                    "SealBox_Sample/.github/workflows",
                    ".github/workflows",
                    2,
                    true,
                    true,
                    false,
                    -1
                ),
                (
                    "SealBox_Sample/engine/sealbox-engine-7z/src",
                    "engine/sealbox-engine-7z/src",
                    2,
                    true,
                    true,
                    false,
                    -1
                ),
                ("SealBox_Sample/Godot", "Godot", 2, true, true, false, -1),
                (
                    "SealBox_Sample/images/farm",
                    "images/farm",
                    2,
                    true,
                    true,
                    false,
                    -1
                ),
                (
                    "SealBox_Sample/README.md",
                    "README.md",
                    2,
                    false,
                    false,
                    false,
                    -1
                ),
            ]
        );
        // Compact folder icon rules: .github/workflows keeps GH Workflows icon;
        // engine/sealbox-engine-7z/src keeps leaf `src` semantic icon.
        assert_eq!(
            rows[1].icon_index,
            crate::file_icons::FOLDER_GH_WORKFLOWS.0
        );
        assert_eq!(rows[2].icon_index, crate::file_icons::FOLDER_SRC.0);

        // Root "" cannot be toggled directly; leaf dir with files is expandable; unknown path is no-op.
        assert!(!ctrl.toggle_dir_expanded(""));
        assert!(!ctrl.toggle_dir_expanded("SealBox_Sample/missing"));
        assert!(ctrl.toggle_dir_expanded("SealBox_Sample/Godot"));
        let godot_file_idx = (0..ctrl.explorer_row_count())
            .map(|i| ctrl.get_explorer_row(i).unwrap())
            .position(|r| r.path == "SealBox_Sample/Godot/main.gd")
            .expect("main.gd should appear when Godot is expanded");
        assert_eq!(ctrl.get_explorer_row(godot_file_idx).unwrap().depth, 3);

        // VS Code click on collapsed dir navigates AND expands it; 2nd click toggles collapse.
        assert_eq!(
            ctrl.click_explorer_dir("SealBox_Sample/images/farm"),
            (true, true)
        );
        assert_eq!(ctrl.current_dir(), "SealBox_Sample/images/farm");
        let farm_rows: Vec<ExplorerNodeData> = (0..ctrl.explorer_row_count())
            .map(|i| ctrl.get_explorer_row(i).unwrap())
            .collect();
        let franuka = farm_rows
            .iter()
            .find(|r| r.path == "SealBox_Sample/images/farm/franuka")
            .unwrap();
        assert_eq!(franuka.depth, 3);
        assert_eq!(franuka.active_guide_depth, 2);
        // Depth-1 wrapper never receives a guide line.
        assert_eq!(farm_rows[0].active_guide_depth, -1);

        assert_eq!(
            ctrl.click_explorer_dir("SealBox_Sample/images/farm"),
            (false, true)
        );
        assert!(
            (0..ctrl.explorer_row_count())
                .map(|i| ctrl.get_explorer_row(i).unwrap())
                .all(|r| r.path != "SealBox_Sample/images/farm/franuka")
        );

        // Selecting a file in the tree navigates to parent dir, expands ancestors, selects entry,
        // and casts active_guide_depth from the parent folder (depth >= 1).
        let table_row =
            ctrl.select_explorer_file("SealBox_Sample/images/farm/franuka/tile.png", Some(4));
        assert_eq!(table_row, Some(0));
        assert_eq!(ctrl.current_dir(), "SealBox_Sample/images/farm/franuka");
        assert_eq!(ctrl.selected_indices_vec(), vec![4]);
        let sel_rows: Vec<ExplorerNodeData> = (0..ctrl.explorer_row_count())
            .map(|i| ctrl.get_explorer_row(i).unwrap())
            .collect();
        let tile = sel_rows
            .iter()
            .find(|r| r.path == "SealBox_Sample/images/farm/franuka/tile.png")
            .unwrap();
        assert!(tile.active);
        assert!(!tile.is_dir);
        assert_eq!(tile.depth, 4);
        assert_eq!(tile.active_guide_depth, 3);

        // Clicking pane-header root "" clears active dir/file and clears all active guides.
        assert_eq!(ctrl.click_explorer_dir(""), (true, true));
        assert_eq!(ctrl.current_dir(), "");
        let root_active_rows: Vec<ExplorerNodeData> = (0..ctrl.explorer_row_count())
            .map(|i| ctrl.get_explorer_row(i).unwrap())
            .collect();
        assert!(root_active_rows.iter().all(|r| !r.active));
        assert!(root_active_rows.iter().all(|r| r.active_guide_depth == -1));

        // Collapse all collapses even depth-1 wrapper; expand all shows every dir + file.
        assert!(ctrl.collapse_all_dirs());
        assert!(!ctrl.collapse_all_dirs());
        let collapsed_rows: Vec<ExplorerNodeData> = (0..ctrl.explorer_row_count())
            .map(|i| ctrl.get_explorer_row(i).unwrap())
            .collect();
        assert_eq!(collapsed_rows.len(), 1);
        assert_eq!(collapsed_rows[0].path, "SealBox_Sample");
        assert!(!collapsed_rows[0].expanded);

        assert!(ctrl.expand_all_dirs());
        assert!(!ctrl.expand_all_dirs());
        assert!(
            (0..ctrl.explorer_row_count())
                .map(|i| ctrl.get_explorer_row(i).unwrap())
                .any(|r| r.path == "SealBox_Sample/.github/workflows/ci.yml")
        );
    }

    #[test]
    fn explorer_tree_compact_folder_inherits_ancestor_semantic_icon_and_avoids_prefix_collision() {
        let entries = vec![
            make_entry(0, "engine/custom-sub/a.cpp", false, 1, 1, None, None),
            make_entry(1, "a/sub/f1.txt", false, 1, 1, None, None),
            make_entry(2, "a_other/sub/f2.txt", false, 1, 1, None, None),
        ];
        let mut ctrl = ArchiveViewController::from_entries(entries);
        let rows: Vec<ExplorerNodeData> = (0..ctrl.explorer_row_count())
            .map(|i| ctrl.get_explorer_row(i).unwrap())
            .collect();
        let engine = rows
            .iter()
            .find(|r| r.path == "engine/custom-sub")
            .expect("compacted engine/custom-sub");
        assert_eq!(engine.icon_index, crate::file_icons::FOLDER_CORE.0);

        // Expand both "a/sub" and "a_other/sub" and verify no prefix collision on active guide.
        assert!(ctrl.toggle_dir_expanded("a/sub"));
        assert!(ctrl.toggle_dir_expanded("a_other/sub"));
        assert!(ctrl.navigate_to("a/sub"));
        let rows: Vec<ExplorerNodeData> = (0..ctrl.explorer_row_count())
            .map(|i| ctrl.get_explorer_row(i).unwrap())
            .collect();
        assert_eq!(
            rows.iter()
                .find(|r| r.path == "a/sub/f1.txt")
                .unwrap()
                .active_guide_depth,
            1
        );
        assert_eq!(
            rows.iter()
                .find(|r| r.path == "a_other/sub/f2.txt")
                .unwrap()
                .active_guide_depth,
            -1
        );
    }

    #[test]
    fn explorer_tree_refreshes_on_codepage_switch_and_handles_10k_entries() {
        const GBK_DIR_BYTES: &[u8] = &[0xCE, 0xC4, 0xB5, 0xB5];
        const GBK_SUB_BYTES: &[u8] = &[0xD7, 0xD3, 0xC4, 0xBF, 0xC2, 0xBC];
        let decode_latin1 = |bytes: &[u8]| -> String { bytes.iter().map(|&b| b as char).collect() };
        let garbled_dir = decode_latin1(GBK_DIR_BYTES);
        let garbled_sub = decode_latin1(GBK_SUB_BYTES);

        let mut ctrl = ArchiveViewController::from_entries(vec![make_entry(
            0,
            &format!("{garbled_dir}/{garbled_sub}/a.txt"),
            false,
            10,
            5,
            None,
            None,
        )]);
        ctrl.set_codepage(CodepageId::Gbk);
        let rows: Vec<ExplorerNodeData> = (0..ctrl.explorer_row_count())
            .map(|i| ctrl.get_explorer_row(i).unwrap())
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].path, "文档/子目录");
        assert!(rows[0].expanded);
        assert_eq!(rows[1].path, "文档/子目录/a.txt");
        assert!(!rows[1].is_dir);

        // 10k entries in one directory stay compact and readable lazily.
        let bulk: Vec<ArchiveEntry> = (0..10_000u32)
            .map(|i| make_entry(i, &format!("bulk/file_{i:05}.rs"), false, 10, 5, None, None))
            .collect();
        let bulk_ctrl = ArchiveViewController::from_entries(bulk);
        assert_eq!(bulk_ctrl.explorer_row_count(), 10_001); // bulk + 10k files
        let sample = bulk_ctrl.get_explorer_row(5_000).unwrap();
        assert!(!sample.is_dir);
        assert_eq!(sample.icon_index, crate::file_icons::ICON_RUST);
    }

    #[test]
    fn explorer_tree_compacted_child_highlights_visual_parent_guide() {
        let entries = vec![
            make_entry(0, "[SLG]/licenses/fonts/Noto.txt", false, 1, 1, None, None),
            make_entry(1, "[SLG]/licenses/Godot/main.gd", false, 1, 1, None, None),
            make_entry(
                2,
                "[SLG]/licenses/images/farm/franuka/tile.png",
                false,
                1,
                1,
                None,
                None,
            ),
            make_entry(
                3,
                "[SLG]/licenses/images/farm/limezu/sprite.png",
                false,
                1,
                1,
                None,
                None,
            ),
            make_entry(4, "[SLG]/licenses/BodoniModa-OFL.txt", false, 1, 1, None, None),
            make_entry(5, "[SLG]/はじめに.txt", false, 1, 1, None, None),
            make_entry(6, "[SLG]/借金天国.exe", false, 1, 1, None, None),
        ];

        let mut ctrl = ArchiveViewController::from_entries(entries);
        // Expand `licenses` (depth 2) and click collapsed compacted child `images/farm` (depth 3).
        assert!(ctrl.toggle_dir_expanded("[SLG]/licenses"));
        assert!(ctrl.navigate_to("[SLG]/licenses/images/farm"));

        let rows: Vec<ExplorerNodeData> = (0..ctrl.explorer_row_count())
            .map(|i| ctrl.get_explorer_row(i).unwrap())
            .collect();
        let guide_of = |name: &str| {
            rows.iter()
                .find(|r| r.name == name)
                .unwrap_or_else(|| panic!("missing row {name}"))
                .active_guide_depth
        };

        // Visual parent `licenses` (depth 2) must light up for all its children,
        // stopping strictly before sibling files under `[SLG]`.
        assert_eq!(guide_of("[SLG]"), -1);
        assert_eq!(guide_of("licenses"), -1);
        assert_eq!(guide_of("fonts"), 2);
        assert_eq!(guide_of("Godot"), 2);
        assert_eq!(guide_of("images/farm"), 2);
        assert_eq!(guide_of("BodoniModa-OFL.txt"), 2);
        assert_eq!(guide_of("はじめに.txt"), -1);
        assert_eq!(guide_of("借金天国.exe"), -1);

        // When expanded wrapper `[SLG]` (depth 1) is active, all its descendants get guide 1.
        assert!(ctrl.navigate_to("[SLG]"));
        let rows: Vec<ExplorerNodeData> = (0..ctrl.explorer_row_count())
            .map(|i| ctrl.get_explorer_row(i).unwrap())
            .collect();
        for r in rows.iter().skip(1) {
            assert_eq!(r.active_guide_depth, 1, "expected guide 1 on {}", r.name);
        }

        // Top-level file (depth 1) and empty directory (has_children == false) never cast a guide.
        let mut flat = ArchiveViewController::from_entries(vec![
            make_entry(0, "empty_dir", true, 0, 0, None, None),
            make_entry(1, "top.txt", false, 1, 1, None, None),
        ]);
        let _ = flat.select_explorer_file("top.txt", Some(1));
        let flat_rows: Vec<ExplorerNodeData> = (0..flat.explorer_row_count())
            .map(|i| flat.get_explorer_row(i).unwrap())
            .collect();
        assert_eq!(flat_rows.len(), 2);
        assert_eq!(flat_rows[0].name, "empty_dir");
        assert!(!flat_rows[0].has_children);
        assert_eq!(flat_rows[0].active_guide_depth, -1);
        assert_eq!(flat_rows[1].name, "top.txt");
        assert_eq!(flat_rows[1].depth, 1);
        assert!(flat_rows[1].active);
        assert_eq!(flat_rows[1].active_guide_depth, -1);
    }
}
