use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::archive::ArchiveEntry;
use crate::encoding::{CodepageId, remap_mojibake_entry_name};

/// In-memory virtual directory index for large archives (100k+ entries).
///
/// Keeps all entries in Rust memory so desktop (Slint) and Android (Kotlin/UniFFI)
/// only fetch visible viewport slices instead of copying massive entry lists across FFI.
#[derive(Debug, Default)]
pub struct VirtualTree {
    /// Map from normalized directory path ("" for root) to direct child entries.
    dirs: BTreeMap<String, Vec<TreeNode>>,
    total_entries: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeNode {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub entry_index: Option<u32>,
    pub size: u64,
    pub packed_size: u64,
    pub is_encrypted: bool,
    pub modified_unix_secs: Option<i64>,
    pub crc32: Option<u32>,
    pub is_symlink: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SortColumn {
    #[default]
    Name,
    Size,
    PackedSize,
    Ratio,
    Modified,
    Crc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SortOrder {
    #[default]
    Asc,
    Desc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirTreeEntry {
    pub path: String,
    pub name: String,
    pub depth: usize,
    pub child_count: usize,
}

impl VirtualTree {
    pub fn from_entries(entries: &[ArchiveEntry]) -> Self {
        let mut dirs: BTreeMap<String, BTreeMap<String, TreeNode>> = BTreeMap::new();
        dirs.entry(String::new()).or_default();

        for entry in entries {
            let trimmed = entry.path.trim_matches('/');
            if trimmed.is_empty() {
                continue;
            }

            let parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
            let mut current_parent = String::new();

            for (idx, part) in parts.iter().enumerate() {
                let is_last = idx + 1 == parts.len();
                let full_path = if current_parent.is_empty() {
                    (*part).to_string()
                } else {
                    format!("{current_parent}/{part}")
                };

                let parent_map = dirs.entry(current_parent.clone()).or_default();
                if is_last {
                    parent_map.insert(
                        (*part).to_string(),
                        TreeNode {
                            name: (*part).to_string(),
                            full_path: full_path.clone(),
                            is_dir: entry.is_dir,
                            entry_index: Some(entry.index),
                            size: entry.size,
                            packed_size: entry.packed_size,
                            is_encrypted: entry.is_encrypted,
                            modified_unix_secs: entry.modified_unix_secs,
                            crc32: entry.crc32,
                            is_symlink: entry.is_symlink,
                        },
                    );
                    if entry.is_dir {
                        dirs.entry(full_path.clone()).or_default();
                    }
                } else {
                    parent_map
                        .entry((*part).to_string())
                        .or_insert_with(|| TreeNode {
                            name: (*part).to_string(),
                            full_path: full_path.clone(),
                            is_dir: true,
                            entry_index: None,
                            size: 0,
                            packed_size: 0,
                            is_encrypted: false,
                            modified_unix_secs: None,
                            crc32: None,
                            is_symlink: false,
                        });
                    dirs.entry(full_path.clone()).or_default();
                }

                current_parent = full_path;
            }
        }

        let converted = dirs
            .into_iter()
            .map(|(dir, children)| {
                let mut list: Vec<TreeNode> = children.into_values().collect();
                // Directories first, then natural case-insensitive name order with deterministic tie-break.
                list.sort_by(|a, b| {
                    b.is_dir
                        .cmp(&a.is_dir)
                        .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                        .then_with(|| a.name.cmp(&b.name))
                });
                (dir, list)
            })
            .collect();

        Self {
            dirs: converted,
            total_entries: entries.len(),
        }
    }

    /// Builds a [`VirtualTree`] while remapping mojibake path components under `codepage`.
    ///
    /// When `codepage == CodepageId::Auto`, delegates directly to [`Self::from_entries`] without
    /// modifying entry paths. Otherwise remaps each `/` path component via
    /// [`crate::encoding::remap_mojibake_entry_name`] so desktop users can live-switch archive
    /// codepages without re-reading disk.
    pub fn from_entries_with_codepage(entries: &[ArchiveEntry], codepage: CodepageId) -> Self {
        if codepage == CodepageId::Auto {
            return Self::from_entries(entries);
        }

        let remapped: Vec<ArchiveEntry> = entries
            .iter()
            .map(|entry| {
                let mut cloned = entry.clone();
                cloned.path = remap_entry_path(&entry.path, codepage);
                cloned
            })
            .collect();

        Self::from_entries(&remapped)
    }

    pub fn total_entries(&self) -> usize {
        self.total_entries
    }

    pub fn dir_len(&self, dir_path: &str) -> usize {
        let key = dir_path.trim_matches('/');
        self.dirs.get(key).map_or(0, Vec::len)
    }

    pub fn list_dir_page(&self, dir_path: &str, offset: usize, limit: usize) -> &[TreeNode] {
        let key = dir_path.trim_matches('/');
        let Some(items) = self.dirs.get(key) else {
            return &[];
        };
        if offset >= items.len() {
            return &[];
        }
        let end = offset.saturating_add(limit).min(items.len());
        &items[offset..end]
    }

    /// Lists entries for the current directory or across the entire archive, filtered by `query`
    /// and sorted by `(sort_col, sort_order)`.
    ///
    /// - When `global_search && !query.trim().is_empty()`, matches all files and directories in
    ///   the archive whose `name` or `full_path` contains the trimmed query (case-insensitive).
    /// - Otherwise, lists direct children of `dir_path`, optionally filtered by case-insensitive
    ///   substring match on `name`, always keeping directories before files.
    pub fn list_dir_filtered_sorted(
        &self,
        dir_path: &str,
        query: &str,
        sort_col: SortColumn,
        sort_order: SortOrder,
        global_search: bool,
    ) -> Vec<&TreeNode> {
        let needle = query.trim().to_lowercase();
        let is_global_active = global_search && !needle.is_empty();

        let mut matched: Vec<(&TreeNode, String)> = if is_global_active {
            self.dirs
                .values()
                .flat_map(|children| children.iter())
                .filter_map(|node| {
                    let name_lower = node.name.to_lowercase();
                    if name_lower.contains(&needle)
                        || node.full_path.to_lowercase().contains(&needle)
                    {
                        Some((node, name_lower))
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            let key = dir_path.trim_matches('/');
            let Some(items) = self.dirs.get(key) else {
                return Vec::new();
            };
            items
                .iter()
                .filter_map(|node| {
                    let name_lower = node.name.to_lowercase();
                    if needle.is_empty() || name_lower.contains(&needle) {
                        Some((node, name_lower))
                    } else {
                        None
                    }
                })
                .collect()
        };

        matched.sort_by(|(a, a_lower), (b, b_lower)| {
            let group_ord = if is_global_active {
                Ordering::Equal
            } else {
                b.is_dir.cmp(&a.is_dir)
            };

            group_ord.then_with(|| {
                let primary = match sort_col {
                    SortColumn::Name => a_lower.cmp(b_lower),
                    SortColumn::Size => a.size.cmp(&b.size),
                    SortColumn::PackedSize => a.packed_size.cmp(&b.packed_size),
                    SortColumn::Ratio => cmp_ratio(a, b),
                    SortColumn::Modified => a.modified_unix_secs.cmp(&b.modified_unix_secs),
                    SortColumn::Crc => a.crc32.cmp(&b.crc32),
                };

                let ordered = match sort_order {
                    SortOrder::Asc => primary,
                    SortOrder::Desc => primary.reverse(),
                };

                ordered
                    .then_with(|| a_lower.cmp(b_lower))
                    .then_with(|| a.name.cmp(&b.name))
                    .then_with(|| a.full_path.to_lowercase().cmp(&b.full_path.to_lowercase()))
                    .then_with(|| a.full_path.cmp(&b.full_path))
            })
        });

        matched.into_iter().map(|(node, _)| node).collect()
    }

    /// Returns a pre-order directory outline suitable for rendering a collapsible folder sidebar.
    ///
    /// Always starts with root (`path = ""`, `name = "/"`, `depth = 0`), followed by every
    /// directory in lexicographic tree order with exact nesting depth and direct child count.
    pub fn list_dir_sidebar(&self) -> Vec<DirTreeEntry> {
        let mut out = Vec::with_capacity(self.dirs.len().max(1));
        let mut stack: Vec<(&str, &str, usize)> = vec![("", "/", 0)];

        while let Some((dir_path, name, depth)) = stack.pop() {
            let children = self.dirs.get(dir_path).map(Vec::as_slice).unwrap_or(&[]);
            out.push(DirTreeEntry {
                path: dir_path.to_string(),
                name: name.to_string(),
                depth,
                child_count: children.len(),
            });

            for child in children.iter().rev() {
                if child.is_dir {
                    stack.push((child.full_path.as_str(), child.name.as_str(), depth + 1));
                }
            }
        }

        out
    }

    /// Splits a directory path into navigation breadcrumbs `[(label, normalized_path)]`.
    ///
    /// Example: `"folder/sub"` -> `[("/", ""), ("folder", "folder"), ("sub", "folder/sub")]`.
    pub fn breadcrumbs(dir_path: &str) -> Vec<(String, String)> {
        let mut crumbs = vec![("/".to_string(), String::new())];
        let trimmed = dir_path.trim_matches('/');
        if trimmed.is_empty() {
            return crumbs;
        }

        let mut acc = String::new();
        for part in trimmed.split('/').filter(|p| !p.is_empty()) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(part);
            crumbs.push((part.to_string(), acc.clone()));
        }
        crumbs
    }
}

fn remap_entry_path(path: &str, codepage: CodepageId) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed
        .split('/')
        .filter(|part| !part.is_empty())
        .map(|part| remap_mojibake_entry_name(part, codepage))
        .collect::<Vec<_>>()
        .join("/")
}

fn cmp_ratio(a: &TreeNode, b: &TreeNode) -> Ordering {
    let (a_num, a_den) = if a.size == 0 {
        (0u128, 1u128)
    } else {
        (u128::from(a.packed_size), u128::from(a.size))
    };
    let (b_num, b_den) = if b.size == 0 {
        (0u128, 1u128)
    } else {
        (u128::from(b.packed_size), u128::from(b.size))
    };

    // `(u64::MAX as u128)^2 < u128::MAX`, so cross-multiplication is exact and overflow-free.
    (a_num * b_den).cmp(&(b_num * a_den))
}

#[cfg(test)]
mod tests {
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
            path: path.into(),
            is_dir,
            size,
            packed_size,
            modified_unix_secs,
            crc32,
            is_encrypted: false,
            is_symlink: false,
        }
    }

    #[test]
    fn builds_implicit_parent_dirs_and_sorts_dirs_first() {
        let entries = vec![
            ArchiveEntry {
                index: 0,
                path: "docs/readme.md".into(),
                is_dir: false,
                size: 120,
                packed_size: 80,
                modified_unix_secs: None,
                crc32: None,
                is_encrypted: false,
                is_symlink: false,
            },
            ArchiveEntry {
                index: 1,
                path: "alpha.txt".into(),
                is_dir: false,
                size: 50,
                packed_size: 40,
                modified_unix_secs: None,
                crc32: None,
                is_encrypted: true,
                is_symlink: false,
            },
        ];

        let tree = VirtualTree::from_entries(&entries);
        let root = tree.list_dir_page("", 0, 10);
        assert_eq!(root.len(), 2);
        assert_eq!(root[0].name, "docs");
        assert!(root[0].is_dir);
        assert_eq!(root[1].name, "alpha.txt");

        let docs = tree.list_dir_page("docs", 0, 10);
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].name, "readme.md");
    }

    #[test]
    fn populates_extended_metadata_fields_on_explicit_and_implicit_nodes() {
        let mut sym = make_entry(
            0,
            "links/latest",
            false,
            12,
            12,
            Some(1_765_000_123),
            Some(0xDEAD_BEEF),
        );
        sym.is_symlink = true;
        sym.is_encrypted = true;

        let explicit_dir = make_entry(1, "explicit", true, 0, 0, Some(1_765_000_000), None);
        let child = make_entry(
            2,
            "explicit/data.bin",
            false,
            512,
            256,
            Some(1_765_000_500),
            Some(0x1234_5678),
        );

        let tree = VirtualTree::from_entries(&[sym, explicit_dir, child]);

        let root = tree.list_dir_page("", 0, 10);
        assert_eq!(root.len(), 2);
        assert_eq!(root[0].name, "explicit");
        assert_eq!(root[0].entry_index, Some(1));
        assert_eq!(root[0].modified_unix_secs, Some(1_765_000_000));
        assert_eq!(root[0].crc32, None);
        assert!(!root[0].is_symlink);

        // Implicit directory created for "links/latest".
        assert_eq!(root[1].name, "links");
        assert_eq!(root[1].entry_index, None);
        assert_eq!(root[1].modified_unix_secs, None);
        assert_eq!(root[1].crc32, None);
        assert!(!root[1].is_symlink);

        let links = tree.list_dir_page("links", 0, 10);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].modified_unix_secs, Some(1_765_000_123));
        assert_eq!(links[0].crc32, Some(0xDEAD_BEEF));
        assert!(links[0].is_symlink);
        assert!(links[0].is_encrypted);
    }

    #[test]
    fn sorts_by_all_columns_and_orders_while_keeping_dirs_first_locally() {
        let entries = vec![
            make_entry(0, "zeta_dir", true, 0, 0, Some(2_000), None),
            make_entry(1, "alpha_dir", true, 0, 0, Some(1_000), None),
            // Ratio 20% (200/1000)
            make_entry(
                2,
                "best_ratio.bin",
                false,
                1_000,
                200,
                Some(3_000),
                Some(0x0000_0020),
            ),
            // Ratio 80% (400/500)
            make_entry(
                3,
                "mid_size.txt",
                false,
                500,
                400,
                Some(1_500),
                Some(0x0000_00FF),
            ),
            // Same size as mid_size.txt (500) to verify deterministic tie-break on lowercase name.
            make_entry(4, "Alpha_tie.txt", false, 500, 450, None, None),
            // Empty file (size 0 -> ratio 0%)
            make_entry(5, "empty.dat", false, 0, 0, Some(4_000), Some(0x0000_0001)),
        ];

        let tree = VirtualTree::from_entries(&entries);
        let names = |col, order| -> Vec<&str> {
            tree.list_dir_filtered_sorted("", "", col, order, false)
                .into_iter()
                .map(|n| n.name.as_str())
                .collect()
        };

        // Name Asc / Desc: directories stay before files in both directions.
        assert_eq!(
            names(SortColumn::Name, SortOrder::Asc),
            vec![
                "alpha_dir",
                "zeta_dir",
                "Alpha_tie.txt",
                "best_ratio.bin",
                "empty.dat",
                "mid_size.txt",
            ]
        );
        assert_eq!(
            names(SortColumn::Name, SortOrder::Desc),
            vec![
                "zeta_dir",
                "alpha_dir",
                "mid_size.txt",
                "empty.dat",
                "best_ratio.bin",
                "Alpha_tie.txt",
            ]
        );

        // Size Asc / Desc with deterministic lowercase-name tie-break on size == 500.
        assert_eq!(
            names(SortColumn::Size, SortOrder::Asc),
            vec![
                "alpha_dir",
                "zeta_dir",
                "empty.dat",
                "Alpha_tie.txt",
                "mid_size.txt",
                "best_ratio.bin",
            ]
        );
        assert_eq!(
            names(SortColumn::Size, SortOrder::Desc),
            vec![
                "alpha_dir",
                "zeta_dir",
                "best_ratio.bin",
                "Alpha_tie.txt",
                "mid_size.txt",
                "empty.dat",
            ]
        );

        // PackedSize Asc / Desc.
        assert_eq!(
            names(SortColumn::PackedSize, SortOrder::Desc),
            vec![
                "alpha_dir",
                "zeta_dir",
                "Alpha_tie.txt",
                "mid_size.txt",
                "best_ratio.bin",
                "empty.dat",
            ]
        );

        // Ratio Asc (0%, 20%, 80%, 90%) and Desc (90%, 80%, 20%, 0%).
        assert_eq!(
            names(SortColumn::Ratio, SortOrder::Asc),
            vec![
                "alpha_dir",
                "zeta_dir",
                "empty.dat",
                "best_ratio.bin",
                "mid_size.txt",
                "Alpha_tie.txt",
            ]
        );
        assert_eq!(
            names(SortColumn::Ratio, SortOrder::Desc),
            vec![
                "alpha_dir",
                "zeta_dir",
                "Alpha_tie.txt",
                "mid_size.txt",
                "best_ratio.bin",
                "empty.dat",
            ]
        );

        // Modified Desc: newer dirs first (zeta_dir=2000 before alpha_dir=1000), then newer files first, None last.
        assert_eq!(
            names(SortColumn::Modified, SortOrder::Desc),
            vec![
                "zeta_dir",
                "alpha_dir",
                "empty.dat",
                "best_ratio.bin",
                "mid_size.txt",
                "Alpha_tie.txt",
            ]
        );

        // CRC Desc: highest CRC first, None last.
        assert_eq!(
            names(SortColumn::Crc, SortOrder::Desc),
            vec![
                "alpha_dir",
                "zeta_dir",
                "mid_size.txt",
                "best_ratio.bin",
                "empty.dat",
                "Alpha_tie.txt",
            ]
        );
    }

    #[test]
    fn filters_locally_and_searches_globally_case_insensitively() {
        let entries = vec![
            make_entry(
                0,
                "reports/2026/Q1_Report.pdf",
                false,
                5_000,
                4_000,
                None,
                None,
            ),
            make_entry(1, "reports/notes.txt", false, 200, 100, None, None),
            make_entry(2, "assets/report_icon.png", false, 1_200, 1_100, None, None),
            make_entry(3, "README.md", false, 300, 150, None, None),
        ];
        let tree = VirtualTree::from_entries(&entries);

        // Local search in root matches only direct children ("reports" dir), not nested files.
        let local_root: Vec<&str> = tree
            .list_dir_filtered_sorted("", "  REP ", SortColumn::Name, SortOrder::Asc, false)
            .into_iter()
            .map(|n| n.full_path.as_str())
            .collect();
        assert_eq!(local_root, vec!["reports"]);

        // Global search matches across entire archive by name OR full_path, and sorts without
        // forcing directories ahead of larger matching files.
        let global_by_size: Vec<&str> = tree
            .list_dir_filtered_sorted("assets", "REPORT", SortColumn::Size, SortOrder::Desc, true)
            .into_iter()
            .map(|n| n.full_path.as_str())
            .collect();
        assert_eq!(
            global_by_size,
            vec![
                "reports/2026/Q1_Report.pdf",
                "assets/report_icon.png",
                "reports/notes.txt",
                "reports/2026",
                "reports",
            ]
        );

        // Global search with whitespace-only query falls back to direct children of dir_path (dirs first).
        let fallback: Vec<&str> = tree
            .list_dir_filtered_sorted("reports", "   ", SortColumn::Name, SortOrder::Asc, true)
            .into_iter()
            .map(|n| n.full_path.as_str())
            .collect();
        assert_eq!(fallback, vec!["reports/2026", "reports/notes.txt"]);

        // Non-existent dir returns empty.
        assert!(
            tree.list_dir_filtered_sorted("missing", "", SortColumn::Name, SortOrder::Asc, false)
                .is_empty()
        );
    }

    #[test]
    fn builds_sidebar_directory_outline_in_lexicographic_tree_order() {
        // Default empty tree still exposes root "/".
        let empty = VirtualTree::default();
        assert_eq!(
            empty.list_dir_sidebar(),
            vec![DirTreeEntry {
                path: String::new(),
                name: "/".into(),
                depth: 0,
                child_count: 0,
            }]
        );

        // Includes "a", "a/z", and "a-b" to verify true tree pre-order ("-" < "/" in ASCII
        // would misplace "a-b" before "a/z" under naive flat BTreeMap iteration).
        let entries = vec![
            make_entry(0, "a/z/leaf.txt", false, 10, 10, None, None),
            make_entry(1, "a/file.txt", false, 20, 20, None, None),
            make_entry(2, "a-b", true, 0, 0, None, None),
            make_entry(3, "b/sub/item.txt", false, 30, 30, None, None),
            make_entry(4, "root.txt", false, 5, 5, None, None),
        ];

        let tree = VirtualTree::from_entries(&entries);
        let sidebar = tree.list_dir_sidebar();

        assert_eq!(
            sidebar,
            vec![
                DirTreeEntry {
                    path: String::new(),
                    name: "/".into(),
                    depth: 0,
                    child_count: 4, // a, a-b, b, root.txt
                },
                DirTreeEntry {
                    path: "a".into(),
                    name: "a".into(),
                    depth: 1,
                    child_count: 2, // z, file.txt
                },
                DirTreeEntry {
                    path: "a/z".into(),
                    name: "z".into(),
                    depth: 2,
                    child_count: 1, // leaf.txt
                },
                DirTreeEntry {
                    path: "a-b".into(),
                    name: "a-b".into(),
                    depth: 1,
                    child_count: 0,
                },
                DirTreeEntry {
                    path: "b".into(),
                    name: "b".into(),
                    depth: 1,
                    child_count: 1, // sub
                },
                DirTreeEntry {
                    path: "b/sub".into(),
                    name: "sub".into(),
                    depth: 2,
                    child_count: 1, // item.txt
                },
            ]
        );
    }

    #[test]
    fn builds_breadcrumbs_for_root_nested_and_unnormalized_paths() {
        assert_eq!(VirtualTree::breadcrumbs(""), vec![("/".into(), "".into())]);
        assert_eq!(VirtualTree::breadcrumbs("/"), vec![("/".into(), "".into())]);
        assert_eq!(
            VirtualTree::breadcrumbs("folder/sub"),
            vec![
                ("/".into(), "".into()),
                ("folder".into(), "folder".into()),
                ("sub".into(), "folder/sub".into()),
            ]
        );
        assert_eq!(
            VirtualTree::breadcrumbs("/folder//sub///deep/"),
            vec![
                ("/".into(), "".into()),
                ("folder".into(), "folder".into()),
                ("sub".into(), "folder/sub".into()),
                ("deep".into(), "folder/sub/deep".into()),
            ]
        );
    }

    #[test]
    fn from_entries_with_codepage_remaps_mojibake_components_and_preserves_metadata() {
        let decode_latin1 = |bytes: &[u8]| -> String { bytes.iter().map(|&b| b as char).collect() };

        let (gbk_dir, _, _) = encoding_rs::GBK.encode("项目文档");
        let (gbk_file, _, _) = encoding_rs::GBK.encode("压缩包测试.7z");
        let garbled_dir = decode_latin1(&gbk_dir);
        let garbled_file = decode_latin1(&gbk_file);

        let (sjis_file, _, _) = encoding_rs::SHIFT_JIS.encode("テスト.txt");
        let garbled_sjis = decode_latin1(&sjis_file);

        let entries = vec![
            make_entry(0, &garbled_dir, true, 0, 0, Some(1_700_000_000), None),
            make_entry(
                1,
                &format!("{garbled_dir}/{garbled_file}"),
                false,
                4096,
                1024,
                Some(1_700_000_100),
                Some(0xCAFE_BABE),
            ),
            // Mixed valid UTF-8 directory + garbled GBK child file: per-component remap fixes child
            // without mangling the already-UTF-8 directory name.
            make_entry(
                2,
                &format!("正常目录/{garbled_file}"),
                false,
                100,
                50,
                None,
                None,
            ),
        ];

        // CodepageId::Auto delegates directly to from_entries without remapping.
        let auto_tree = VirtualTree::from_entries_with_codepage(&entries, CodepageId::Auto);
        assert_eq!(
            auto_tree.list_dir_page("", 0, 10),
            VirtualTree::from_entries(&entries).list_dir_page("", 0, 10)
        );

        // Explicit GBK remaps each component cleanly while keeping explicit dir + child merged.
        let gbk_tree = VirtualTree::from_entries_with_codepage(&entries, CodepageId::Gbk);
        let root_names: Vec<&str> = gbk_tree
            .list_dir_page("", 0, 10)
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert_eq!(root_names, vec!["正常目录", "项目文档"]);

        let remapped_children = gbk_tree.list_dir_page("项目文档", 0, 10);
        assert_eq!(remapped_children.len(), 1);
        assert_eq!(remapped_children[0].name, "压缩包测试.7z");
        assert_eq!(remapped_children[0].full_path, "项目文档/压缩包测试.7z");
        assert_eq!(remapped_children[0].entry_index, Some(1));
        assert_eq!(remapped_children[0].size, 4096);
        assert_eq!(remapped_children[0].packed_size, 1024);
        assert_eq!(remapped_children[0].modified_unix_secs, Some(1_700_000_100));
        assert_eq!(remapped_children[0].crc32, Some(0xCAFE_BABE));

        let mixed_children = gbk_tree.list_dir_page("正常目录", 0, 10);
        assert_eq!(mixed_children.len(), 1);
        assert_eq!(mixed_children[0].name, "压缩包测试.7z");

        // Shift-JIS live switch.
        let sjis_entries = vec![make_entry(
            0,
            &format!("docs/{garbled_sjis}"),
            false,
            10,
            8,
            None,
            None,
        )];
        let sjis_tree =
            VirtualTree::from_entries_with_codepage(&sjis_entries, CodepageId::ShiftJis);
        let docs = sjis_tree.list_dir_page("docs", 0, 10);
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].name, "テスト.txt");
    }
}
