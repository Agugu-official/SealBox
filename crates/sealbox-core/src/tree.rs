use std::collections::BTreeMap;

use crate::archive::ArchiveEntry;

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

#[derive(Debug, Clone)]
pub struct TreeNode {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub entry_index: Option<u32>,
    pub size: u64,
    pub packed_size: u64,
    pub is_encrypted: bool,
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
                        },
                    );
                    if entry.is_dir {
                        dirs.entry(full_path.clone()).or_default();
                    }
                } else {
                    parent_map.entry((*part).to_string()).or_insert_with(|| TreeNode {
                        name: (*part).to_string(),
                        full_path: full_path.clone(),
                        is_dir: true,
                        entry_index: None,
                        size: 0,
                        packed_size: 0,
                        is_encrypted: false,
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
                // Directories first, then natural case-insensitive name order.
                list.sort_by(|a, b| {
                    b.is_dir
                        .cmp(&a.is_dir)
                        .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                });
                (dir, list)
            })
            .collect();

        Self {
            dirs: converted,
            total_entries: entries.len(),
        }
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
