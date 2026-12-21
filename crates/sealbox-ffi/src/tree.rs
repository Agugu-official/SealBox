use std::sync::{Arc, RwLock};

use sealbox_core::{
    archive::ArchiveEntry,
    preview::list_image_entry_indices,
    tree::{SortColumn, SortOrder, VirtualTree},
};

use crate::types::{
    FfiArchiveEntry, FfiBreadcrumb, FfiCodepage, FfiDirItem, FfiDirSidebarEntry, FfiSortColumn,
    FfiSortOrder,
};

pub(crate) fn u64_to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

pub(crate) fn read_tree_dir_len(tree: &RwLock<VirtualTree>, dir_path: &str) -> u64 {
    let guard = tree.read().unwrap_or_else(|e| e.into_inner());
    guard.dir_len(dir_path) as u64
}

pub(crate) fn read_tree_dir_page(
    tree: &RwLock<VirtualTree>,
    dir_path: &str,
    offset: u64,
    limit: u64,
) -> Vec<FfiDirItem> {
    let guard = tree.read().unwrap_or_else(|e| e.into_inner());
    guard
        .list_dir_page(dir_path, u64_to_usize(offset), u64_to_usize(limit))
        .iter()
        .map(FfiDirItem::from)
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn read_tree_filtered_sorted_page(
    tree: &RwLock<VirtualTree>,
    dir_path: &str,
    query: &str,
    sort_col: FfiSortColumn,
    sort_order: FfiSortOrder,
    global_search: bool,
    offset: u64,
    limit: u64,
) -> Vec<FfiDirItem> {
    let guard = tree.read().unwrap_or_else(|e| e.into_inner());
    let matched = guard.list_dir_filtered_sorted(
        dir_path,
        query,
        sort_col.into(),
        sort_order.into(),
        global_search,
    );
    let start = u64_to_usize(offset);
    if start >= matched.len() {
        return Vec::new();
    }
    let end = start.saturating_add(u64_to_usize(limit)).min(matched.len());
    matched[start..end]
        .iter()
        .map(|node| FfiDirItem::from(*node))
        .collect()
}

pub(crate) fn read_tree_filtered_count(
    tree: &RwLock<VirtualTree>,
    dir_path: &str,
    query: &str,
    global_search: bool,
) -> u64 {
    let guard = tree.read().unwrap_or_else(|e| e.into_inner());
    guard
        .list_dir_filtered_sorted(dir_path, query, SortColumn::Name, SortOrder::Asc, global_search)
        .len() as u64
}

pub(crate) fn read_tree_sidebar(tree: &RwLock<VirtualTree>) -> Vec<FfiDirSidebarEntry> {
    let guard = tree.read().unwrap_or_else(|e| e.into_inner());
    guard
        .list_dir_sidebar()
        .into_iter()
        .map(FfiDirSidebarEntry::from)
        .collect()
}

pub(crate) fn build_breadcrumbs(dir_path: &str) -> Vec<FfiBreadcrumb> {
    VirtualTree::breadcrumbs(dir_path)
        .into_iter()
        .map(|(label, path)| FfiBreadcrumb { label, path })
        .collect()
}

pub(crate) fn rebuild_tree_with_codepage(
    tree: &RwLock<VirtualTree>,
    entries: &[ArchiveEntry],
    codepage: FfiCodepage,
) {
    let rebuilt = VirtualTree::from_entries_with_codepage(entries, codepage.into());
    let mut guard = tree.write().unwrap_or_else(|e| e.into_inner());
    *guard = rebuilt;
}

/// Standalone Rust-resident virtual directory tree for large archives (100k+ entries).
#[derive(Debug, uniffi::Object)]
pub struct FfiVirtualTree {
    entries: Vec<ArchiveEntry>,
    tree: RwLock<VirtualTree>,
}

impl FfiVirtualTree {
    pub(crate) fn from_core_entries(entries: Vec<ArchiveEntry>) -> Self {
        let tree = VirtualTree::from_entries(&entries);
        Self {
            entries,
            tree: RwLock::new(tree),
        }
    }
}

#[uniffi::export]
impl FfiVirtualTree {
    #[uniffi::constructor]
    pub fn from_entries(entries: Vec<FfiArchiveEntry>) -> Arc<Self> {
        let core_entries: Vec<ArchiveEntry> = entries.into_iter().map(Into::into).collect();
        Arc::new(Self::from_core_entries(core_entries))
    }

    pub fn total_entries(&self) -> u64 {
        let guard = self.tree.read().unwrap_or_else(|e| e.into_inner());
        guard.total_entries() as u64
    }

    pub fn dir_len(&self, dir_path: String) -> u64 {
        read_tree_dir_len(&self.tree, &dir_path)
    }

    pub fn list_dir_page(&self, dir_path: String, offset: u64, limit: u64) -> Vec<FfiDirItem> {
        read_tree_dir_page(&self.tree, &dir_path, offset, limit)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list_dir_filtered_sorted_page(
        &self,
        dir_path: String,
        query: String,
        sort_col: FfiSortColumn,
        sort_order: FfiSortOrder,
        global_search: bool,
        offset: u64,
        limit: u64,
    ) -> Vec<FfiDirItem> {
        read_tree_filtered_sorted_page(
            &self.tree,
            &dir_path,
            &query,
            sort_col,
            sort_order,
            global_search,
            offset,
            limit,
        )
    }

    pub fn list_dir_filtered_count(
        &self,
        dir_path: String,
        query: String,
        global_search: bool,
    ) -> u64 {
        read_tree_filtered_count(&self.tree, &dir_path, &query, global_search)
    }

    pub fn list_dir_sidebar(&self) -> Vec<FfiDirSidebarEntry> {
        read_tree_sidebar(&self.tree)
    }

    pub fn breadcrumbs(&self, dir_path: String) -> Vec<FfiBreadcrumb> {
        build_breadcrumbs(&dir_path)
    }

    pub fn image_entry_indices(&self) -> Vec<u32> {
        list_image_entry_indices(&self.entries)
    }

    pub fn set_codepage(&self, codepage: FfiCodepage) {
        rebuild_tree_with_codepage(&self.tree, &self.entries, codepage);
    }
}
