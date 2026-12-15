use serde::{Deserialize, Serialize};

use crate::tree::TreeNode;

/// Presentation-ready row model shared between Slint (desktop) and Kotlin (Android via UniFFI).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirItemView {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub packed_bytes: u64,
    pub is_encrypted: bool,
    #[serde(default)]
    pub modified_unix_secs: Option<i64>,
    #[serde(default)]
    pub crc32: Option<u32>,
    #[serde(default)]
    pub entry_index: Option<u32>,
}

impl DirItemView {
    /// Converts a [`TreeNode`] from [`crate::tree::VirtualTree`] into a presentation-ready row.
    pub fn from_tree_node(node: &TreeNode) -> Self {
        Self {
            name: node.name.clone(),
            full_path: node.full_path.clone(),
            is_dir: node.is_dir,
            size_bytes: node.size,
            packed_bytes: node.packed_size,
            is_encrypted: node.is_encrypted,
            modified_unix_secs: node.modified_unix_secs,
            crc32: node.crc32,
            entry_index: node.entry_index,
        }
    }

    /// Creates a row with explicit metadata fields.
    #[allow(clippy::too_many_arguments)]
    pub fn with_metadata(
        name: impl Into<String>,
        full_path: impl Into<String>,
        is_dir: bool,
        size_bytes: u64,
        packed_bytes: u64,
        is_encrypted: bool,
        modified_unix_secs: Option<i64>,
        crc32: Option<u32>,
        entry_index: Option<u32>,
    ) -> Self {
        Self {
            name: name.into(),
            full_path: full_path.into(),
            is_dir,
            size_bytes,
            packed_bytes,
            is_encrypted,
            modified_unix_secs,
            crc32,
            entry_index,
        }
    }
}

impl From<&TreeNode> for DirItemView {
    fn from(node: &TreeNode) -> Self {
        Self::from_tree_node(node)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TaskProgressView {
    pub active: bool,
    pub title: String,
    pub detail: String,
    pub progress_ratio: f32,
}

impl TaskProgressView {
    /// Returns an inactive progress state.
    pub fn idle() -> Self {
        Self::default()
    }

    /// Returns an active progress state with `progress_ratio` clamped to `[0.0, 1.0]`.
    pub fn running(
        title: impl Into<String>,
        detail: impl Into<String>,
        progress_ratio: f32,
    ) -> Self {
        let clamped = if progress_ratio.is_finite() {
            progress_ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        Self {
            active: true,
            title: title.into(),
            detail: detail.into(),
            progress_ratio: clamped,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_item_view_converts_from_tree_node_and_deserializes_legacy_json() {
        let node = TreeNode {
            name: "report.pdf".into(),
            full_path: "docs/report.pdf".into(),
            is_dir: false,
            entry_index: Some(7),
            size: 4096,
            packed_size: 2048,
            is_encrypted: true,
            modified_unix_secs: Some(1_765_000_000),
            crc32: Some(0x1234_ABCD),
            is_symlink: false,
        };

        let view = DirItemView::from(&node);
        assert_eq!(view.name, "report.pdf");
        assert_eq!(view.full_path, "docs/report.pdf");
        assert!(!view.is_dir);
        assert_eq!(view.size_bytes, 4096);
        assert_eq!(view.packed_bytes, 2048);
        assert!(view.is_encrypted);
        assert_eq!(view.modified_unix_secs, Some(1_765_000_000));
        assert_eq!(view.crc32, Some(0x1234_ABCD));
        assert_eq!(view.entry_index, Some(7));

        let legacy_json = r#"{
            "name": "legacy.txt",
            "full_path": "legacy.txt",
            "is_dir": false,
            "size_bytes": 100,
            "packed_bytes": 50,
            "is_encrypted": false
        }"#;
        let parsed: DirItemView =
            serde_json::from_str(legacy_json).expect("legacy 6-field DirItemView JSON must parse");
        assert_eq!(parsed.name, "legacy.txt");
        assert_eq!(parsed.modified_unix_secs, None);
        assert_eq!(parsed.crc32, None);
        assert_eq!(parsed.entry_index, None);
    }

    #[test]
    fn task_progress_view_helpers_clamp_ratio_and_preserve_idle_default() {
        let idle = TaskProgressView::idle();
        assert!(!idle.active);
        assert_eq!(idle, TaskProgressView::default());

        let running = TaskProgressView::running("Extracting", "docs/a.txt", 1.5);
        assert!(running.active);
        assert_eq!(running.title, "Extracting");
        assert_eq!(running.detail, "docs/a.txt");
        assert_eq!(running.progress_ratio, 1.0);

        let nan_progress = TaskProgressView::running("Compressing", "b.bin", f32::NAN);
        assert_eq!(nan_progress.progress_ratio, 0.0);
    }
}
