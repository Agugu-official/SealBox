use serde::{Deserialize, Serialize};

/// Presentation-ready row model shared between Slint (desktop) and Kotlin (Android via UniFFI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirItemView {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub packed_bytes: u64,
    pub is_encrypted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskProgressView {
    pub active: bool,
    pub title: String,
    pub detail: String,
    pub progress_ratio: f32,
}
