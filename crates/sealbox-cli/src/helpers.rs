use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sealbox_core::{
    Result, SealBoxError,
    archive::{CompressionMethod, ConflictPolicy, parse_code_page},
    encoding::CodepageId,
    hash::HashAlgorithm,
    par2::Par2VolumeScheme,
    recovery::RuleTransform,
    security::sanitize_archive_path,
    sevenzip::SevenZipEngine,
    task::ShellDialect,
};

pub(crate) fn load_engine(explicit: Option<&Path>) -> Result<SevenZipEngine> {
    match explicit {
        Some(p) => SevenZipEngine::load(p),
        None => SevenZipEngine::load_auto(),
    }
}

pub(crate) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub(crate) fn parse_compression_method(raw: &str) -> CompressionMethod {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "default" => CompressionMethod::Default,
        "store" | "copy" => CompressionMethod::Store,
        "lzma2" => CompressionMethod::Lzma2,
        "flzma2" | "fast-lzma2" => CompressionMethod::FastLzma2,
        "deflate" => CompressionMethod::Deflate,
        "zstd" | "zst" => CompressionMethod::Zstd,
        "brotli" | "br" => CompressionMethod::Brotli,
        "lz4" => CompressionMethod::Lz4,
        "lz5" => CompressionMethod::Lz5,
        "lizard" => CompressionMethod::Lizard,
        other => CompressionMethod::Custom(other.to_string()),
    }
}

pub(crate) fn parse_codepage(raw: &str) -> Result<CodepageId> {
    CodepageId::from_name(raw).ok_or_else(|| {
        SealBoxError::UnsupportedFormat(format!(
            "unknown codepage '{raw}' (expected: auto, utf8, gbk, big5, shift-jis, euc-kr, cp866, win1251, win1252)"
        ))
    })
}

pub(crate) fn parse_optional_native_code_page(raw: Option<&str>) -> Result<Option<u32>> {
    let Some(spec) = raw else {
        return Ok(None);
    };
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") || trimmed == "0" {
        return Ok(None);
    }
    parse_code_page(trimmed).map(Some).ok_or_else(|| {
        SealBoxError::UnsupportedFormat(format!(
            "unknown code page '{spec}' (expected: auto, utf8, gbk, big5, shift-jis, euc-kr, or numeric Windows code page like 936/932)"
        ))
    })
}

pub(crate) fn parse_zip_encryption(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "aes256" | "aes-256" => Ok("AES256".to_string()),
        "zipcrypto" | "zip-crypto" | "legacy" => Ok("ZipCrypto".to_string()),
        _ => Err(SealBoxError::UnsupportedFormat(format!(
            "invalid --zip-encryption '{raw}' (expected: AES256 or ZipCrypto)"
        ))),
    }
}

pub(crate) fn parse_rename_spec(raw: &str) -> Result<(u32, String)> {
    let Some((idx_str, new_path_raw)) = raw.split_once('=') else {
        return Err(SealBoxError::UnsupportedFormat(format!(
            "invalid --rename '{raw}' (expected IDX=NEW_PATH)"
        )));
    };
    let idx = idx_str.trim().parse::<u32>().map_err(|_| {
        SealBoxError::UnsupportedFormat(format!(
            "invalid entry index '{}' in --rename '{raw}'",
            idx_str.trim()
        ))
    })?;
    let trimmed_path = new_path_raw.trim();
    let safe_path = sanitize_archive_path(trimmed_path)?;
    let normalized = safe_path.to_string_lossy().replace('\\', "/");
    Ok((idx, normalized))
}

pub(crate) fn parse_hash_algorithms(raw: &str) -> Result<Vec<HashAlgorithm>> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(HashAlgorithm::all().to_vec());
    }

    let mut algos = Vec::new();
    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if token.eq_ignore_ascii_case("all") {
            return Ok(HashAlgorithm::all().to_vec());
        }
        let algo = HashAlgorithm::from_name(token).ok_or_else(|| {
            SealBoxError::UnsupportedFormat(format!(
                "unknown hash algorithm '{token}' (expected: crc32, crc64, md5, sha1, sha256, sha512, blake2b256, blake2b512, blake3, all)"
            ))
        })?;
        if !algos.contains(&algo) {
            algos.push(algo);
        }
    }

    if algos.is_empty() {
        return Err(SealBoxError::UnsupportedFormat(
            "no hash algorithm specified".into(),
        ));
    }

    Ok(algos)
}

pub(crate) fn infer_hash_algo_from_manifest_path(path: &Path) -> HashAlgorithm {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return HashAlgorithm::Sha256;
    };
    match ext.to_ascii_lowercase().as_str() {
        "crc32" | "sfv" => HashAlgorithm::Crc32,
        "crc64" => HashAlgorithm::Crc64Ecma,
        "md5" | "md5sum" => HashAlgorithm::Md5,
        "sha1" | "sha1sum" => HashAlgorithm::Sha1,
        "sha256" | "sha256sum" => HashAlgorithm::Sha256,
        "sha512" | "sha512sum" => HashAlgorithm::Sha512,
        "b2b256" | "blake2b256" => HashAlgorithm::Blake2b256,
        "b2sum" | "blake2b" | "blake2b512" => HashAlgorithm::Blake2b512,
        "b3sum" | "blake3" | "b3" => HashAlgorithm::Blake3,
        _ => HashAlgorithm::Sha256,
    }
}

pub(crate) fn parse_par2_volume_scheme(raw: &str) -> Result<Par2VolumeScheme> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "" | "exponential" | "exp" => Ok(Par2VolumeScheme::ExponentialVolumes),
        "single" | "one" => Ok(Par2VolumeScheme::SingleVolume),
        _ => {
            if let Some(count_str) = trimmed.strip_prefix("uniform:") {
                let blocks = count_str.parse::<u32>().map_err(|_| {
                    SealBoxError::UnsupportedFormat(format!(
                        "invalid uniform volume block count '{count_str}' in '{raw}'"
                    ))
                })?;
                if blocks == 0 {
                    return Err(SealBoxError::UnsupportedFormat(
                        "uniform PAR2 blocks_per_volume must be >= 1".into(),
                    ));
                }
                Ok(Par2VolumeScheme::UniformVolumes {
                    blocks_per_volume: blocks,
                })
            } else {
                Err(SealBoxError::UnsupportedFormat(format!(
                    "unknown PAR2 volume scheme '{raw}' (expected: exponential, single, or uniform:<N>)"
                )))
            }
        }
    }
}

pub(crate) fn parse_recovery_rules(raw: Option<&str>) -> Result<Vec<RuleTransform>> {
    let Some(spec) = raw else {
        return Ok(vec![RuleTransform::AsIs]);
    };
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
        return Ok(vec![
            RuleTransform::AsIs,
            RuleTransform::Lowercase,
            RuleTransform::Uppercase,
            RuleTransform::Capitalize,
            RuleTransform::Reverse,
            RuleTransform::LeetSpeak,
        ]);
    }

    let mut rules = Vec::new();
    for part in trimmed.split(',') {
        let token = part.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        let rule = match token.as_str() {
            "asis" | "as-is" | "raw" | "identity" => RuleTransform::AsIs,
            "lower" | "lowercase" => RuleTransform::Lowercase,
            "upper" | "uppercase" => RuleTransform::Uppercase,
            "cap" | "capitalize" | "title" => RuleTransform::Capitalize,
            "rev" | "reverse" => RuleTransform::Reverse,
            "leet" | "leetspeak" | "l33t" => RuleTransform::LeetSpeak,
            other => {
                return Err(SealBoxError::UnsupportedFormat(format!(
                    "unknown recovery rule '{other}' (expected: all, asis, lower, upper, cap, rev, leet)"
                )));
            }
        };
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    }

    if rules.is_empty() {
        return Err(SealBoxError::UnsupportedFormat(
            "recovery --rules list cannot be empty".into(),
        ));
    }

    Ok(rules)
}

pub(crate) fn parse_shell_dialect(raw: &str) -> Result<ShellDialect> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "powershell" | "ps" | "ps1" | "pwsh" => Ok(ShellDialect::PowerShell),
        "bash" | "sh" | "posix" | "posix-sh" | "zsh" => Ok(ShellDialect::PosixSh),
        _ => Err(SealBoxError::UnsupportedFormat(format!(
            "unknown shell dialect '{raw}' (expected: powershell or bash)"
        ))),
    }
}

#[cfg(windows)]
pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Allocates a non-colliding sibling path (`stem_1.ext`, `stem_2.ext`, ...) for
/// [`ConflictPolicy::AutoRename`], checking `symlink_metadata` so neither existing files nor
/// symlinks/reparse points are clobbered.
fn allocate_unique_rename_path(dst_path: &Path) -> Result<PathBuf> {
    let parent = dst_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dst_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| SealBoxError::UnsafePath(dst_path.display().to_string()))?;

    let (stem, ext_suffix) = match file_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, format!(".{e}")),
        _ => (file_name.as_str(), String::new()),
    };

    for idx in 1u64..=100_000 {
        let candidate = parent.join(format!("{stem}_{idx}{ext_suffix}"));
        match fs::symlink_metadata(&candidate) {
            Ok(_) => continue,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Err(err) => return Err(SealBoxError::Io(err)),
        }
    }

    Err(SealBoxError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "unable to allocate unique destination name for {}",
            dst_path.display()
        ),
    )))
}

#[cfg(test)]
pub(crate) fn move_dir_contents(src_dir: &Path, dst_dir: &Path) -> Result<()> {
    move_dir_contents_with_policy(src_dir, dst_dir, ConflictPolicy::Overwrite)
}

/// Moves all entries inside `src_dir` into `dst_dir`, merging subdirectories when needed.
///
/// Uses `fs::symlink_metadata` on both source and destination paths and rejects any symlink or
/// Windows reparse point with [`SealBoxError::UnsafePath`] so `--smart --strip-single-dir` can
/// never traverse pre-existing junctions or symlinks outside `output_dir`.
pub(crate) fn move_dir_contents_with_policy(
    src_dir: &Path,
    dst_dir: &Path,
    conflict_policy: ConflictPolicy,
) -> Result<()> {
    let src_dir_meta = fs::symlink_metadata(src_dir)?;
    if is_symlink_or_reparse(&src_dir_meta) || !src_dir_meta.is_dir() {
        return Err(SealBoxError::UnsafePath(src_dir.display().to_string()));
    }

    match fs::symlink_metadata(dst_dir) {
        Ok(dst_dir_meta) => {
            if is_symlink_or_reparse(&dst_dir_meta) || !dst_dir_meta.is_dir() {
                return Err(SealBoxError::UnsafePath(dst_dir.display().to_string()));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dst_dir)?;
        }
        Err(err) => return Err(SealBoxError::Io(err)),
    }

    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let src_path = entry.path();
        let src_meta = fs::symlink_metadata(&src_path)?;
        if is_symlink_or_reparse(&src_meta) {
            return Err(SealBoxError::UnsafePath(src_path.display().to_string()));
        }

        let dst_path = dst_dir.join(entry.file_name());
        match fs::symlink_metadata(&dst_path) {
            Ok(dst_meta) => {
                if is_symlink_or_reparse(&dst_meta) {
                    return Err(SealBoxError::UnsafePath(dst_path.display().to_string()));
                }
                if src_meta.is_dir() && dst_meta.is_dir() {
                    move_dir_contents_with_policy(&src_path, &dst_path, conflict_policy)?;
                    let _ = fs::remove_dir(&src_path);
                } else {
                    match conflict_policy {
                        ConflictPolicy::Overwrite | ConflictPolicy::Ask => {
                            if dst_meta.is_dir() {
                                fs::remove_dir_all(&dst_path)?;
                            } else {
                                fs::remove_file(&dst_path)?;
                            }
                            fs::rename(&src_path, &dst_path)?;
                        }
                        ConflictPolicy::Skip => {}
                        ConflictPolicy::AutoRename => {
                            let renamed_dst = allocate_unique_rename_path(&dst_path)?;
                            fs::rename(&src_path, &renamed_dst)?;
                        }
                        ConflictPolicy::OverwriteOlder => {
                            let should_overwrite = match (src_meta.modified(), dst_meta.modified()) {
                                (Ok(src_t), Ok(dst_t)) => src_t > dst_t,
                                _ => false,
                            };
                            if should_overwrite {
                                if dst_meta.is_dir() {
                                    fs::remove_dir_all(&dst_path)?;
                                } else {
                                    fs::remove_file(&dst_path)?;
                                }
                                fs::rename(&src_path, &dst_path)?;
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::rename(&src_path, &dst_path)?;
            }
            Err(err) => return Err(SealBoxError::Io(err)),
        }
    }
    Ok(())
}

pub(crate) fn measure_output_size(output: &Path, is_split: bool) -> (u64, usize) {
    if !is_split || output.exists() {
        let size = fs::metadata(output).map_or(0, |m| m.len());
        return (size, usize::from(output.exists()));
    }

    let mut total_bytes = 0u64;
    let mut volumes = 0usize;
    let base_os = output.as_os_str();
    for idx in 1u32..=9999 {
        let mut vol_os = base_os.to_os_string();
        vol_os.push(format!(".{idx:03}"));
        let vol_path = PathBuf::from(vol_os);
        match fs::metadata(&vol_path) {
            Ok(meta) => {
                total_bytes = total_bytes.saturating_add(meta.len());
                volumes += 1;
            }
            Err(_) => break,
        }
    }
    (total_bytes, volumes)
}

pub(crate) fn derive_manifest_rel_path(file: &Path, manifest_dir: &Path) -> String {
    if let Ok(stripped) = file.strip_prefix(manifest_dir) {
        let s = stripped.to_string_lossy().replace('\\', "/");
        if sanitize_archive_path(&s).is_ok() {
            return s;
        }
    }

    if let Some(s) = fs::canonicalize(file)
        .ok()
        .zip(fs::canonicalize(manifest_dir).ok())
        .and_then(|(canon_file, canon_dir)| {
            canon_file
                .strip_prefix(&canon_dir)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
        })
        .filter(|s| sanitize_archive_path(s).is_ok())
    {
        return s;
    }

    let raw = file.to_string_lossy().replace('\\', "/");
    if sanitize_archive_path(&raw).is_ok() {
        return raw;
    }

    file.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or(raw)
}

pub(crate) fn default_par2_index_path(first_input: &Path) -> PathBuf {
    let mut os = first_input.as_os_str().to_os_string();
    os.push(".par2");
    PathBuf::from(os)
}
