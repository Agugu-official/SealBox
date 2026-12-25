use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sealbox_core::{sevenzip::SevenZipEngine, sfx::SfxFlavor};

pub(crate) fn workspace_native_dir() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let flavor = if cfg!(feature = "foss") { "win-x64-foss" } else { "win-x64" };
    manifest_dir.join("../../build/native").join(flavor)
}

pub(crate) fn workspace_native_dll() -> PathBuf {
    workspace_native_dir().join("7z.dll")
}

pub(crate) fn workspace_native_sfx_stub(flavor: SfxFlavor) -> PathBuf {
    workspace_native_dir().join(flavor.stub_filename())
}

pub(crate) fn load_native_engine() -> Option<SevenZipEngine> {
    let dll = workspace_native_dll();
    if !dll.is_file() {
        eprintln!(
            "Skipping E2E native test: run scripts/build-7z.ps1 first (missing {})",
            dll.display()
        );
        return None;
    }
    static LOG_ONCE: std::sync::Once = std::sync::Once::new();
    LOG_ONCE.call_once(|| eprintln!("Core E2E engine: {}", dll.display()));
    Some(SevenZipEngine::load(&dll).expect("failed to load native 7z.dll"))
}

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn make_temp_dir(prefix: &str) -> PathBuf {
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sealbox_e2e_{}_{}_{}_{}",
        prefix,
        std::process::id(),
        seq,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Deterministic splitmix64 PRNG producing high-entropy incompressible bytes.
pub(crate) fn generate_incompressible_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (len - out.len()).min(bytes.len());
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

pub(crate) fn snapshot_dir_tree(root: &Path) -> BTreeMap<PathBuf, u64> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, u64>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .collect::<std::io::Result<Vec<_>>>()
            .unwrap();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path.strip_prefix(base).unwrap().to_path_buf();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                out.insert(rel, 0);
                walk(base, &path, out);
            } else {
                out.insert(rel, meta.len());
            }
        }
    }

    let mut snap = BTreeMap::new();
    walk(root, root, &mut snap);
    snap
}

pub(crate) fn dir_total_file_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&p) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                total = total.saturating_add(dir_total_file_bytes(&p));
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

pub(crate) fn build_zip64_overflow_archive(sizes: &[(&str, u64)]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut cd = Vec::new();

    for &(name, uncomp_size) in sizes {
        let name_bytes = name.as_bytes();
        let lfh_offset = buf.len() as u32;

        // ZIP64 Extended Information Extra Field (Header ID 0x0001, data size 16: uncomp + comp)
        let mut extra = Vec::with_capacity(20);
        extra.extend_from_slice(&0x0001u16.to_le_bytes());
        extra.extend_from_slice(&16u16.to_le_bytes());
        extra.extend_from_slice(&uncomp_size.to_le_bytes());
        extra.extend_from_slice(&0u64.to_le_bytes());

        // Local File Header
        buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        buf.extend_from_slice(&45u16.to_le_bytes()); // version needed (4.5)
        buf.extend_from_slice(&0u16.to_le_bytes()); // flags
        buf.extend_from_slice(&0u16.to_le_bytes()); // method = Store
        buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
        buf.extend_from_slice(&0u16.to_le_bytes()); // mod date
        buf.extend_from_slice(&0u32.to_le_bytes()); // crc32
        buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comp size -> ZIP64
        buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // uncomp size -> ZIP64
        buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(&extra);

        // Central Directory Header
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&45u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&45u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&0u16.to_le_bytes()); // method = Store
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
        cd.extend_from_slice(&0u32.to_le_bytes()); // crc32
        cd.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comp size -> ZIP64
        cd.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // uncomp size -> ZIP64
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
        cd.extend_from_slice(&extra);
    }

    let cd_offset = buf.len() as u32;
    let cd_size = cd.len() as u32;
    buf.extend_from_slice(&cd);

    // End of Central Directory
    let count = sizes.len() as u16;
    buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_offset.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());

    buf
}

pub(crate) struct TarEntrySpec<'a> {
    pub(crate) name: &'a str,
    pub(crate) typeflag: u8,
    pub(crate) link_target: &'a str,
    pub(crate) data: &'a [u8],
}

pub(crate) fn build_multi_entry_tar(entries: &[TarEntrySpec<'_>]) -> Vec<u8> {
    let mut tar = Vec::new();
    for entry in entries {
        let mut header = [0u8; 512];
        header[..entry.name.len()].copy_from_slice(entry.name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_octal = format!("{:011o}\0", entry.data.len());
        header[124..136].copy_from_slice(size_octal.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = entry.typeflag;
        header[157..157 + entry.link_target.len()].copy_from_slice(entry.link_target.as_bytes());
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");

        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let chksum = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(chksum.as_bytes());

        tar.extend_from_slice(&header);
        if !entry.data.is_empty() {
            tar.extend_from_slice(entry.data);
            let rem = entry.data.len() % 512;
            if rem != 0 {
                tar.resize(tar.len() + (512 - rem), 0);
            }
        }
    }
    tar.extend_from_slice(&[0u8; 1024]);
    tar
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

/// Builds a valid Stored ZIP with the UTF-8 filename flag (bit 11 = 0x0800) set so arbitrary
/// adversarial entry names (spaces, colons, Bidi controls, C0 bytes, device names) are passed
/// verbatim to 7-Zip's ZipHandler.
pub(crate) fn build_synthetic_stored_zip_with_attrs(
    entries: &[(&str, &[u8], u16, u32)],
) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut cd = Vec::new();

    for &(name, data, version_made_by, external_attrs) in entries {
        let name_bytes = name.as_bytes();
        let lfh_offset = buf.len() as u32;
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let flags: u16 = 0x0800; // EFS UTF-8 filename encoding

        // Local File Header
        buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes()); // version needed (2.0)
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // method = Store
        buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
        buf.extend_from_slice(&0u16.to_le_bytes()); // mod date
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes()); // comp size
        buf.extend_from_slice(&size.to_le_bytes()); // uncomp size
        buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(data);

        // Central Directory Header
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&version_made_by.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // method = Store
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes()); // comp size
        cd.extend_from_slice(&size.to_le_bytes()); // uncomp size
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&external_attrs.to_le_bytes());
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = buf.len() as u32;
    let cd_size = cd.len() as u32;
    buf.extend_from_slice(&cd);

    // End of Central Directory
    let count = entries.len() as u16;
    buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_offset.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());

    buf
}

pub(crate) fn build_synthetic_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let with_attrs: Vec<(&str, &[u8], u16, u32)> = entries
        .iter()
        .map(|&(name, data)| (name, data, 20u16, 0u32))
        .collect();
    build_synthetic_stored_zip_with_attrs(&with_attrs)
}

#[cfg(windows)]
pub(crate) fn to_win32_verbatim_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") {
        return path.to_path_buf();
    }
    let normalized = raw.replace('/', "\\");
    if let Some(unc) = normalized.strip_prefix(r"\\") {
        PathBuf::from(format!(r"\\?\UNC\{unc}"))
    } else {
        PathBuf::from(format!(r"\\?\{normalized}"))
    }
}

#[cfg(windows)]
pub(crate) fn zone_identifier_ads_path(file: &Path) -> PathBuf {
    let mut os = file.as_os_str().to_os_string();
    os.push(":Zone.Identifier");
    PathBuf::from(os)
}

/// Builds a minimal valid Store-method ZIP archive with raw filename bytes and GP bit 11 = 0
/// (legacy non-UTF-8 code page mode).
pub(crate) fn build_raw_store_zip(filename_bytes: &[u8], payload: &[u8]) -> Vec<u8> {
    let crc = crc32fast::hash(payload);
    let name_len = u16::try_from(filename_bytes.len()).expect("filename len fits u16");
    let data_len = u32::try_from(payload.len()).expect("payload len fits u32");

    let mut out = Vec::new();

    // Local File Header (PK\x03\x04)
    out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // general purpose flags (bit 11 = 0)
    out.extend_from_slice(&0u16.to_le_bytes()); // compression method = Store
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date (2022-01-01)
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes()); // compressed size
    out.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(filename_bytes);
    out.extend_from_slice(payload);

    let cd_offset = u32::try_from(out.len()).expect("cd offset fits u32");

    // Central Directory File Header (PK\x01\x02)
    out.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // general purpose flags (bit 11 = 0)
    out.extend_from_slice(&0u16.to_le_bytes()); // compression method = Store
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal file attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external file attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(filename_bytes);

    let cd_size = u32::try_from(out.len()).expect("total len fits u32") - cd_offset;

    // End of Central Directory Record (PK\x05\x06)
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&1u16.to_le_bytes()); // entries on this disk
    out.extend_from_slice(&1u16.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    out
}
