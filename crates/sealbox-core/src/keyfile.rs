//! 2FA Keyfile Deterministic Encryption (PeaZip-inspired, zero vendor lock-in).
//!
//! Combines an optional user passphrase with an arbitrary local keyfile (random `.key` file,
//! photo, document, ISO, etc.) via streaming SHA-256 + RFC 5869 HKDF-SHA256 to derive a
//! deterministic 256-bit password encoded as 64 lowercase ASCII hexadecimal characters.
//!
//! # Specification (`sealbox-2fa-hkdf-sha256-v1`)
//!
//! Because the derivation uses only standard primitives, any archive encrypted with a
//! SealBox 2FA keyfile can be independently unlocked without SealBox:
//!
//! 1. `kf_hash = SHA-256(keyfile)` (streamed in 64 KiB chunks; empty files & directories rejected;
//!    **secret material** — immediately zeroized after HKDF-Extract and never exposed).
//! 2. `ikm = user_password_utf8_bytes` (or empty bytes `b""` in keyfile-only mode).
//! 3. `okm = HKDF-SHA256(salt = kf_hash, ikm = ikm, info = b"sealbox-2fa-keyfile-v1", len = 32)`.
//! 4. `derived_password = lowercase_hex(okm)` (64 ASCII hex chars = 256 bits of entropy).
//! 5. `keyfile_fingerprint = lowercase_hex(SHA-256(b"sealbox-keyfile-fingerprint-v1\0" || kf_hash))`
//!    (one-way domain-separated public identifier safe for UI/CLI display and `Debug` output).
//!
//! Using 64 lowercase ASCII hex characters guarantees zero encoding ambiguity across
//! Windows, macOS, Linux, and Android, and works directly with standard 7z AES-256 and
//! ZIP AES-256 implementations (including upstream 7-Zip).

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;

use argon2::password_hash::rand_core::{OsRng, RngCore};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::{Result, SealBoxError, password::SecretPassword};

/// Versioned identifier for the SealBox 2FA keyfile derivation scheme.
pub const KEYFILE_SCHEME_V1: &str = "sealbox-2fa-hkdf-sha256-v1";

/// RFC 5869 HKDF-Expand domain separation context string.
pub const KEYFILE_HKDF_INFO_V1: &[u8] = b"sealbox-2fa-keyfile-v1";

/// Domain separation prefix used to derive a non-secret public keyfile fingerprint from
/// `kf_hash = SHA-256(keyfile)`:
/// `fingerprint = lowercase_hex(SHA-256(KEYFILE_FINGERPRINT_DOMAIN_V1 || kf_hash))`.
///
/// Because raw `kf_hash` is the sole secret input contributed by the keyfile to HKDF, it MUST
/// NEVER be stored unzeroized, printed in `Debug`, or emitted as a public fingerprint.
pub const KEYFILE_FINGERPRINT_DOMAIN_V1: &[u8] = b"sealbox-keyfile-fingerprint-v1\0";

/// Streaming I/O chunk size (64 KiB) used when hashing or generating keyfiles.
pub const KEYFILE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Minimum allowed size (in bytes) when generating a new random keyfile (256 bits of entropy).
pub const MIN_KEYFILE_BYTES: usize = 32;

/// Maximum allowed size (in bytes) when generating a new random keyfile (16 MiB).
pub const MAX_KEYFILE_BYTES: usize = 16 * 1024 * 1024;

/// Recommended default size (in bytes) when generating a new random keyfile.
pub const DEFAULT_KEYFILE_BYTES: usize = 256;

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o0100000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        // Covers x86, x86_64, riscv32, riscv64, s390x, loongarch64, mips/mips64, sparc/sparc64.
        0o0400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0
    }
}

#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Result of deterministic 2FA keyfile password derivation.
///
/// The derived password is stored inside [`SecretPassword`] (`ZeroizeOnDrop`) and is
/// strictly redacted in [`fmt::Debug`] output. The raw keyfile digest (`SHA-256(keyfile)`)
/// is never retained; only a one-way domain-separated public fingerprint is stored.
#[derive(Clone)]
pub struct KeyfileDerivation {
    /// Derived 64-character lowercase hex password (256 bits of entropy), zeroized on drop.
    pub derived_password: SecretPassword,
    /// Non-secret 64-character lowercase hex public fingerprint of the keyfile,
    /// derived via `SHA-256(KEYFILE_FINGERPRINT_DOMAIN_V1 || SHA-256(keyfile))`.
    pub keyfile_fingerprint: String,
    /// Versioned derivation scheme identifier (`"sealbox-2fa-hkdf-sha256-v1"`).
    pub scheme: &'static str,
}

impl KeyfileDerivation {
    /// Returns the derived 256-bit hex password wrapped in [`SecretPassword`].
    pub fn derived_password(&self) -> &SecretPassword {
        &self.derived_password
    }

    /// Returns the 64-character lowercase hex one-way public fingerprint of the keyfile.
    pub fn keyfile_fingerprint(&self) -> &str {
        &self.keyfile_fingerprint
    }

    /// Returns the versioned derivation scheme identifier.
    pub fn scheme(&self) -> &'static str {
        self.scheme
    }
}

impl fmt::Debug for KeyfileDerivation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyfileDerivation")
            .field("derived_password", &"[REDACTED]")
            .field("keyfile_fingerprint", &self.keyfile_fingerprint)
            .field("scheme", &self.scheme)
            .finish()
    }
}

/// Computes the raw SHA-256 digest of a keyfile by streaming it in 64 KiB chunks.
///
/// # Security
///
/// The returned 32-byte digest is **secret key derivation material** (used directly as the
/// HKDF-SHA256 salt in [`derive_2fa_password`]). Callers MUST zeroize it after use and MUST
/// NEVER log, display, persist unencrypted, or treat it as a public fingerprint. Use
/// [`fingerprint_keyfile`] when a non-secret public identifier is needed.
///
/// Works on arbitrarily large keyfiles (e.g. photos, media, ISOs) with constant memory
/// usage (~64 KiB). Rejects empty paths, non-regular files (directories, FIFOs, devices, sockets),
/// and empty (0-byte) files.
pub fn hash_keyfile_streaming(path: &Path) -> Result<[u8; 32]> {
    if path.as_os_str().is_empty() {
        return Err(SealBoxError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            "keyfile path must not be empty",
        )));
    }

    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(SealBoxError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            format!("keyfile path is not a regular file: {}", path.display()),
        )));
    }

    let mut file = crate::security::open_regular_file_read_nonblock(path)?;

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; KEYFILE_STREAM_CHUNK_BYTES];
    let mut total_bytes: u64 = 0;

    let read_result: io::Result<()> = (|| {
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    total_bytes = total_bytes.saturating_add(n as u64);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    })();

    buf.zeroize();
    read_result?;

    if total_bytes == 0 {
        return Err(SealBoxError::Io(io::Error::new(
            ErrorKind::InvalidData,
            format!("keyfile is empty (0 bytes): {}", path.display()),
        )));
    }

    let mut digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    Ok(out)
}

/// Derives a one-way, domain-separated public keyfile fingerprint from `kf_hash`:
/// `lowercase_hex(SHA-256(KEYFILE_FINGERPRINT_DOMAIN_V1 || kf_hash))`.
///
/// Because this applies a second preimage-resistant SHA-256 compression with a distinct domain
/// prefix, observing the fingerprint reveals nothing about `kf_hash` or any derived password.
fn derive_public_fingerprint(kf_hash: &[u8; 32]) -> String {
    let mut fp_hasher = Sha256::new();
    fp_hasher.update(KEYFILE_FINGERPRINT_DOMAIN_V1);
    fp_hasher.update(kf_hash);
    let fp_digest = fp_hasher.finalize();
    encode_hex_lower(&fp_digest)
}

/// Computes the non-secret one-way public fingerprint for an existing keyfile by streaming it
/// in 64 KiB chunks and immediately zeroizing the intermediate keyfile digest.
pub fn fingerprint_keyfile(path: &Path) -> Result<String> {
    let mut kf_hash = hash_keyfile_streaming(path)?;
    let fingerprint = derive_public_fingerprint(&kf_hash);
    kf_hash.zeroize();
    Ok(fingerprint)
}

/// Deterministically derives a 256-bit archive password from an optional user password and a keyfile.
///
/// - When `user_password` is `Some(pw)`, performs true 2FA derivation (`something you know` +
///   `something you have`).
/// - When `user_password` is `None`, performs keyfile-only derivation using empty IKM (`b""`)
///   keyed by the 256-bit SHA-256 salt of the keyfile.
///
/// All intermediate cryptographic buffers (including `kf_hash`) are explicitly zeroized via
/// [`Zeroize`], and only a one-way domain-separated public fingerprint is retained.
pub fn derive_2fa_password(
    user_password: Option<&SecretPassword>,
    keyfile_path: &Path,
) -> Result<KeyfileDerivation> {
    let mut kf_hash = hash_keyfile_streaming(keyfile_path)?;
    let keyfile_fingerprint = derive_public_fingerprint(&kf_hash);

    let ikm: &[u8] = match user_password {
        Some(pw) => pw.expose().as_bytes(),
        None => b"",
    };

    let hk = Hkdf::<Sha256>::new(Some(&kf_hash[..]), ikm);
    kf_hash.zeroize();

    let mut okm = [0u8; 32];
    if hk.expand(KEYFILE_HKDF_INFO_V1, &mut okm).is_err() {
        okm.zeroize();
        return Err(SealBoxError::Vault(
            "HKDF-SHA256 key expansion failed".to_string(),
        ));
    }

    let derived_hex = encode_hex_lower(&okm);
    okm.zeroize();

    Ok(KeyfileDerivation {
        derived_password: SecretPassword::new(derived_hex),
        keyfile_fingerprint,
        scheme: KEYFILE_SCHEME_V1,
    })
}

/// Generates a new cryptographically random keyfile at `dest_path` using the OS CSPRNG.
///
/// - Enforces `MIN_KEYFILE_BYTES (32) <= size_bytes <= MAX_KEYFILE_BYTES (16 MiB)`
///   (recommended: 64–4096 bytes).
/// - Uses [`OpenOptions::create_new`] (`create_new(true)`) with non-following OS flags
///   (`O_NOFOLLOW` on Unix, `FILE_FLAG_OPEN_REPARSE_POINT` on Windows) to atomically refuse
///   overwriting existing files or following symlinks/reparse points.
/// - On Unix platforms, creates the keyfile with restrictive `0o600` permissions.
/// - Streams generation in <= 64 KiB chunks, zeroizes temporary buffers and the raw keyfile digest,
///   flushes & syncs to disk, and returns the 64-character lowercase hex one-way public fingerprint
///   (`SHA-256(KEYFILE_FINGERPRINT_DOMAIN_V1 || SHA-256(keyfile))`) of the generated keyfile.
pub fn generate_keyfile(dest_path: &Path, size_bytes: usize) -> Result<String> {
    if dest_path.as_os_str().is_empty() {
        return Err(SealBoxError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            "keyfile destination path must not be empty",
        )));
    }

    if size_bytes < MIN_KEYFILE_BYTES {
        return Err(SealBoxError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "keyfile size ({size_bytes} bytes) is below minimum ({MIN_KEYFILE_BYTES} bytes)"
            ),
        )));
    }

    if size_bytes > MAX_KEYFILE_BYTES {
        return Err(SealBoxError::LimitExceeded(format!(
            "keyfile size ({size_bytes} bytes) exceeds maximum ({MAX_KEYFILE_BYTES} bytes)"
        )));
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(unix_o_nofollow());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts.open(dest_path)?;

    let fd_meta = file.metadata()?;
    if crate::security::is_symlink_or_reparse(&fd_meta) || !fd_meta.is_file() {
        return Err(SealBoxError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to write keyfile to non-regular or symlink path: {}",
                dest_path.display()
            ),
        )));
    }

    let mut buf = vec![0u8; size_bytes.min(KEYFILE_STREAM_CHUNK_BYTES)];
    let mut hasher = Sha256::new();
    let mut rng = OsRng;
    let mut remaining = size_bytes;

    let write_result: io::Result<()> = (|| {
        while remaining > 0 {
            let to_write = remaining.min(buf.len());
            rng.fill_bytes(&mut buf[..to_write]);
            let chunk = &buf[..to_write];
            hasher.update(chunk);
            file.write_all(chunk)?;
            remaining -= to_write;
        }
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();

    buf.zeroize();

    if let Err(err) = write_result {
        drop(file);
        let _ = fs::remove_file(dest_path);
        return Err(SealBoxError::Io(err));
    }

    let mut digest = hasher.finalize();
    let mut kf_hash = [0u8; 32];
    kf_hash.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    let fingerprint = derive_public_fingerprint(&kf_hash);
    kf_hash.zeroize();
    Ok(fingerprint)
}

/// Encodes `bytes` into an exact-capacity lowercase ASCII hex string without reallocation.
fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX_LOWER[(byte >> 4) as usize] as char);
        out.push(HEX_LOWER[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use hmac::{Hmac, Mac};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestSandbox {
        path: PathBuf,
    }

    impl TestSandbox {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "sealbox-keyfile-test-{}-{label}-{nanos:x}-{seq:x}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create keyfile test sandbox");
            Self { path: dir }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn is_64_lower_hex(s: &str) -> bool {
        s.len() == 64
            && s.bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn decode_hex_32(hex: &str) -> [u8; 32] {
        assert!(is_64_lower_hex(hex), "expected 64-char lowercase hex");
        let bytes = hex.as_bytes();
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(bytes[i * 2]);
            let lo = hex_nibble(bytes[i * 2 + 1]);
            *slot = (hi << 4) | lo;
        }
        out
    }

    fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => panic!("invalid lowercase hex nibble"),
        }
    }

    fn hamming_bits(a: &[u8; 32], b: &[u8; 32]) -> u32 {
        a.iter()
            .zip(b.iter())
            .map(|(x, y)| (x ^ y).count_ones())
            .sum()
    }

    fn manual_rfc5869_hkdf_sha256_hex(salt: &[u8; 32], ikm: &[u8], info: &[u8]) -> String {
        type HmacSha256 = Hmac<Sha256>;

        let mut extract =
            HmacSha256::new_from_slice(salt).expect("HMAC-SHA256 accepts 32-byte salt");
        extract.update(ikm);
        let prk = extract.finalize().into_bytes();

        let mut expand =
            HmacSha256::new_from_slice(&prk).expect("HMAC-SHA256 accepts 32-byte PRK");
        expand.update(info);
        expand.update(&[1u8]);
        let okm = expand.finalize().into_bytes();

        encode_hex_lower(&okm)
    }

    #[test]
    fn hash_keyfile_streaming_matches_known_sha256_and_multichunk() {
        let sandbox = TestSandbox::new("hash");

        // Standard NIST SHA-256 test vector for "abc"
        let small = sandbox.path().join("abc.key");
        fs::write(&small, b"abc").unwrap();
        let digest = hash_keyfile_streaming(&small).unwrap();
        assert_eq!(
            encode_hex_lower(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // Multi-chunk file (> 3 * 64 KiB) to exercise streaming loop boundaries
        let large_len = KEYFILE_STREAM_CHUNK_BYTES * 3 + 137;
        let large_data: Vec<u8> = (0..large_len).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
        let large_path = sandbox.path().join("photo_like.bin");
        fs::write(&large_path, &large_data).unwrap();

        let streamed = hash_keyfile_streaming(&large_path).unwrap();
        let expected = Sha256::digest(&large_data);
        assert_eq!(streamed.as_slice(), expected.as_slice());
    }

    #[test]
    fn hash_keyfile_streaming_rejects_empty_file_directory_and_missing_path() {
        let sandbox = TestSandbox::new("invalid_inputs");

        // Empty (0-byte) keyfile
        let empty = sandbox.path().join("empty.key");
        fs::write(&empty, b"").unwrap();
        let err = hash_keyfile_streaming(&empty).unwrap_err();
        match err {
            SealBoxError::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::InvalidData),
            other => panic!("expected Io(InvalidData) for empty keyfile, got: {other:?}"),
        }

        // Directory path
        let dir = sandbox.path().join("subdir");
        fs::create_dir(&dir).unwrap();
        let err = hash_keyfile_streaming(&dir).unwrap_err();
        match err {
            SealBoxError::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::InvalidInput),
            other => panic!("expected Io(InvalidInput) for directory, got: {other:?}"),
        }

        // Empty path
        let err = hash_keyfile_streaming(Path::new("")).unwrap_err();
        match err {
            SealBoxError::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::InvalidInput),
            other => panic!("expected Io(InvalidInput) for empty path, got: {other:?}"),
        }

        // Missing file
        let missing = sandbox.path().join("does_not_exist.key");
        let err = hash_keyfile_streaming(&missing).unwrap_err();
        match err {
            SealBoxError::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::NotFound),
            other => panic!("expected Io(NotFound) for missing file, got: {other:?}"),
        }
    }

    #[test]
    fn derive_2fa_password_is_deterministic_and_matches_rfc5869_spec() {
        let sandbox = TestSandbox::new("determinism");
        let kf_path = sandbox.path().join("master.key");
        let kf_bytes: Vec<u8> = (0u8..128).collect();
        fs::write(&kf_path, &kf_bytes).unwrap();

        let pw = SecretPassword::new("S3alB0x!2FA-Test");
        let d1 = derive_2fa_password(Some(&pw), &kf_path).unwrap();
        let d2 = derive_2fa_password(Some(&pw), &kf_path).unwrap();

        assert_eq!(d1.scheme, KEYFILE_SCHEME_V1);
        assert_eq!(d1.scheme(), "sealbox-2fa-hkdf-sha256-v1");
        assert!(is_64_lower_hex(d1.keyfile_fingerprint()));
        assert!(is_64_lower_hex(d1.derived_password().expose()));
        assert_eq!(d1.keyfile_fingerprint(), d2.keyfile_fingerprint());
        assert!(
            d1.derived_password().expose() == d2.derived_password().expose(),
            "2FA derivation must be strictly deterministic"
        );

        // Independently verify RFC 5869 HKDF-SHA256 output (zero vendor lock-in proof)
        let kf_hash = hash_keyfile_streaming(&kf_path).unwrap();
        let expected_2fa =
            manual_rfc5869_hkdf_sha256_hex(&kf_hash, pw.expose().as_bytes(), KEYFILE_HKDF_INFO_V1);
        assert!(
            d1.derived_password().expose() == expected_2fa,
            "derived password must match standard RFC 5869 HKDF-SHA256"
        );

        // Verify keyfile-only mode matches RFC 5869 with empty IKM
        let d_kf_only = derive_2fa_password(None, &kf_path).unwrap();
        let expected_kf_only =
            manual_rfc5869_hkdf_sha256_hex(&kf_hash, b"", KEYFILE_HKDF_INFO_V1);
        assert!(
            d_kf_only.derived_password().expose() == expected_kf_only,
            "keyfile-only derivation must match standard RFC 5869 HKDF-SHA256"
        );
    }

    #[test]
    fn one_bit_password_change_alters_output_completely() {
        let sandbox = TestSandbox::new("pw_avalanche");
        let kf_path = sandbox.path().join("fixed.key");
        let kf_bytes: Vec<u8> = (0u8..96).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect();
        fs::write(&kf_path, &kf_bytes).unwrap();

        // '!' (0x21 = 0b0010_0001) vs ' ' (0x20 = 0b0010_0000): differs by exactly 1 bit
        let pw_a = SecretPassword::new("CorrectHorseBatteryStaple!");
        let pw_b = SecretPassword::new("CorrectHorseBatteryStaple ");
        assert_eq!(
            (pw_a.expose().as_bytes().last().unwrap() ^ pw_b.expose().as_bytes().last().unwrap())
                .count_ones(),
            1
        );

        let deriv_a = derive_2fa_password(Some(&pw_a), &kf_path).unwrap();
        let deriv_b = derive_2fa_password(Some(&pw_b), &kf_path).unwrap();

        assert_eq!(deriv_a.keyfile_fingerprint(), deriv_b.keyfile_fingerprint());
        assert!(
            deriv_a.derived_password().expose() != deriv_b.derived_password().expose(),
            "1-bit password change must produce a distinct derived password"
        );

        let bytes_a = decode_hex_32(deriv_a.derived_password().expose());
        let bytes_b = decode_hex_32(deriv_b.derived_password().expose());
        let dist = hamming_bits(&bytes_a, &bytes_b);
        assert!(
            (80..=176).contains(&dist),
            "expected strong cryptographic avalanche across 256 bits, got {dist} differing bits"
        );
    }

    #[test]
    fn one_bit_keyfile_change_alters_output_completely() {
        let sandbox = TestSandbox::new("kf_avalanche");
        let kf_a_path = sandbox.path().join("kf_a.bin");
        let kf_b_path = sandbox.path().join("kf_b.bin");

        let bytes_a: Vec<u8> = (0u8..128).collect();
        let mut bytes_b = bytes_a.clone();
        bytes_b[64] ^= 0x01; // flip exactly 1 bit

        fs::write(&kf_a_path, &bytes_a).unwrap();
        fs::write(&kf_b_path, &bytes_b).unwrap();

        // 2FA mode (password + keyfile)
        let pw = SecretPassword::new("SharedPassphrase#2026");
        let d_2fa_a = derive_2fa_password(Some(&pw), &kf_a_path).unwrap();
        let d_2fa_b = derive_2fa_password(Some(&pw), &kf_b_path).unwrap();

        assert_ne!(d_2fa_a.keyfile_fingerprint(), d_2fa_b.keyfile_fingerprint());
        let raw_2fa_a = decode_hex_32(d_2fa_a.derived_password().expose());
        let raw_2fa_b = decode_hex_32(d_2fa_b.derived_password().expose());
        let dist_2fa = hamming_bits(&raw_2fa_a, &raw_2fa_b);
        assert!(
            (80..=176).contains(&dist_2fa),
            "expected strong avalanche in 2FA mode, got {dist_2fa} differing bits"
        );

        // Keyfile-only mode (user_password = None)
        let d_only_a = derive_2fa_password(None, &kf_a_path).unwrap();
        let d_only_b = derive_2fa_password(None, &kf_b_path).unwrap();

        let raw_only_a = decode_hex_32(d_only_a.derived_password().expose());
        let raw_only_b = decode_hex_32(d_only_b.derived_password().expose());
        let dist_only = hamming_bits(&raw_only_a, &raw_only_b);
        assert!(
            (80..=176).contains(&dist_only),
            "expected strong avalanche in keyfile-only mode, got {dist_only} differing bits"
        );
    }

    #[test]
    fn keyfile_only_mode_works_and_differs_from_password_plus_keyfile() {
        let sandbox = TestSandbox::new("keyfile_only");
        let kf_path = sandbox.path().join("device.key");
        fs::write(&kf_path, b"arbitrary-binary-keyfile-payload-0123456789").unwrap();

        let only = derive_2fa_password(None, &kf_path).unwrap();
        let empty_pw = SecretPassword::new("");
        let with_empty = derive_2fa_password(Some(&empty_pw), &kf_path).unwrap();
        let pw = SecretPassword::new("hunter2");
        let with_pw = derive_2fa_password(Some(&pw), &kf_path).unwrap();

        assert!(is_64_lower_hex(only.derived_password().expose()));
        assert!(is_64_lower_hex(with_pw.derived_password().expose()));
        assert_eq!(only.keyfile_fingerprint(), with_pw.keyfile_fingerprint());
        assert!(
            only.derived_password().expose() == with_empty.derived_password().expose(),
            "None and empty password should map to the same keyfile-only derivation"
        );
        assert!(
            only.derived_password().expose() != with_pw.derived_password().expose(),
            "keyfile-only derivation must differ from password + keyfile derivation"
        );
        assert!(
            only.derived_password().expose() != only.keyfile_fingerprint(),
            "derived secret must never equal the public keyfile fingerprint"
        );
    }

    #[test]
    fn debug_never_leaks_derived_secret() {
        let sandbox = TestSandbox::new("debug_redact");
        let kf_path = sandbox.path().join("secret.key");
        fs::write(&kf_path, b"keyfile-material-for-debug-redaction-test").unwrap();

        let pw = SecretPassword::new("TopSecretUserPassword!99");
        let deriv = derive_2fa_password(Some(&pw), &kf_path).unwrap();
        let raw_kf_hash = hash_keyfile_streaming(&kf_path).unwrap();
        let raw_kf_hash_hex = encode_hex_lower(&raw_kf_hash);

        let compact_dbg = format!("{deriv:?}");
        let pretty_dbg = format!("{deriv:#?}");
        let secret_dbg = format!("{:?}", deriv.derived_password());

        assert_ne!(
            deriv.keyfile_fingerprint(),
            raw_kf_hash_hex,
            "public fingerprint must never equal raw SHA-256(keyfile)"
        );

        for rendered in [&compact_dbg, &pretty_dbg] {
            assert!(
                rendered.contains("[REDACTED]"),
                "Debug output must include [REDACTED]"
            );
            assert!(
                rendered.contains(deriv.keyfile_fingerprint()),
                "Debug output should preserve public domain-separated keyfile fingerprint"
            );
            assert!(
                rendered.contains(KEYFILE_SCHEME_V1),
                "Debug output should include scheme identifier"
            );
            assert!(
                !rendered.contains(deriv.derived_password().expose()),
                "Debug output must NEVER leak derived password"
            );
            assert!(
                !rendered.contains(&deriv.derived_password().expose()[..16]),
                "Debug output must NEVER leak derived password prefix"
            );
            assert!(
                !rendered.contains(&deriv.derived_password().expose()[48..]),
                "Debug output must NEVER leak derived password suffix"
            );
            assert!(
                !rendered.contains(&raw_kf_hash_hex),
                "Debug output must NEVER leak raw SHA-256(keyfile) secret salt"
            );
            assert!(
                !rendered.contains(&raw_kf_hash_hex[..16]),
                "Debug output must NEVER leak raw SHA-256(keyfile) prefix"
            );
            assert!(
                !rendered.contains(&raw_kf_hash_hex[48..]),
                "Debug output must NEVER leak raw SHA-256(keyfile) suffix"
            );
            assert!(
                !rendered.contains(pw.expose()),
                "Debug output must NEVER leak user password"
            );
        }

        assert!(secret_dbg.contains("[REDACTED]"));
        assert!(!secret_dbg.contains(deriv.derived_password().expose()));
    }

    #[test]
    fn public_fingerprint_is_domain_separated_and_cannot_derive_key() {
        let sandbox = TestSandbox::new("fp_domain_sep");
        let kf_path = sandbox.path().join("secret.key");
        fs::write(&kf_path, b"high-entropy-secret-keyfile-payload-for-domain-sep").unwrap();

        let raw_kf_hash = hash_keyfile_streaming(&kf_path).unwrap();
        let raw_kf_hash_hex = encode_hex_lower(&raw_kf_hash);

        let mut expected_hasher = Sha256::new();
        expected_hasher.update(KEYFILE_FINGERPRINT_DOMAIN_V1);
        expected_hasher.update(raw_kf_hash);
        let expected_fp = encode_hex_lower(&expected_hasher.finalize());

        let fp_direct = fingerprint_keyfile(&kf_path).unwrap();
        assert_eq!(fp_direct, expected_fp);
        assert_ne!(fp_direct, raw_kf_hash_hex);

        let deriv_only = derive_2fa_password(None, &kf_path).unwrap();
        assert_eq!(deriv_only.keyfile_fingerprint(), expected_fp);

        // An attacker holding only the public fingerprint cannot use it as HKDF salt to recover
        // the derived password in either keyfile-only or 2FA mode.
        let fp_bytes = decode_hex_32(deriv_only.keyfile_fingerprint());
        let attacker_only =
            manual_rfc5869_hkdf_sha256_hex(&fp_bytes, b"", KEYFILE_HKDF_INFO_V1);
        assert_ne!(attacker_only, deriv_only.derived_password().expose());

        let pw = SecretPassword::new("UserPassphrase!42");
        let deriv_2fa = derive_2fa_password(Some(&pw), &kf_path).unwrap();
        assert_eq!(deriv_2fa.keyfile_fingerprint(), expected_fp);
        let attacker_2fa = manual_rfc5869_hkdf_sha256_hex(
            &fp_bytes,
            pw.expose().as_bytes(),
            KEYFILE_HKDF_INFO_V1,
        );
        assert_ne!(attacker_2fa, deriv_2fa.derived_password().expose());
    }

    #[test]
    fn generate_keyfile_creates_random_files_with_matching_fingerprint_and_refuses_overwrite() {
        let sandbox = TestSandbox::new("generate");

        let kf1 = sandbox.path().join("generated_64.key");
        let fp1 = generate_keyfile(&kf1, 64).unwrap();
        assert!(is_64_lower_hex(&fp1));
        assert_eq!(fs::metadata(&kf1).unwrap().len(), 64);
        let raw_hash1 = hash_keyfile_streaming(&kf1).unwrap();
        assert_ne!(
            encode_hex_lower(&raw_hash1),
            fp1,
            "generate_keyfile must never emit raw SHA-256(keyfile)"
        );
        assert_eq!(derive_public_fingerprint(&raw_hash1), fp1);
        assert_eq!(fingerprint_keyfile(&kf1).unwrap(), fp1);

        let deriv1 = derive_2fa_password(None, &kf1).unwrap();
        assert_eq!(deriv1.keyfile_fingerprint(), fp1);

        // Multi-chunk generation (> 64 KiB)
        let kf_large = sandbox.path().join("generated_128k.key");
        let large_size = KEYFILE_STREAM_CHUNK_BYTES * 2 + 19;
        let fp_large = generate_keyfile(&kf_large, large_size).unwrap();
        assert!(is_64_lower_hex(&fp_large));
        assert_eq!(fs::metadata(&kf_large).unwrap().len(), large_size as u64);
        let raw_hash_large = hash_keyfile_streaming(&kf_large).unwrap();
        assert_ne!(encode_hex_lower(&raw_hash_large), fp_large);
        assert_eq!(derive_public_fingerprint(&raw_hash_large), fp_large);

        // Second independent keyfile must produce different random bytes & fingerprint
        let kf2 = sandbox.path().join("generated_64_b.key");
        let fp2 = generate_keyfile(&kf2, 64).unwrap();
        let raw1 = fs::read(&kf1).unwrap();
        let raw2 = fs::read(&kf2).unwrap();
        assert_ne!(raw1, vec![0u8; 64]);
        assert_ne!(raw1, raw2);
        assert_ne!(fp1, fp2);

        // Refuses to overwrite existing file and preserves original bytes
        let err = generate_keyfile(&kf1, 64).unwrap_err();
        match err {
            SealBoxError::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::AlreadyExists),
            other => panic!("expected Io(AlreadyExists) on overwrite, got: {other:?}"),
        }
        assert_eq!(fs::read(&kf1).unwrap(), raw1);
    }

    #[test]
    fn generate_keyfile_validates_size_bounds_and_path() {
        let sandbox = TestSandbox::new("generate_bounds");

        // Below minimum (< 32 bytes)
        let too_small_0 = sandbox.path().join("zero.key");
        assert!(generate_keyfile(&too_small_0, 0).is_err());
        assert!(!too_small_0.exists());

        let too_small_31 = sandbox.path().join("small31.key");
        assert!(generate_keyfile(&too_small_31, MIN_KEYFILE_BYTES - 1).is_err());
        assert!(!too_small_31.exists());

        // Exact minimum (32 bytes) succeeds
        let min_ok = sandbox.path().join("min32.key");
        let fp_min = generate_keyfile(&min_ok, MIN_KEYFILE_BYTES).unwrap();
        assert!(is_64_lower_hex(&fp_min));
        assert_eq!(fs::metadata(&min_ok).unwrap().len(), MIN_KEYFILE_BYTES as u64);

        // Above maximum (> 16 MiB)
        let too_large = sandbox.path().join("huge.key");
        let err = generate_keyfile(&too_large, MAX_KEYFILE_BYTES + 1).unwrap_err();
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));
        assert!(!too_large.exists());

        // Empty destination path
        assert!(generate_keyfile(Path::new(""), DEFAULT_KEYFILE_BYTES).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn hash_keyfile_streaming_rejects_non_regular_unix_socket() {
        // Keep path short so Unix domain socket paths stay well below macOS's 104-byte sun_path limit.
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("sb-kf-sock-{}-{seq}", std::process::id()));
        fs::create_dir_all(&dir).expect("create short socket test dir");
        let sock_path = dir.join("k.sock");
        let _listener =
            std::os::unix::net::UnixListener::bind(&sock_path).expect("bind unix socket");

        let err = hash_keyfile_streaming(&sock_path).unwrap_err();
        let _ = fs::remove_file(&sock_path);
        let _ = fs::remove_dir_all(&dir);

        match err {
            SealBoxError::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::InvalidInput),
            other => panic!("expected Io(InvalidInput) for unix socket, got: {other:?}"),
        }
    }

    #[test]
    fn generate_keyfile_rejects_symlinks_and_sets_restrictive_permissions() {
        let sandbox = TestSandbox::new("generate_symlink");

        let existing_target = sandbox.path().join("existing.bin");
        fs::write(&existing_target, b"original-contents").unwrap();
        let dangling_target = sandbox.path().join("dangling_target.key");

        let existing_link = sandbox.path().join("link_existing.key");
        let dangling_link = sandbox.path().join("link_dangling.key");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            std::os::unix::fs::symlink(&existing_target, &existing_link).unwrap();
            std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();

            assert!(generate_keyfile(&existing_link, 64).is_err());
            assert_eq!(fs::read(&existing_target).unwrap(), b"original-contents");

            assert!(generate_keyfile(&dangling_link, 64).is_err());
            assert!(
                !dangling_target.exists(),
                "generate_keyfile must never follow a dangling symlink to create its target"
            );

            let fresh = sandbox.path().join("mode600.key");
            generate_keyfile(&fresh, 64).unwrap();
            let mode = fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "generated keyfile must have 0o600 permissions");
        }

        #[cfg(windows)]
        {
            // File symlinks succeed on Windows when Developer Mode or SeCreateSymbolicLinkPrivilege is enabled.
            if std::os::windows::fs::symlink_file(&existing_target, &existing_link).is_ok() {
                assert!(generate_keyfile(&existing_link, 64).is_err());
                assert_eq!(fs::read(&existing_target).unwrap(), b"original-contents");
            }
            if std::os::windows::fs::symlink_file(&dangling_target, &dangling_link).is_ok() {
                assert!(generate_keyfile(&dangling_link, 64).is_err());
                assert!(
                    !dangling_target.exists(),
                    "generate_keyfile must never follow a dangling symlink to create its target"
                );
            }

            // Directory junctions work without admin privileges on Windows and exercise reparse-point rejection.
            let target_dir = sandbox.path().join("junc_target");
            fs::create_dir(&target_dir).unwrap();
            let junction = sandbox.path().join("keyfile_junction");
            let created_junction = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junction.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .output()
                .is_ok_and(|out| out.status.success());
            if created_junction {
                assert!(generate_keyfile(&junction, 64).is_err());
                let _ = fs::remove_dir(&junction);
            }
        }
    }
}
