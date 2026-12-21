package dev.sealbox.android.saf

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import dev.sealbox.android.ffi.ArchiveEngineGateway
import dev.sealbox.android.ffi.ArchiveSessionHandle
import uniffi.sealbox_ffi.FfiCancelToken
import uniffi.sealbox_ffi.FfiExtractOptions
import uniffi.sealbox_ffi.FfiPasswordVault
import uniffi.sealbox_ffi.FfiProgressListener
import java.io.IOException

/**
 * Pure-Kotlin sanitizer for untrusted SAF `OpenableColumns.DISPLAY_NAME` values before handing
 * them across JNI to `sb_archive_open_fd` / `SmartExtract` / UI notifications.
 */
object SafNameSanitizer {
    private const val MAX_NAME_LENGTH = 255

    private val WINDOWS_RESERVED_STEMS: Set<String> = setOf(
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    )

    private val BIDI_AND_INVISIBLE_CHARS: Set<Char> = setOf(
        '\u200E', '\u200F', // LRM / RLM
        '\u202A', '\u202B', '\u202C', '\u202D', '\u202E', // LRE..RLO spoofing controls
        '\u2066', '\u2067', '\u2068', '\u2069', // LRI..PDI isolates
        '\uFEFF', // BOM
    )

    /**
     * Extracts a single safe filename component from an untrusted provider display name.
     *
     * Guarantees:
     * - No path separators (`/` or `\`) or traversal segments (`.` / `..`).
     * - No NUL, ASCII control characters, or Unicode BiDi override spoofing characters.
     * - No Windows/cross-platform reserved device stems (`CON`, `NUL`, `COM1`, etc.).
     * - Never empty and capped to 255 code units while preserving file extension when possible.
     */
    fun sanitizeDisplayName(rawName: String?, fallback: String = "archive.bin"): String {
        if (rawName.isNullOrBlank()) return fallback

        // Take only the terminal path component if a hostile provider injects '/' or '\'.
        val lastSegment = rawName
            .replace('\\', '/')
            .split('/')
            .lastOrNull { it.isNotBlank() && it != "." && it != ".." }
            ?: return fallback

        val cleaned = buildString(lastSegment.length) {
            for (ch in lastSegment) {
                if (ch.code < 0x20 || ch.code == 0x7F) continue
                if (ch in BIDI_AND_INVISIBLE_CHARS) continue
                if (ch == ':' || ch == '*' || ch == '?' || ch == '"' || ch == '<' || ch == '>' || ch == '|') {
                    append('_')
                } else {
                    append(ch)
                }
            }
        }.trim().trimEnd('.')

        if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") {
            return fallback
        }

        // Prevent hidden-only names like "...7z" turning into leading-dot traversal tricks
        val withoutLeadingDots = cleaned.trimStart('.')
        if (withoutLeadingDots.isEmpty()) return fallback

        val stem = withoutLeadingDots.substringBefore('.')
        val safeBase = if (stem.uppercase() in WINDOWS_RESERVED_STEMS) {
            "_$withoutLeadingDots"
        } else {
            withoutLeadingDots
        }

        return truncatePreservingExtension(safeBase, MAX_NAME_LENGTH)
    }

    private fun truncatePreservingExtension(name: String, maxLen: Int): String {
        if (name.length <= maxLen) return name
        val dotIndex = name.lastIndexOf('.')
        if (dotIndex <= 0 || dotIndex >= name.length - 1) {
            return name.take(maxLen)
        }
        val ext = name.substring(dotIndex) // includes '.'
        if (ext.length >= maxLen) {
            return name.take(maxLen)
        }
        val stemBudget = maxLen - ext.length
        return name.substring(0, stemBudget) + ext
    }
}

/**
 * Zero-copy Android Storage Access Framework (SAF) file-descriptor bridge into `sealbox-ffi`.
 *
 * Lifecycle invariant (aligned with `engine/sealbox-engine-7z/src/sealbox_7z.cpp`):
 * - C++ `FileInStream::from_dup_fd` immediately duplicates the passed POSIX `fd` via
 *   `fcntl(raw_fd, F_DUPFD_CLOEXEC, 0)` and owns ONLY the duplicated descriptor.
 * - Therefore, Kotlin MUST pass `pfd.fd` (NEVER `pfd.detachFd()`) and ALWAYS close the
 *   `ParcelFileDescriptor` via `.use {}` right after the FFI call returns.
 * - This guarantees zero fd leaks, zero double-close, and safe session persistence after
 *   `openArchiveSession` returns.
 */
class SafFdBridge(
    private val contentResolver: ContentResolver,
) {
    fun resolveDisplayName(uri: Uri): String {
        val providerName = runCatching {
            contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { cursor ->
                val nameCol = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameCol >= 0 && cursor.moveToFirst()) {
                    cursor.getString(nameCol)
                } else {
                    null
                }
            }
        }.getOrNull()

        val rawCandidate = providerName?.takeIf { it.isNotBlank() } ?: uri.lastPathSegment
        return SafNameSanitizer.sanitizeDisplayName(rawCandidate)
    }

    /**
     * Opens a read-only SAF `ParcelFileDescriptor`, exposes its borrowed POSIX `fd` and sanitized
     * display name to [block], and guarantees deterministic close on return or exception.
     */
    fun <T> withReadOnlyFd(uri: Uri, block: (fd: Int, displayName: String) -> T): T {
        val displayName = resolveDisplayName(uri)
        val pfd = contentResolver.openFileDescriptor(uri, "r")
            ?: throw IOException("Unable to open read-only SAF descriptor for URI")

        return pfd.use { descriptor ->
            val rawFd = descriptor.fd
            if (rawFd < 0) {
                throw IOException("SAF returned invalid negative file descriptor: $rawFd")
            }
            block(rawFd, displayName)
        }
    }

    fun openArchiveSession(
        engine: ArchiveEngineGateway,
        uri: Uri,
        password: String? = null,
    ): ArchiveSessionHandle = withReadOnlyFd(uri) { fd, displayName ->
        engine.openFd(fd, displayName, password)
    }

    fun openArchiveSessionWithVault(
        engine: ArchiveEngineGateway,
        uri: Uri,
        vault: FfiPasswordVault,
        recordId: Long,
    ): ArchiveSessionHandle = withReadOnlyFd(uri) { fd, displayName ->
        engine.openFdWithVaultRecord(fd, displayName, vault, recordId)
    }

    fun extractArchive(
        engine: ArchiveEngineGateway,
        uri: Uri,
        password: String?,
        options: FfiExtractOptions,
        cancelToken: FfiCancelToken,
        listener: FfiProgressListener?,
    ) {
        withReadOnlyFd(uri) { fd, displayName ->
            engine.extractFd(fd, displayName, password, options, cancelToken, listener)
        }
    }

    fun extractArchiveWithVault(
        engine: ArchiveEngineGateway,
        uri: Uri,
        vault: FfiPasswordVault,
        recordId: Long,
        options: FfiExtractOptions,
        cancelToken: FfiCancelToken,
        listener: FfiProgressListener?,
    ) {
        withReadOnlyFd(uri) { fd, displayName ->
            engine.extractFdWithVaultRecord(fd, displayName, vault, recordId, options, cancelToken, listener)
        }
    }

    fun testArchive(
        engine: ArchiveEngineGateway,
        uri: Uri,
        password: String?,
        threads: UInt = 0u,
        cancelToken: FfiCancelToken,
        listener: FfiProgressListener?,
    ) {
        withReadOnlyFd(uri) { fd, displayName ->
            engine.testArchiveFd(fd, displayName, password, threads, cancelToken, listener)
        }
    }
}
