package dev.sealbox.android.ffi

import android.content.Context
import uniffi.sealbox_ffi.FfiArchiveEngine
import uniffi.sealbox_ffi.FfiArchiveSession
import uniffi.sealbox_ffi.FfiArchiveSummary
import uniffi.sealbox_ffi.FfiBreadcrumb
import uniffi.sealbox_ffi.FfiCancelToken
import uniffi.sealbox_ffi.FfiCodepage
import uniffi.sealbox_ffi.FfiConflictPolicy
import uniffi.sealbox_ffi.FfiDecodedImage
import uniffi.sealbox_ffi.FfiDirItem
import uniffi.sealbox_ffi.FfiDirSidebarEntry
import uniffi.sealbox_ffi.FfiException
import uniffi.sealbox_ffi.FfiExtractOptions
import uniffi.sealbox_ffi.FfiPasswordRecord
import uniffi.sealbox_ffi.FfiPasswordVault
import uniffi.sealbox_ffi.FfiPreviewContent
import uniffi.sealbox_ffi.FfiPreviewLimits
import uniffi.sealbox_ffi.FfiProbeOutcome
import uniffi.sealbox_ffi.FfiProgressListener
import uniffi.sealbox_ffi.FfiSavedPasswordResult
import uniffi.sealbox_ffi.FfiSmartExtractPlan
import uniffi.sealbox_ffi.FfiSmartExtractPolicy
import uniffi.sealbox_ffi.FfiSortColumn
import uniffi.sealbox_ffi.FfiSortOrder
import uniffi.sealbox_ffi.defaultPreviewLimits
import uniffi.sealbox_ffi.defaultSmartExtractPolicy
import uniffi.sealbox_ffi.sealboxCoreVersion
import java.io.File

/**
 * Pure Kotlin domain interface mirroring [FfiArchiveSession] so heavy virtual-tree state remains
 * inside Rust while ViewModels stay JVM-unit-testable without loading native libraries.
 */
interface ArchiveSessionHandle : AutoCloseable {
    fun sourceLabel(): String
    fun formatName(): String
    fun summary(): FfiArchiveSummary
    fun comment(): String?
    fun totalEntries(): ULong
    fun dirLen(dirPath: String): ULong
    fun listDirPage(dirPath: String, offset: ULong, limit: ULong): List<FfiDirItem>
    fun listDirFilteredSortedPage(
        dirPath: String,
        query: String,
        sortCol: FfiSortColumn,
        sortOrder: FfiSortOrder,
        globalSearch: Boolean,
        offset: ULong,
        limit: ULong,
    ): List<FfiDirItem>

    fun listDirFilteredCount(dirPath: String, query: String, globalSearch: Boolean): ULong
    fun listDirSidebar(): List<FfiDirSidebarEntry>
    fun breadcrumbs(dirPath: String): List<FfiBreadcrumb>
    fun setCodepage(codepage: FfiCodepage)
    fun imageEntryIndices(): List<UInt>
    fun planSmartExtract(baseOutputDir: String, policy: FfiSmartExtractPolicy): FfiSmartExtractPlan
    fun extractEntryToMem(entryIndex: UInt, maxBytes: ULong, cancel: FfiCancelToken): ByteArray
    fun previewEntry(
        entryIndex: UInt,
        codepage: FfiCodepage,
        forceHex: Boolean,
        limits: FfiPreviewLimits,
        cancel: FfiCancelToken,
    ): FfiPreviewContent

    fun decodeThumbnail(
        entryIndex: UInt,
        maxWidth: UInt,
        maxHeight: UInt,
        limits: FfiPreviewLimits,
        cancel: FfiCancelToken,
    ): FfiDecodedImage
}

/**
 * Domain gateway over [FfiArchiveEngine] exposing path and POSIX-fd archive operations.
 */
interface ArchiveEngineGateway : AutoCloseable {
    fun formatCount(): UInt
    fun coreVersion(): String
    fun defaultLimits(): FfiPreviewLimits
    fun defaultExtractPolicy(): FfiSmartExtractPolicy

    fun openPath(archivePath: String, password: String?): ArchiveSessionHandle
    fun openFd(fd: Int, displayName: String, password: String?): ArchiveSessionHandle
    fun openPathWithVaultRecord(
        archivePath: String,
        vault: FfiPasswordVault,
        recordId: Long,
    ): ArchiveSessionHandle

    fun openFdWithVaultRecord(
        fd: Int,
        displayName: String,
        vault: FfiPasswordVault,
        recordId: Long,
    ): ArchiveSessionHandle

    fun extractPath(
        archivePath: String,
        password: String?,
        options: FfiExtractOptions,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    )

    fun extractFd(
        fd: Int,
        displayName: String,
        password: String?,
        options: FfiExtractOptions,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    )

    fun extractPathWithVaultRecord(
        archivePath: String,
        vault: FfiPasswordVault,
        recordId: Long,
        options: FfiExtractOptions,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    )

    fun extractFdWithVaultRecord(
        fd: Int,
        displayName: String,
        vault: FfiPasswordVault,
        recordId: Long,
        options: FfiExtractOptions,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    )

    fun testArchivePath(
        archivePath: String,
        password: String?,
        threads: UInt,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    )

    fun testArchiveFd(
        fd: Int,
        displayName: String,
        password: String?,
        threads: UInt,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    )

    fun probePathWithVault(
        archivePath: String,
        vault: FfiPasswordVault,
        maxThreads: UInt,
        nowUnix: Long,
        cancel: FfiCancelToken,
    ): FfiProbeOutcome
}

/**
 * Wrapper around [FfiPasswordVault] so UI components stay decoupled from JNI loading in tests.
 */
interface PasswordVaultHandle : AutoCloseable {
    val rawVault: FfiPasswordVault?
    fun schemaVersion(): UInt
    fun listRecords(): List<FfiPasswordRecord>
    fun upsertPassword(label: String, secret: String, tags: List<String>, manualPriority: Int): Long
    fun saveDiscoveredPassword(
        suggestedLabel: String,
        secret: String,
        tags: List<String>,
    ): FfiSavedPasswordResult

    fun deletePasswordSoft(id: Long, nowUnix: Long): Boolean
    fun recordOutcome(id: Long, succeeded: Boolean, unixTs: Long)
    fun checkpoint()
    fun revealSecret(id: Long): String
}

class UniFfiArchiveSessionHandle(
    private val delegate: FfiArchiveSession,
) : ArchiveSessionHandle {
    override fun sourceLabel(): String = delegate.sourceLabel()
    override fun formatName(): String = delegate.formatName()
    override fun summary(): FfiArchiveSummary = delegate.summary()
    override fun comment(): String? = delegate.comment()
    override fun totalEntries(): ULong = delegate.totalEntries()
    override fun dirLen(dirPath: String): ULong = delegate.dirLen(dirPath)
    override fun listDirPage(dirPath: String, offset: ULong, limit: ULong): List<FfiDirItem> =
        delegate.listDirPage(dirPath, offset, limit)

    override fun listDirFilteredSortedPage(
        dirPath: String,
        query: String,
        sortCol: FfiSortColumn,
        sortOrder: FfiSortOrder,
        globalSearch: Boolean,
        offset: ULong,
        limit: ULong,
    ): List<FfiDirItem> = delegate.listDirFilteredSortedPage(
        dirPath = dirPath,
        query = query,
        sortCol = sortCol,
        sortOrder = sortOrder,
        globalSearch = globalSearch,
        offset = offset,
        limit = limit,
    )

    override fun listDirFilteredCount(
        dirPath: String,
        query: String,
        globalSearch: Boolean,
    ): ULong = delegate.listDirFilteredCount(dirPath, query, globalSearch)

    override fun listDirSidebar(): List<FfiDirSidebarEntry> = delegate.listDirSidebar()
    override fun breadcrumbs(dirPath: String): List<FfiBreadcrumb> = delegate.breadcrumbs(dirPath)
    override fun setCodepage(codepage: FfiCodepage) = delegate.setCodepage(codepage)
    override fun imageEntryIndices(): List<UInt> = delegate.imageEntryIndices()
    override fun planSmartExtract(
        baseOutputDir: String,
        policy: FfiSmartExtractPolicy,
    ): FfiSmartExtractPlan = delegate.planSmartExtract(baseOutputDir, policy)

    override fun extractEntryToMem(
        entryIndex: UInt,
        maxBytes: ULong,
        cancel: FfiCancelToken,
    ): ByteArray = delegate.extractEntryToMem(entryIndex, maxBytes, cancel)

    override fun previewEntry(
        entryIndex: UInt,
        codepage: FfiCodepage,
        forceHex: Boolean,
        limits: FfiPreviewLimits,
        cancel: FfiCancelToken,
    ): FfiPreviewContent = delegate.previewEntry(entryIndex, codepage, forceHex, limits, cancel)

    override fun decodeThumbnail(
        entryIndex: UInt,
        maxWidth: UInt,
        maxHeight: UInt,
        limits: FfiPreviewLimits,
        cancel: FfiCancelToken,
    ): FfiDecodedImage = delegate.decodeThumbnail(entryIndex, maxWidth, maxHeight, limits, cancel)

    override fun close() {
        delegate.close()
    }
}

class UniFfiArchiveEngineGateway private constructor(
    private val engine: FfiArchiveEngine,
) : ArchiveEngineGateway {

    override fun formatCount(): UInt = engine.formatCount()
    override fun coreVersion(): String = sealboxCoreVersion()
    override fun defaultLimits(): FfiPreviewLimits = defaultPreviewLimits()
    override fun defaultExtractPolicy(): FfiSmartExtractPolicy = defaultSmartExtractPolicy()

    override fun openPath(archivePath: String, password: String?): ArchiveSessionHandle =
        UniFfiArchiveSessionHandle(engine.openPath(archivePath, password))

    override fun openFd(fd: Int, displayName: String, password: String?): ArchiveSessionHandle =
        UniFfiArchiveSessionHandle(engine.openFd(fd, displayName, password))

    override fun openPathWithVaultRecord(
        archivePath: String,
        vault: FfiPasswordVault,
        recordId: Long,
    ): ArchiveSessionHandle =
        UniFfiArchiveSessionHandle(engine.openPathWithVaultRecord(archivePath, vault, recordId))

    override fun openFdWithVaultRecord(
        fd: Int,
        displayName: String,
        vault: FfiPasswordVault,
        recordId: Long,
    ): ArchiveSessionHandle =
        UniFfiArchiveSessionHandle(engine.openFdWithVaultRecord(fd, displayName, vault, recordId))

    override fun extractPath(
        archivePath: String,
        password: String?,
        options: FfiExtractOptions,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    ) {
        validateExtractOptions(options)
        engine.extractPath(archivePath, password, options, cancel, listener)
    }

    override fun extractFd(
        fd: Int,
        displayName: String,
        password: String?,
        options: FfiExtractOptions,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    ) {
        validateExtractOptions(options)
        engine.extractFd(fd, displayName, password, options, cancel, listener)
    }

    override fun extractPathWithVaultRecord(
        archivePath: String,
        vault: FfiPasswordVault,
        recordId: Long,
        options: FfiExtractOptions,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    ) {
        validateExtractOptions(options)
        engine.extractPathWithVaultRecord(archivePath, vault, recordId, options, cancel, listener)
    }

    override fun extractFdWithVaultRecord(
        fd: Int,
        displayName: String,
        vault: FfiPasswordVault,
        recordId: Long,
        options: FfiExtractOptions,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    ) {
        validateExtractOptions(options)
        engine.extractFdWithVaultRecord(fd, displayName, vault, recordId, options, cancel, listener)
    }

    override fun testArchivePath(
        archivePath: String,
        password: String?,
        threads: UInt,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    ) {
        engine.testArchivePath(archivePath, password, threads, cancel, listener)
    }

    override fun testArchiveFd(
        fd: Int,
        displayName: String,
        password: String?,
        threads: UInt,
        cancel: FfiCancelToken,
        listener: FfiProgressListener?,
    ) {
        engine.testArchiveFd(fd, displayName, password, threads, cancel, listener)
    }

    override fun probePathWithVault(
        archivePath: String,
        vault: FfiPasswordVault,
        maxThreads: UInt,
        nowUnix: Long,
        cancel: FfiCancelToken,
    ): FfiProbeOutcome = engine.probePathWithVault(archivePath, vault, maxThreads, nowUnix, cancel)

    override fun close() {
        engine.close()
    }

    companion object {
        /**
         * Loads the packaged `lib7z.so` from Android's `nativeLibraryDir`, falling back to
         * [FfiArchiveEngine.loadAuto] when testing in non-APK environments.
         */
        fun loadFromContext(context: Context): UniFfiArchiveEngineGateway {
            val lib7z = File(context.applicationInfo.nativeLibraryDir, "lib7z.so")
            val nativeEngine = if (lib7z.isFile) {
                FfiArchiveEngine.load(lib7z.absolutePath)
            } else {
                FfiArchiveEngine.loadAuto()
            }
            return UniFfiArchiveEngineGateway(nativeEngine)
        }

        /**
         * Enforces the same pre-conditions checked in Rust `FfiExtractOptions::into_validated_core_options`
         * so interactive conflict resolution happens in UI before dispatching background work.
         */
        fun validateExtractOptions(options: FfiExtractOptions) {
            require(options.outputDir.isNotBlank()) { "outputDir must not be blank" }
            require(options.conflictPolicy != FfiConflictPolicy.ASK) {
                "FfiConflictPolicy.ASK is interactive-only; prompt in UI and pass OVERWRITE, SKIP, AUTO_RENAME, or OVERWRITE_OLDER"
            }
            require(options.maxTotalUncompressedBytes != 0UL) {
                "maxTotalUncompressedBytes must be null (default 16 GiB Zip-Bomb cap) or > 0"
            }
        }
    }
}

class UniFfiPasswordVaultHandle(
    private val vault: FfiPasswordVault,
) : PasswordVaultHandle {
    override val rawVault: FfiPasswordVault = vault
    override fun schemaVersion(): UInt = vault.schemaVersion()
    override fun listRecords(): List<FfiPasswordRecord> = vault.listRecords()
    override fun upsertPassword(
        label: String,
        secret: String,
        tags: List<String>,
        manualPriority: Int,
    ): Long = vault.upsertPassword(label, secret, tags, manualPriority)

    override fun saveDiscoveredPassword(
        suggestedLabel: String,
        secret: String,
        tags: List<String>,
    ): FfiSavedPasswordResult = vault.saveDiscoveredPassword(suggestedLabel, secret, tags)

    override fun deletePasswordSoft(id: Long, nowUnix: Long): Boolean =
        vault.deletePasswordSoft(id, nowUnix)

    override fun recordOutcome(id: Long, succeeded: Boolean, unixTs: Long) =
        vault.recordOutcome(id, succeeded, unixTs)

    override fun checkpoint() = vault.checkpoint()
    override fun revealSecret(id: Long): String = vault.revealSecret(id)
    override fun close() = vault.close()

    companion object {
        fun openWithPassphrase(path: String, masterPassword: String): UniFfiPasswordVaultHandle =
            UniFfiPasswordVaultHandle(FfiPasswordVault.open(path, masterPassword))

        fun openWithKeyBytes(path: String, keyBytes: ByteArray): UniFfiPasswordVaultHandle =
            UniFfiPasswordVaultHandle(FfiPasswordVault.openWithKeyBytes(path, keyBytes))
    }
}

/**
 * Maps Rust [FfiException] variants into concise, password-free messages suitable for UI display.
 */
object FfiErrorMapper {
    fun toUserMessage(error: Throwable): String = when (error) {
        is FfiException.PasswordRequired -> "This archive is encrypted and requires a password."
        is FfiException.InvalidPassword -> "Incorrect password. Please try again."
        is FfiException.Cancelled -> "Operation cancelled."
        is FfiException.UnsafePath -> "Blocked unsafe archive path (Zip-Slip protection)."
        is FfiException.LimitExceeded -> "Safety limit exceeded (Zip-Bomb / preview cap)."
        is FfiException.CorruptArchive -> "Archive appears corrupted or truncated."
        is FfiException.MissingVolume -> "Missing multi-volume archive part."
        is FfiException.UnsupportedFormat ->
            "Unsupported archive format (check full/foss edition support)."
        is FfiException.NotFound -> "Requested archive or entry was not found."
        is FfiException.Vault -> "Encrypted password vault error."
        is FfiException.Engine -> "Native 7-Zip engine error."
        is FfiException.Io -> "Storage I/O error."
        is FfiException.Internal -> "Internal SealBox engine error."
        else -> error.message?.take(200) ?: "Unexpected error."
    }
}
