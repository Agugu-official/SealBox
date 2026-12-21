package dev.sealbox.android.ui

import dev.sealbox.android.config.FlavorCapabilities
import dev.sealbox.android.ffi.ArchiveEngineGateway
import dev.sealbox.android.ffi.ArchiveSessionHandle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import uniffi.sealbox_ffi.FfiArchiveSummary
import uniffi.sealbox_ffi.FfiBreadcrumb
import uniffi.sealbox_ffi.FfiCancelToken
import uniffi.sealbox_ffi.FfiCodepage
import uniffi.sealbox_ffi.FfiDecodedImage
import uniffi.sealbox_ffi.FfiDirItem
import uniffi.sealbox_ffi.FfiDirSidebarEntry
import uniffi.sealbox_ffi.FfiException
import uniffi.sealbox_ffi.FfiExtractOptions
import uniffi.sealbox_ffi.FfiPasswordVault
import uniffi.sealbox_ffi.FfiPreviewContent
import uniffi.sealbox_ffi.FfiPreviewLimits
import uniffi.sealbox_ffi.FfiProbeOutcome
import uniffi.sealbox_ffi.FfiProgressListener
import uniffi.sealbox_ffi.FfiSmartExtractPlan
import uniffi.sealbox_ffi.FfiSmartExtractPolicy
import uniffi.sealbox_ffi.FfiSortColumn
import uniffi.sealbox_ffi.FfiSortOrder

@OptIn(ExperimentalCoroutinesApi::class)
class ArchiveViewModelTest {

    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun paginationNavigationSearchAndSessionLifecycle() = runTest(dispatcher) {
        val fakeSession1 = FakeArchiveSession(
            label = "photos.7z",
            rootItems = listOf(
                dirItem("docs", "docs", isDir = true, idx = null),
                dirItem("cover.png", "cover.png", isDir = false, idx = 0u),
                dirItem("notes.txt", "notes.txt", isDir = false, idx = 1u),
            ),
            docsItems = listOf(
                dirItem("readme.md", "docs/readme.md", isDir = false, idx = 2u),
            ),
        )
        val fakeSession2 = FakeArchiveSession(
            label = "second.zip",
            rootItems = listOf(dirItem("hello.txt", "hello.txt", isDir = false, idx = 0u)),
            docsItems = emptyList(),
        )

        val vm = ArchiveViewModel(
            engineProvider = { DummyEngineGateway() },
            flavor = FlavorCapabilities.forEdition(enableUnrar = true),
            ioDispatcher = dispatcher,
            pageSize = 2UL,
        )

        vm.openWithOpener("photos.7z") { fakeSession1 }
        advanceUntilIdle()

        // First page capped to pageSize = 2, with hasMorePages = true
        val initial = vm.uiState.value
        assertEquals("photos.7z", initial.sourceLabel)
        assertEquals(2, initial.visibleItems.size)
        assertEquals(3UL, initial.totalFilteredCount)
        assertTrue(initial.hasMorePages)
        assertEquals(listOf(0u), initial.imageEntryIndices)

        // Load second page -> merges remaining 1 item
        vm.loadNextPage()
        advanceUntilIdle()
        assertEquals(3, vm.uiState.value.visibleItems.size)
        assertFalse(vm.uiState.value.hasMorePages)

        // Navigate into subdirectory & back up
        vm.navigateToDir("docs")
        advanceUntilIdle()
        assertEquals("docs", vm.uiState.value.currentDir)
        assertEquals(1, vm.uiState.value.visibleItems.size)
        assertEquals("readme.md", vm.uiState.value.visibleItems[0].name)

        vm.navigateUp()
        advanceUntilIdle()
        assertEquals("", vm.uiState.value.currentDir)

        // Codepage update forwards to Rust session
        vm.setCodepage(FfiCodepage.SHIFT_JIS)
        advanceUntilIdle()
        assertEquals(FfiCodepage.SHIFT_JIS, fakeSession1.lastCodepage)

        // Opening a second archive closes the previous native session cleanly
        vm.openWithOpener("second.zip") { fakeSession2 }
        advanceUntilIdle()
        assertTrue(fakeSession1.closed)
        assertFalse(fakeSession2.closed)

        vm.closeSession()
        assertTrue(fakeSession2.closed)
    }

    @Test
    fun encryptedArchiveTransitionsThroughPasswordPromptToUnlockedState() = runTest(dispatcher) {
        val secretSession = FakeArchiveSession(
            label = "secret.7z",
            rootItems = listOf(dirItem("flag.txt", "flag.txt", isDir = false, idx = 0u)),
            docsItems = emptyList(),
        )
        val vm = ArchiveViewModel(
            engineProvider = { DummyEngineGateway() },
            flavor = FlavorCapabilities.forEdition(enableUnrar = true),
            ioDispatcher = dispatcher,
        )

        vm.openWithOpener("secret.7z") { password ->
            when (password) {
                null -> throw FfiException.PasswordRequired()
                "correct" -> secretSession
                else -> throw FfiException.InvalidPassword()
            }
        }
        advanceUntilIdle()

        val prompt1 = vm.uiState.value.passwordPrompt
        assertNotNull(prompt1)
        assertFalse(prompt1!!.isRetryAfterInvalid)

        vm.submitPassword("wrong")
        advanceUntilIdle()
        val prompt2 = vm.uiState.value.passwordPrompt
        assertNotNull(prompt2)
        assertTrue(prompt2!!.isRetryAfterInvalid)

        vm.submitPassword("correct")
        advanceUntilIdle()
        assertNull(vm.uiState.value.passwordPrompt)
        assertEquals("secret.7z", vm.uiState.value.sourceLabel)
        assertEquals(1, vm.uiState.value.visibleItems.size)
    }

    @Test
    fun fossFlavorRejectsRarArchiveBeforeNativeCall() = runTest(dispatcher) {
        val vm = ArchiveViewModel(
            engineProvider = { DummyEngineGateway() },
            flavor = FlavorCapabilities.forEdition(enableUnrar = false),
            ioDispatcher = dispatcher,
        )

        vm.openArchivePath("/storage/emulated/0/Download/locked.rar")
        advanceUntilIdle()

        val err = vm.uiState.value.errorMessage
        assertNotNull(err)
        assertTrue(err!!.contains("FOSS", ignoreCase = true))
    }

    private fun dirItem(name: String, fullPath: String, isDir: Boolean, idx: UInt?): FfiDirItem =
        FfiDirItem(
            name = name,
            fullPath = fullPath,
            isDir = isDir,
            sizeBytes = if (isDir) 0UL else 1024UL,
            packedBytes = if (isDir) 0UL else 512UL,
            isEncrypted = false,
            entryIndex = idx,
            modifiedUnixSecs = 1_700_000_000L,
            crc32 = 0x1234u,
            isSymlink = false,
        )

    private class FakeArchiveSession(
        private val label: String,
        private val rootItems: List<FfiDirItem>,
        private val docsItems: List<FfiDirItem>,
    ) : ArchiveSessionHandle {
        var closed: Boolean = false
        var lastCodepage: FfiCodepage = FfiCodepage.AUTO

        private fun itemsFor(dirPath: String): List<FfiDirItem> =
            if (dirPath == "docs") docsItems else rootItems

        override fun sourceLabel(): String = label
        override fun formatName(): String = "7z"
        override fun summary(): FfiArchiveSummary = FfiArchiveSummary(
            formatName = "7z",
            entryCount = (rootItems.size + docsItems.size).toUInt(),
            totalUncompressedSize = 4096UL,
            totalPackedSize = 2048UL,
            hasEncryptedHeaders = false,
            hasEncryptedEntries = false,
            isSolid = true,
        )

        override fun comment(): String? = null
        override fun totalEntries(): ULong = (rootItems.size + docsItems.size).toULong()
        override fun dirLen(dirPath: String): ULong = itemsFor(dirPath).size.toULong()
        override fun listDirPage(dirPath: String, offset: ULong, limit: ULong): List<FfiDirItem> =
            itemsFor(dirPath).drop(offset.toInt()).take(limit.toInt())

        override fun listDirFilteredSortedPage(
            dirPath: String,
            query: String,
            sortCol: FfiSortColumn,
            sortOrder: FfiSortOrder,
            globalSearch: Boolean,
            offset: ULong,
            limit: ULong,
        ): List<FfiDirItem> {
            val base = if (globalSearch) rootItems + docsItems else itemsFor(dirPath)
            val filtered = if (query.isBlank()) base else base.filter { it.name.contains(query, ignoreCase = true) }
            return filtered.drop(offset.toInt()).take(limit.toInt())
        }

        override fun listDirFilteredCount(dirPath: String, query: String, globalSearch: Boolean): ULong {
            val base = if (globalSearch) rootItems + docsItems else itemsFor(dirPath)
            val filtered = if (query.isBlank()) base else base.filter { it.name.contains(query, ignoreCase = true) }
            return filtered.size.toULong()
        }

        override fun listDirSidebar(): List<FfiDirSidebarEntry> = emptyList()
        override fun breadcrumbs(dirPath: String): List<FfiBreadcrumb> =
            if (dirPath.isEmpty()) listOf(FfiBreadcrumb("/", ""))
            else listOf(FfiBreadcrumb("/", ""), FfiBreadcrumb(dirPath, dirPath))

        override fun setCodepage(codepage: FfiCodepage) {
            lastCodepage = codepage
        }

        override fun imageEntryIndices(): List<UInt> =
            rootItems.filter { it.name.endsWith(".png") }.mapNotNull { it.entryIndex }

        override fun planSmartExtract(baseOutputDir: String, policy: FfiSmartExtractPolicy): FfiSmartExtractPlan =
            throw UnsupportedOperationException()

        override fun extractEntryToMem(entryIndex: UInt, maxBytes: ULong, cancel: FfiCancelToken): ByteArray =
            ByteArray(0)

        override fun previewEntry(
            entryIndex: UInt,
            codepage: FfiCodepage,
            forceHex: Boolean,
            limits: FfiPreviewLimits,
            cancel: FfiCancelToken,
        ): FfiPreviewContent = throw UnsupportedOperationException()

        override fun decodeThumbnail(
            entryIndex: UInt,
            maxWidth: UInt,
            maxHeight: UInt,
            limits: FfiPreviewLimits,
            cancel: FfiCancelToken,
        ): FfiDecodedImage = throw UnsupportedOperationException()

        override fun close() {
            closed = true
        }
    }

    private class DummyEngineGateway : ArchiveEngineGateway {
        override fun formatCount(): UInt = 10u
        override fun coreVersion(): String = "0.1.0"
        override fun defaultLimits(): FfiPreviewLimits = FfiPreviewLimits(
            maxImageCompressedBytes = 32UL * 1024UL * 1024UL,
            maxImageDimension = 8192u,
            maxDecodedPixels = 33_554_432UL,
            maxTextBytes = 2UL * 1024UL * 1024UL,
            maxHexBytes = 65_536UL,
        )

        override fun defaultExtractPolicy(): FfiSmartExtractPolicy = FfiSmartExtractPolicy(
            stripSingleRedundantDir = true,
            stripMatchingStemOnly = false,
            fallbackFolderName = "extracted",
        )

        override fun openPath(archivePath: String, password: String?): ArchiveSessionHandle =
            throw UnsupportedOperationException()

        override fun openFd(fd: Int, displayName: String, password: String?): ArchiveSessionHandle =
            throw UnsupportedOperationException()

        override fun openPathWithVaultRecord(
            archivePath: String,
            vault: FfiPasswordVault,
            recordId: Long,
        ): ArchiveSessionHandle = throw UnsupportedOperationException()

        override fun openFdWithVaultRecord(
            fd: Int,
            displayName: String,
            vault: FfiPasswordVault,
            recordId: Long,
        ): ArchiveSessionHandle = throw UnsupportedOperationException()

        override fun extractPath(
            archivePath: String,
            password: String?,
            options: FfiExtractOptions,
            cancel: FfiCancelToken,
            listener: FfiProgressListener?,
        ) = Unit

        override fun extractFd(
            fd: Int,
            displayName: String,
            password: String?,
            options: FfiExtractOptions,
            cancel: FfiCancelToken,
            listener: FfiProgressListener?,
        ) = Unit

        override fun extractPathWithVaultRecord(
            archivePath: String,
            vault: FfiPasswordVault,
            recordId: Long,
            options: FfiExtractOptions,
            cancel: FfiCancelToken,
            listener: FfiProgressListener?,
        ) = Unit

        override fun extractFdWithVaultRecord(
            fd: Int,
            displayName: String,
            vault: FfiPasswordVault,
            recordId: Long,
            options: FfiExtractOptions,
            cancel: FfiCancelToken,
            listener: FfiProgressListener?,
        ) = Unit

        override fun testArchivePath(
            archivePath: String,
            password: String?,
            threads: UInt,
            cancel: FfiCancelToken,
            listener: FfiProgressListener?,
        ) = Unit

        override fun testArchiveFd(
            fd: Int,
            displayName: String,
            password: String?,
            threads: UInt,
            cancel: FfiCancelToken,
            listener: FfiProgressListener?,
        ) = Unit

        override fun probePathWithVault(
            archivePath: String,
            vault: FfiPasswordVault,
            maxThreads: UInt,
            nowUnix: Long,
            cancel: FfiCancelToken,
        ): FfiProbeOutcome = throw UnsupportedOperationException()

        override fun close() = Unit
    }
}
