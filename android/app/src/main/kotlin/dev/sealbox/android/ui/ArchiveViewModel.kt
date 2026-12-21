package dev.sealbox.android.ui

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sealbox.android.config.FlavorCapabilities
import dev.sealbox.android.ffi.ArchiveEngineGateway
import dev.sealbox.android.ffi.ArchiveSessionHandle
import dev.sealbox.android.ffi.FfiErrorMapper
import dev.sealbox.android.ffi.PasswordVaultHandle
import dev.sealbox.android.saf.SafFdBridge
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.sealbox_ffi.FfiArchiveSummary
import uniffi.sealbox_ffi.FfiBreadcrumb
import uniffi.sealbox_ffi.FfiCancelToken
import uniffi.sealbox_ffi.FfiCodepage
import uniffi.sealbox_ffi.FfiDecodedImage
import uniffi.sealbox_ffi.FfiDirItem
import uniffi.sealbox_ffi.FfiException
import uniffi.sealbox_ffi.FfiPreviewContent
import uniffi.sealbox_ffi.FfiPreviewLimits
import uniffi.sealbox_ffi.FfiSortColumn
import uniffi.sealbox_ffi.FfiSortOrder

data class PasswordPromptState(
    val archiveLabel: String,
    val isRetryAfterInvalid: Boolean,
)

sealed interface PreviewUiState {
    data object Closed : PreviewUiState
    data class Loading(val entryName: String) : PreviewUiState
    data class Loaded(val entryName: String, val entryIndex: UInt, val content: FfiPreviewContent) : PreviewUiState
    data class Error(val entryName: String, val message: String) : PreviewUiState
}

data class ArchiveUiState(
    val sourceLabel: String? = null,
    val formatName: String? = null,
    val summary: FfiArchiveSummary? = null,
    val currentDir: String = "",
    val breadcrumbs: List<FfiBreadcrumb> = emptyList(),
    val visibleItems: List<FfiDirItem> = emptyList(),
    val totalFilteredCount: ULong = 0UL,
    val hasMorePages: Boolean = false,
    val searchQuery: String = "",
    val globalSearch: Boolean = false,
    val sortColumn: FfiSortColumn = FfiSortColumn.NAME,
    val sortOrder: FfiSortOrder = FfiSortOrder.ASC,
    val codepage: FfiCodepage = FfiCodepage.AUTO,
    val selectedEntryIndices: Set<UInt> = emptySet(),
    val imageEntryIndices: List<UInt> = emptyList(),
    val isLoading: Boolean = false,
    val passwordPrompt: PasswordPromptState? = null,
    val previewState: PreviewUiState = PreviewUiState.Closed,
    val errorMessage: String? = null,
    val statusMessage: String? = null,
    val flavor: FlavorCapabilities = FlavorCapabilities.forEdition(enableUnrar = true),
)

/**
 * Thin Android ViewModel consuming paginated rows from Rust-resident [ArchiveSessionHandle]
 * (`VirtualTree`). Heavy archive metadata and entry trees never live on the JVM heap.
 */
class ArchiveViewModel(
    private val engineProvider: () -> ArchiveEngineGateway,
    private val flavor: FlavorCapabilities = FlavorCapabilities.current(),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val pageSize: ULong = DEFAULT_PAGE_SIZE,
) : ViewModel() {

    private val _uiState = MutableStateFlow(ArchiveUiState(flavor = flavor))
    val uiState: StateFlow<ArchiveUiState> = _uiState.asStateFlow()

    @Volatile
    private var activeSession: ArchiveSessionHandle? = null

    private var pendingReopen: (suspend (password: String?) -> ArchiveSessionHandle)? = null
    private var pendingLabel: String? = null
    private var activePreviewCancel: FfiCancelToken? = null

    fun openSafUri(
        bridge: SafFdBridge,
        uri: Uri,
        password: String? = null,
        vault: PasswordVaultHandle? = null,
        vaultRecordId: Long? = null,
    ) {
        val displayName = bridge.resolveDisplayName(uri)
        if (!flavor.enableUnrar && isRarFilename(displayName)) {
            _uiState.update {
                it.copy(
                    isLoading = false,
                    errorMessage = "RAR archives are disabled in SealBox FOSS edition (SEALBOX_ENABLE_UNRAR=0).",
                )
            }
            return
        }

        openWithOpener(displayLabel = displayName, initialPassword = password) { pw ->
            val engine = engineProvider()
            val rawVault = vault?.rawVault
            if (pw == null && rawVault != null && vaultRecordId != null) {
                bridge.openArchiveSessionWithVault(engine, uri, rawVault, vaultRecordId)
            } else {
                bridge.openArchiveSession(engine, uri, pw)
            }
        }
    }

    fun openArchivePath(
        archivePath: String,
        password: String? = null,
        vault: PasswordVaultHandle? = null,
    ) {
        val fileName = archivePath.substringAfterLast('/').substringAfterLast('\\')
        if (!flavor.enableUnrar && isRarFilename(fileName)) {
            _uiState.update {
                it.copy(
                    isLoading = false,
                    errorMessage = "RAR archives are disabled in SealBox FOSS edition (SEALBOX_ENABLE_UNRAR=0).",
                )
            }
            return
        }

        openWithOpener(displayLabel = fileName.ifBlank { archivePath }, initialPassword = password) { pw ->
            val engine = engineProvider()
            val rawVault = vault?.rawVault
            if (pw == null && rawVault != null) {
                try {
                    engine.openPath(archivePath, null)
                } catch (_: FfiException.PasswordRequired) {
                    val token = FfiCancelToken()
                    try {
                        val outcome = engine.probePathWithVault(
                            archivePath = archivePath,
                            vault = rawVault,
                            maxThreads = 4u,
                            nowUnix = System.currentTimeMillis() / 1000L,
                            cancel = token,
                        )
                        val matchedId = outcome.matchedRecordId
                        if (outcome.matched && matchedId != null) {
                            engine.openPathWithVaultRecord(archivePath, rawVault, matchedId)
                        } else {
                            throw FfiException.PasswordRequired()
                        }
                    } finally {
                        token.close()
                    }
                }
            } else {
                engine.openPath(archivePath, pw)
            }
        }
    }

    /**
     * Generic archive-opening entry point used by both production callers and JVM unit tests.
     */
    fun openWithOpener(
        displayLabel: String,
        initialPassword: String? = null,
        opener: suspend (password: String?) -> ArchiveSessionHandle,
    ) {
        pendingReopen = opener
        pendingLabel = displayLabel
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isLoading = true,
                    errorMessage = null,
                    statusMessage = null,
                    passwordPrompt = null,
                    previewState = PreviewUiState.Closed,
                )
            }
            try {
                val newSession = withContext(ioDispatcher) { opener(initialPassword) }
                attachSession(newSession)
            } catch (_: FfiException.PasswordRequired) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        passwordPrompt = PasswordPromptState(displayLabel, isRetryAfterInvalid = false),
                    )
                }
            } catch (_: FfiException.InvalidPassword) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        passwordPrompt = PasswordPromptState(displayLabel, isRetryAfterInvalid = true),
                    )
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = FfiErrorMapper.toUserMessage(t),
                    )
                }
            }
        }
    }

    fun submitPassword(password: String, saveToVault: PasswordVaultHandle? = null) {
        val reopen = pendingReopen ?: return
        val label = pendingLabel ?: "archive"
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                val newSession = withContext(ioDispatcher) { reopen(password) }
                if (saveToVault != null && password.isNotEmpty()) {
                    withContext(ioDispatcher) {
                        runCatching {
                            saveToVault.saveDiscoveredPassword(label, password, emptyList())
                        }
                    }
                }
                attachSession(newSession)
            } catch (_: FfiException.InvalidPassword) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        passwordPrompt = PasswordPromptState(label, isRetryAfterInvalid = true),
                    )
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = FfiErrorMapper.toUserMessage(t),
                    )
                }
            }
        }
    }

    fun dismissPasswordPrompt() {
        _uiState.update { it.copy(passwordPrompt = null) }
    }

    fun navigateToDir(dirPath: String) {
        refreshPage(dirPath = dirPath, resetItems = true)
    }

    fun navigateUp() {
        val current = _uiState.value.currentDir
        if (current.isEmpty()) return
        val parent = current.substringBeforeLast('/', missingDelimiterValue = "")
        navigateToDir(parent)
    }

    fun updateSearch(query: String, globalSearch: Boolean = _uiState.value.globalSearch) {
        _uiState.update { it.copy(searchQuery = query, globalSearch = globalSearch) }
        refreshPage(dirPath = _uiState.value.currentDir, resetItems = true)
    }

    fun updateSort(column: FfiSortColumn, order: FfiSortOrder) {
        _uiState.update { it.copy(sortColumn = column, sortOrder = order) }
        refreshPage(dirPath = _uiState.value.currentDir, resetItems = true)
    }

    fun setCodepage(codepage: FfiCodepage) {
        val session = activeSession ?: return
        viewModelScope.launch {
            withContext(ioDispatcher) { session.setCodepage(codepage) }
            _uiState.update { it.copy(codepage = codepage) }
            refreshPage(dirPath = _uiState.value.currentDir, resetItems = true)
        }
    }

    fun loadNextPage() {
        val state = _uiState.value
        if (state.isLoading || !state.hasMorePages) return
        refreshPage(dirPath = state.currentDir, resetItems = false)
    }

    fun toggleSelection(entryIndex: UInt) {
        _uiState.update { state ->
            val next = if (entryIndex in state.selectedEntryIndices) {
                state.selectedEntryIndices - entryIndex
            } else {
                state.selectedEntryIndices + entryIndex
            }
            state.copy(selectedEntryIndices = next)
        }
    }

    fun clearSelection() {
        _uiState.update { it.copy(selectedEntryIndices = emptySet()) }
    }

    fun previewEntry(item: FfiDirItem, forceHex: Boolean = false) {
        val entryIndex = item.entryIndex ?: return
        val session = activeSession ?: return

        activePreviewCancel?.cancel()
        val cancel = FfiCancelToken()
        activePreviewCancel = cancel

        viewModelScope.launch {
            _uiState.update { it.copy(previewState = PreviewUiState.Loading(item.name)) }
            try {
                val limits = engineProvider().defaultLimits()
                val content = withContext(ioDispatcher) {
                    session.previewEntry(
                        entryIndex = entryIndex,
                        codepage = _uiState.value.codepage,
                        forceHex = forceHex,
                        limits = limits,
                        cancel = cancel,
                    )
                }
                _uiState.update {
                    it.copy(previewState = PreviewUiState.Loaded(item.name, entryIndex, content))
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(previewState = PreviewUiState.Error(item.name, FfiErrorMapper.toUserMessage(t)))
                }
            } finally {
                cancel.close()
                if (activePreviewCancel === cancel) {
                    activePreviewCancel = null
                }
            }
        }
    }

    fun closePreview() {
        activePreviewCancel?.cancel()
        _uiState.update { it.copy(previewState = PreviewUiState.Closed) }
    }

    suspend fun decodeThumbnailForGallery(
        entryIndex: UInt,
        maxWidth: UInt,
        maxHeight: UInt,
        limits: FfiPreviewLimits,
        cancel: FfiCancelToken,
    ): FfiDecodedImage? {
        val session = activeSession ?: return null
        return withContext(ioDispatcher) {
            session.decodeThumbnail(entryIndex, maxWidth, maxHeight, limits, cancel)
        }
    }

    suspend fun decodeFullImageForGallery(
        entryIndex: UInt,
        limits: FfiPreviewLimits,
        cancel: FfiCancelToken,
    ): FfiDecodedImage? {
        val session = activeSession ?: return null
        return withContext(ioDispatcher) {
            when (
                val content = session.previewEntry(
                    entryIndex = entryIndex,
                    codepage = _uiState.value.codepage,
                    forceHex = false,
                    limits = limits,
                    cancel = cancel,
                )
            ) {
                is FfiPreviewContent.Image -> content.image
                else -> null
            }
        }
    }

    fun clearError() {
        _uiState.update { it.copy(errorMessage = null) }
    }

    fun closeSession() {
        activePreviewCancel?.cancel()
        activeSession?.let { runCatching { it.close() } }
        activeSession = null
        _uiState.value = ArchiveUiState(flavor = flavor)
    }

    override fun onCleared() {
        closeSession()
        super.onCleared()
    }

    private suspend fun attachSession(newSession: ArchiveSessionHandle) {
        val previous = activeSession
        activeSession = newSession
        if (previous != null && previous !== newSession) {
            withContext(ioDispatcher) { runCatching { previous.close() } }
        }

        val snapshot = withContext(ioDispatcher) {
            val summary = newSession.summary()
            val label = newSession.sourceLabel()
            val format = newSession.formatName()
            val crumbs = newSession.breadcrumbs("")
            val images = newSession.imageEntryIndices()
            val count = newSession.listDirFilteredCount("", "", false)
            val page = newSession.listDirFilteredSortedPage(
                dirPath = "",
                query = "",
                sortCol = FfiSortColumn.NAME,
                sortOrder = FfiSortOrder.ASC,
                globalSearch = false,
                offset = 0UL,
                limit = pageSize,
            )
            SessionInitialLoad(label, format, summary, crumbs, images, count, page)
        }

        _uiState.update {
            it.copy(
                sourceLabel = snapshot.label,
                formatName = snapshot.format,
                summary = snapshot.summary,
                currentDir = "",
                breadcrumbs = snapshot.crumbs,
                visibleItems = snapshot.firstPage,
                totalFilteredCount = snapshot.totalCount,
                hasMorePages = snapshot.firstPage.size.toULong() < snapshot.totalCount,
                searchQuery = "",
                globalSearch = false,
                sortColumn = FfiSortColumn.NAME,
                sortOrder = FfiSortOrder.ASC,
                selectedEntryIndices = emptySet(),
                imageEntryIndices = snapshot.imageIndices,
                isLoading = false,
                passwordPrompt = null,
                errorMessage = null,
            )
        }
    }

    private fun refreshPage(dirPath: String, resetItems: Boolean) {
        val session = activeSession ?: return
        val current = _uiState.value
        val offset = if (resetItems) 0UL else current.visibleItems.size.toULong()

        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true) }
            try {
                val (crumbs, total, page) = withContext(ioDispatcher) {
                    val b = session.breadcrumbs(dirPath)
                    val count = session.listDirFilteredCount(dirPath, current.searchQuery, current.globalSearch)
                    val rows = session.listDirFilteredSortedPage(
                        dirPath = dirPath,
                        query = current.searchQuery,
                        sortCol = current.sortColumn,
                        sortOrder = current.sortOrder,
                        globalSearch = current.globalSearch,
                        offset = offset,
                        limit = pageSize,
                    )
                    Triple(b, count, rows)
                }
                _uiState.update { state ->
                    val merged = if (resetItems) page else state.visibleItems + page
                    state.copy(
                        currentDir = dirPath,
                        breadcrumbs = crumbs,
                        visibleItems = merged,
                        totalFilteredCount = total,
                        hasMorePages = merged.size.toULong() < total,
                        isLoading = false,
                    )
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(isLoading = false, errorMessage = FfiErrorMapper.toUserMessage(t))
                }
            }
        }
    }

    private fun isRarFilename(name: String): Boolean {
        val ext = name.substringAfterLast('.', missingDelimiterValue = "")
        return ext.isNotEmpty() && flavor.isRarExtension(ext)
    }

    private data class SessionInitialLoad(
        val label: String,
        val format: String,
        val summary: FfiArchiveSummary,
        val crumbs: List<FfiBreadcrumb>,
        val imageIndices: List<UInt>,
        val totalCount: ULong,
        val firstPage: List<FfiDirItem>,
    )

    companion object {
        const val DEFAULT_PAGE_SIZE: ULong = 100UL
    }
}
