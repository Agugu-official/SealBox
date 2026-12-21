package dev.sealbox.android.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.FolderZip
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import dev.sealbox.android.config.FlavorCapabilities
import dev.sealbox.android.ffi.ArchiveEngineGateway
import dev.sealbox.android.ffi.FfiErrorMapper
import dev.sealbox.android.ffi.PasswordVaultHandle
import dev.sealbox.android.ffi.UniFfiArchiveEngineGateway
import dev.sealbox.android.ffi.UniFfiPasswordVaultHandle
import dev.sealbox.android.saf.SafFdBridge
import dev.sealbox.android.security.BiometricVaultKeystore
import dev.sealbox.android.security.SecretBufferGuard
import dev.sealbox.android.service.ArchiveJobRequest
import dev.sealbox.android.service.ArchiveJobTracker
import dev.sealbox.android.service.ExtractionForegroundService
import dev.sealbox.android.sync.VaultSyncCoordinator
import dev.sealbox.android.ui.theme.SealBoxTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.sealbox_ffi.FfiConflictPolicy
import uniffi.sealbox_ffi.FfiExtractOptions
import uniffi.sealbox_ffi.FfiWebDavSyncConfig
import uniffi.sealbox_ffi.defaultPreviewLimits
import java.io.File

/**
 * Main entry activity extending [FragmentActivity] (required by AndroidX `BiometricPrompt`).
 *
 * Handles `ACTION_VIEW` and `ACTION_SEND` intents for archives via [SafFdBridge], hosts the
 * Material 3 Browser / Gallery / Vault tabs, and dispatches extraction/test tasks to
 * [ExtractionForegroundService].
 */
class MainActivity : FragmentActivity() {

    private lateinit var safBridge: SafFdBridge
    private lateinit var keystore: BiometricVaultKeystore
    private lateinit var syncCoordinator: VaultSyncCoordinator
    private lateinit var archiveViewModel: ArchiveViewModel

    private val engineLazy: Lazy<ArchiveEngineGateway> = lazy {
        UniFfiArchiveEngineGateway.loadFromContext(applicationContext)
    }

    private var activeUri: Uri? = null
    private var activeVault: PasswordVaultHandle? = null
    private var activeVaultMasterChars: CharArray? = null
    private val vaultUiState = MutableStateFlow(VaultUiState())

    private val openArchiveLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            openIncomingUri(uri)
        }
    }

    private val pickSyncFolderLauncher = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { treeUri ->
        if (treeUri != null) {
            runCatching {
                contentResolver.takePersistableUriPermission(
                    treeUri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                )
            }
            triggerSafVaultSync(treeUri)
        }
    }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* best-effort */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        safBridge = SafFdBridge(contentResolver)
        keystore = BiometricVaultKeystore(applicationContext)
        syncCoordinator = VaultSyncCoordinator(applicationContext)
        archiveViewModel = ViewModelProvider(
            this,
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    return ArchiveViewModel(
                        engineProvider = { engineLazy.value },
                        flavor = FlavorCapabilities.current(),
                    ) as T
                }
            },
        )[ArchiveViewModel::class.java]

        vaultUiState.value = VaultUiState(
            isUnlocked = false,
            isBiometricAvailable = keystore.isStrongBiometricAvailable(),
            isBiometricEnrolled = keystore.isEnrolled(),
        )

        requestNotificationPermissionIfNeeded()
        handleIncomingIntent(intent)

        setContent {
            SealBoxTheme {
                var selectedTab by remember { mutableIntStateOf(0) }
                val archiveState by archiveViewModel.uiState.collectAsState()
                val jobStatus by ArchiveJobTracker.status.collectAsState()
                val vaultState by vaultUiState.collectAsState()

                Scaffold(
                    bottomBar = {
                        NavigationBar {
                            NavigationBarItem(
                                selected = selectedTab == 0,
                                onClick = { selectedTab = 0 },
                                icon = { Icon(Icons.Default.FolderZip, contentDescription = "Browser") },
                                label = { Text("Browser") },
                            )
                            NavigationBarItem(
                                selected = selectedTab == 1,
                                onClick = { selectedTab = 1 },
                                icon = { Icon(Icons.Default.PhotoLibrary, contentDescription = "Gallery") },
                                label = { Text("Gallery") },
                            )
                            NavigationBarItem(
                                selected = selectedTab == 2,
                                onClick = { selectedTab = 2 },
                                icon = { Icon(Icons.Default.Key, contentDescription = "Vault") },
                                label = { Text("Vault") },
                            )
                        }
                    },
                ) { padding ->
                    when (selectedTab) {
                        0 -> ArchiveBrowserScreen(
                            state = archiveState,
                            jobStatus = jobStatus,
                            onPickArchive = { openArchiveLauncher.launch(arrayOf("*/*")) },
                            onNavigateDir = archiveViewModel::navigateToDir,
                            onNavigateUp = archiveViewModel::navigateUp,
                            onSearchChange = archiveViewModel::updateSearch,
                            onSortChange = archiveViewModel::updateSort,
                            onCodepageChange = archiveViewModel::setCodepage,
                            onLoadMore = archiveViewModel::loadNextPage,
                            onToggleSelect = archiveViewModel::toggleSelection,
                            onPreviewItem = archiveViewModel::previewEntry,
                            onClosePreview = archiveViewModel::closePreview,
                            onExtractArchive = { policy -> launchForegroundExtract(policy) },
                            onTestIntegrity = { launchForegroundTest() },
                            onCancelJob = { jobId -> ExtractionForegroundService.requestCancel(this, jobId) },
                            onSubmitPassword = { pw, save ->
                                archiveViewModel.submitPassword(pw, if (save) activeVault else null)
                            },
                            onDismissPassword = archiveViewModel::dismissPasswordPrompt,
                            onDismissError = archiveViewModel::clearError,
                            modifier = Modifier.padding(padding),
                        )

                        1 -> {
                            val limits = remember { defaultPreviewLimits() }
                            GalleryViewerScreen(
                                imageEntryIndices = archiveState.imageEntryIndices,
                                previewLimits = limits,
                                decodeThumbnail = archiveViewModel::decodeThumbnailForGallery,
                                decodeFullImage = archiveViewModel::decodeFullImageForGallery,
                                modifier = Modifier.padding(padding),
                            )
                        }

                        2 -> VaultScreen(
                            state = vaultState,
                            onUnlockBiometric = ::unlockVaultWithBiometrics,
                            onEnrollBiometric = ::enrollBiometricVault,
                            onUnlockPassphrase = ::unlockVaultWithPassphrase,
                            onLockVault = ::lockVault,
                            onAddRecord = ::addVaultRecord,
                            onDeleteRecordSoft = ::softDeleteVaultRecord,
                            onRevealSecret = { id -> runCatching { activeVault?.revealSecret(id) }.getOrNull() },
                            onSyncSafFolder = { pickSyncFolderLauncher.launch(null) },
                            onSyncWebDav = ::triggerWebDavSync,
                            modifier = Modifier.padding(padding),
                        )
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onDestroy() {
        lockVault()
        if (engineLazy.isInitialized()) {
            runCatching { engineLazy.value.close() }
        }
        super.onDestroy()
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        val uri: Uri? = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_STREAM)
                }
            }
            else -> null
        }
        if (uri != null) {
            openIncomingUri(uri)
        }
    }

    private fun openIncomingUri(uri: Uri) {
        activeUri = uri
        archiveViewModel.openSafUri(bridge = safBridge, uri = uri, vault = activeVault)
    }

    private fun launchForegroundExtract(conflictPolicy: FfiConflictPolicy) {
        val uri = activeUri ?: return
        val state = archiveViewModel.uiState.value
        val displayName = state.sourceLabel ?: safBridge.resolveDisplayName(uri)
        val outputDir = File(getExternalFilesDir(null) ?: filesDir, "extracted").apply { mkdirs() }
        val options = FfiExtractOptions(
            outputDir = outputDir.absolutePath,
            selectedIndices = state.selectedEntryIndices.toList(),
            conflictPolicy = conflictPolicy,
            preservePaths = true,
            threads = 0u,
            maxTotalUncompressedBytes = null, // Defaults to Rust 16 GiB Zip-Bomb cap
            filterJunk = true,
        )
        ExtractionForegroundService.enqueue(
            this,
            ArchiveJobRequest.ExtractSafUri(
                displayLabel = displayName,
                uri = uri,
                options = options,
            ),
        )
    }

    private fun launchForegroundTest() {
        val uri = activeUri ?: return
        val displayName = archiveViewModel.uiState.value.sourceLabel ?: safBridge.resolveDisplayName(uri)
        ExtractionForegroundService.enqueue(
            this,
            ArchiveJobRequest.TestSafUri(
                displayLabel = displayName,
                uri = uri,
            ),
        )
    }

    private fun vaultFile(): File = File(filesDir, "default.sbvault")

    private fun enrollBiometricVault() {
        try {
            val cryptoObject = keystore.createEnrollmentCryptoObject()
            keystore.authenticateWithPrompt(
                activity = this,
                title = "Setup SealBox Vault",
                subtitle = "Protect your local .sbvault master key with Android Keystore",
                negativeButtonText = "Cancel",
                cryptoObject = cryptoObject,
                onAuthenticated = { cipher ->
                    lifecycleScope.launch {
                        try {
                            val handle = withContext(Dispatchers.IO) {
                                keystore.sealMasterKeyAndOpenVault(cipher, vaultFile().absolutePath)
                            }
                            onVaultOpened(handle, masterChars = null)
                        } catch (t: Throwable) {
                            vaultUiState.update { it.copy(errorMessage = FfiErrorMapper.toUserMessage(t)) }
                        }
                    }
                },
                onError = { msg -> vaultUiState.update { it.copy(errorMessage = msg) } },
            )
        } catch (t: Throwable) {
            vaultUiState.update { it.copy(errorMessage = FfiErrorMapper.toUserMessage(t)) }
        }
    }

    private fun unlockVaultWithBiometrics() {
        try {
            val cryptoObject = keystore.createUnlockCryptoObject()
            keystore.authenticateWithPrompt(
                activity = this,
                title = "Unlock SealBox Vault",
                subtitle = "Authenticate to unwrap your .sbvault key",
                negativeButtonText = "Use Passphrase",
                cryptoObject = cryptoObject,
                onAuthenticated = { cipher ->
                    lifecycleScope.launch {
                        try {
                            val handle = withContext(Dispatchers.IO) {
                                keystore.unwrapAndOpenVault(cipher, vaultFile().absolutePath)
                            }
                            onVaultOpened(handle, masterChars = null)
                        } catch (t: Throwable) {
                            vaultUiState.update { it.copy(errorMessage = FfiErrorMapper.toUserMessage(t)) }
                        }
                    }
                },
                onError = { msg -> vaultUiState.update { it.copy(errorMessage = msg) } },
            )
        } catch (_: KeyPermanentlyInvalidatedException) {
            keystore.clearEnrollment()
            vaultUiState.update {
                it.copy(
                    isBiometricEnrolled = false,
                    errorMessage = "Biometrics changed on this device. Please unlock with passphrase or re-enroll.",
                )
            }
        } catch (t: Throwable) {
            vaultUiState.update { it.copy(errorMessage = FfiErrorMapper.toUserMessage(t)) }
        }
    }

    private fun unlockVaultWithPassphrase(passphrase: String) {
        lifecycleScope.launch {
            try {
                val handle = withContext(Dispatchers.IO) {
                    UniFfiPasswordVaultHandle.openWithPassphrase(vaultFile().absolutePath, passphrase)
                }
                onVaultOpened(handle, masterChars = passphrase.toCharArray())
            } catch (t: Throwable) {
                vaultUiState.update { it.copy(errorMessage = FfiErrorMapper.toUserMessage(t)) }
            }
        }
    }

    private suspend fun onVaultOpened(handle: PasswordVaultHandle, masterChars: CharArray?) {
        lockVault()
        activeVault = handle
        activeVaultMasterChars = masterChars
        val records = withContext(Dispatchers.IO) { handle.listRecords() }
        vaultUiState.update {
            it.copy(
                isUnlocked = true,
                isBiometricEnrolled = keystore.isEnrolled(),
                records = records,
                errorMessage = null,
            )
        }
    }

    private fun lockVault() {
        activeVaultMasterChars?.fill('\u0000')
        activeVaultMasterChars = null
        activeVault?.let { runCatching { it.close() } }
        activeVault = null
        vaultUiState.update {
            it.copy(
                isUnlocked = false,
                records = emptyList(),
                syncStatusMessage = null,
            )
        }
    }

    private fun addVaultRecord(label: String, secret: String, tags: List<String>, priority: Int) {
        val vault = activeVault ?: return
        lifecycleScope.launch {
            try {
                val records = withContext(Dispatchers.IO) {
                    vault.upsertPassword(label, secret, tags, priority)
                    vault.checkpoint()
                    vault.listRecords()
                }
                vaultUiState.update { it.copy(records = records, errorMessage = null) }
            } catch (t: Throwable) {
                vaultUiState.update { it.copy(errorMessage = FfiErrorMapper.toUserMessage(t)) }
            }
        }
    }

    private fun softDeleteVaultRecord(id: Long) {
        val vault = activeVault ?: return
        lifecycleScope.launch {
            try {
                val records = withContext(Dispatchers.IO) {
                    vault.deletePasswordSoft(id, System.currentTimeMillis() / 1000L)
                    vault.checkpoint()
                    vault.listRecords()
                }
                vaultUiState.update { it.copy(records = records, errorMessage = null) }
            } catch (t: Throwable) {
                vaultUiState.update { it.copy(errorMessage = FfiErrorMapper.toUserMessage(t)) }
            }
        }
    }

    private fun triggerSafVaultSync(treeUri: Uri) {
        val master = activeVaultMasterChars
        if (master == null) {
            vaultUiState.update {
                it.copy(errorMessage = "Unlock vault with master passphrase before cross-device sync.")
            }
            return
        }
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) { activeVault?.checkpoint() }
                val stats = syncCoordinator.syncWithSafTree(
                    localVaultPath = vaultFile().absolutePath,
                    masterPassword = String(master),
                    treeUri = treeUri,
                )
                val refreshed = withContext(Dispatchers.IO) { activeVault?.listRecords().orEmpty() }
                vaultUiState.update {
                    it.copy(
                        records = refreshed,
                        lastSyncStats = stats,
                        syncStatusMessage = "SAF folder sync completed.",
                        errorMessage = null,
                    )
                }
            } catch (t: Throwable) {
                vaultUiState.update { it.copy(errorMessage = FfiErrorMapper.toUserMessage(t)) }
            }
        }
    }

    private fun triggerWebDavSync(config: FfiWebDavSyncConfig, webDavPassword: CharArray) {
        val master = activeVaultMasterChars
        if (master == null) {
            webDavPassword.fill('\u0000')
            vaultUiState.update {
                it.copy(errorMessage = "Unlock vault with master passphrase before WebDAV sync.")
            }
            return
        }
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) { activeVault?.checkpoint() }
                val stats = syncCoordinator.syncWithWebDav(
                    localVaultPath = vaultFile().absolutePath,
                    vaultMasterPassword = String(master),
                    config = config,
                    webDavPassword = webDavPassword,
                )
                val refreshed = withContext(Dispatchers.IO) { activeVault?.listRecords().orEmpty() }
                vaultUiState.update {
                    it.copy(
                        records = refreshed,
                        lastSyncStats = stats,
                        syncStatusMessage = "WebDAV sync completed.",
                        errorMessage = null,
                    )
                }
            } catch (t: Throwable) {
                SecretBufferGuard.useAndZeroChars(webDavPassword) { /* ensure cleared on error */ }
                vaultUiState.update { it.copy(errorMessage = FfiErrorMapper.toUserMessage(t)) }
            }
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}
