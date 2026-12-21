package dev.sealbox.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import dev.sealbox.android.R
import dev.sealbox.android.ffi.ArchiveEngineGateway
import dev.sealbox.android.ffi.FfiErrorMapper
import dev.sealbox.android.ffi.UniFfiArchiveEngineGateway
import dev.sealbox.android.saf.SafFdBridge
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import uniffi.sealbox_ffi.FfiCancelToken
import uniffi.sealbox_ffi.FfiConflictPolicy
import uniffi.sealbox_ffi.FfiExtractOptions
import uniffi.sealbox_ffi.FfiPasswordVault
import uniffi.sealbox_ffi.FfiProgressEvent
import uniffi.sealbox_ffi.FfiProgressListener
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

enum class ArchiveJobKind {
    EXTRACT,
    TEST,
    COMPRESS,
}

sealed interface ArchiveJobStatus {
    data object Idle : ArchiveJobStatus
    data class Running(
        val jobId: String,
        val kind: ArchiveJobKind,
        val label: String,
        val completedBytes: ULong,
        val totalBytes: ULong,
        val currentEntry: String,
    ) : ArchiveJobStatus

    data class Succeeded(
        val jobId: String,
        val kind: ArchiveJobKind,
        val message: String,
    ) : ArchiveJobStatus

    data class Cancelled(
        val jobId: String,
        val kind: ArchiveJobKind,
    ) : ArchiveJobStatus

    data class Failed(
        val jobId: String,
        val kind: ArchiveJobKind,
        val message: String,
    ) : ArchiveJobStatus
}

/**
 * In-process job payload registry keeping passwords and [FfiPasswordVault] handles off Android
 * `Intent` IPC bundles (preventing leakage through system dumpsys or Intent serialization).
 */
sealed class ArchiveJobRequest {
    abstract val displayLabel: String
    abstract val kind: ArchiveJobKind

    data class ExtractSafUri(
        override val displayLabel: String,
        val uri: Uri,
        val options: FfiExtractOptions,
        val passwordChars: CharArray? = null,
        val vault: FfiPasswordVault? = null,
        val vaultRecordId: Long? = null,
    ) : ArchiveJobRequest() {
        override val kind: ArchiveJobKind = ArchiveJobKind.EXTRACT
    }

    data class ExtractPath(
        override val displayLabel: String,
        val archivePath: String,
        val options: FfiExtractOptions,
        val passwordChars: CharArray? = null,
        val vault: FfiPasswordVault? = null,
        val vaultRecordId: Long? = null,
    ) : ArchiveJobRequest() {
        override val kind: ArchiveJobKind = ArchiveJobKind.EXTRACT
    }

    data class TestSafUri(
        override val displayLabel: String,
        val uri: Uri,
        val passwordChars: CharArray? = null,
        val threads: UInt = 0u,
    ) : ArchiveJobRequest() {
        override val kind: ArchiveJobKind = ArchiveJobKind.TEST
    }

    data class TestPath(
        override val displayLabel: String,
        val archivePath: String,
        val passwordChars: CharArray? = null,
        val threads: UInt = 0u,
    ) : ArchiveJobRequest() {
        override val kind: ArchiveJobKind = ArchiveJobKind.TEST
    }

    data class CompressRequest(
        override val displayLabel: String,
        val outputArchivePath: String,
        val sourcePaths: List<String>,
    ) : ArchiveJobRequest() {
        override val kind: ArchiveJobKind = ArchiveJobKind.COMPRESS
    }
}

object ArchiveJobTracker {
    private val pendingPayloads = ConcurrentHashMap<String, ArchiveJobRequest>()
    private val _status = MutableStateFlow<ArchiveJobStatus>(ArchiveJobStatus.Idle)
    val status: StateFlow<ArchiveJobStatus> = _status.asStateFlow()

    internal fun register(request: ArchiveJobRequest): String {
        val jobId = UUID.randomUUID().toString()
        pendingPayloads[jobId] = request
        return jobId
    }

    internal fun consume(jobId: String): ArchiveJobRequest? = pendingPayloads.remove(jobId)

    internal fun publish(newStatus: ArchiveJobStatus) {
        _status.value = newStatus
    }

    fun clearFinishedStatus() {
        val cur = _status.value
        if (cur !is ArchiveJobStatus.Running) {
            _status.value = ArchiveJobStatus.Idle
        }
    }
}

/**
 * Android `dataSync` [Service] executing long-running archive extract and integrity-test jobs
 * off the main thread with live notification progress and cooperative [FfiCancelToken] cancel.
 */
class ExtractionForegroundService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val activeTokens = ConcurrentHashMap<String, FfiCancelToken>()
    private var engineGateway: ArchiveEngineGateway? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CANCEL_JOB -> {
                val jobId = intent.getStringExtra(EXTRA_JOB_ID)
                if (jobId != null) {
                    activeTokens[jobId]?.cancel()
                } else {
                    activeTokens.values.forEach { it.cancel() }
                }
                return START_NOT_STICKY
            }

            ACTION_START_JOB -> {
                val jobId = intent.getStringExtra(EXTRA_JOB_ID) ?: return START_NOT_STICKY
                val request = ArchiveJobTracker.consume(jobId) ?: return START_NOT_STICKY
                promoteToForeground(jobId, request.displayLabel, 0, 0, indeterminate = true)
                launchJob(jobId, request)
                return START_NOT_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        activeTokens.values.forEach { token ->
            runCatching { token.cancel() }
            runCatching { token.close() }
        }
        activeTokens.clear()
        serviceScope.cancel()
        runCatching { engineGateway?.close() }
        engineGateway = null
        super.onDestroy()
    }

    private fun launchJob(jobId: String, request: ArchiveJobRequest) {
        val cancelToken = FfiCancelToken()
        activeTokens[jobId] = cancelToken

        serviceScope.launch {
            ArchiveJobTracker.publish(
                ArchiveJobStatus.Running(
                    jobId = jobId,
                    kind = request.kind,
                    label = request.displayLabel,
                    completedBytes = 0UL,
                    totalBytes = 0UL,
                    currentEntry = "",
                ),
            )

            val listener = object : FfiProgressListener {
                override fun onProgress(event: FfiProgressEvent) {
                    ArchiveJobTracker.publish(
                        ArchiveJobStatus.Running(
                            jobId = jobId,
                            kind = request.kind,
                            label = request.displayLabel,
                            completedBytes = event.completedBytes,
                            totalBytes = event.totalBytes,
                            currentEntry = event.currentEntry,
                        ),
                    )
                    updateNotification(jobId, request.displayLabel, event)
                }
            }

            try {
                val gateway = getOrCreateEngine()
                executeRequest(gateway, request, cancelToken, listener)
                if (cancelToken.isCancelled()) {
                    ArchiveJobTracker.publish(ArchiveJobStatus.Cancelled(jobId, request.kind))
                } else {
                    val doneMsg = when (request.kind) {
                        ArchiveJobKind.EXTRACT -> "Extracted ${request.displayLabel}"
                        ArchiveJobKind.TEST -> "Integrity verified: ${request.displayLabel}"
                        ArchiveJobKind.COMPRESS -> "Compressed ${request.displayLabel}"
                    }
                    ArchiveJobTracker.publish(ArchiveJobStatus.Succeeded(jobId, request.kind, doneMsg))
                }
            } catch (t: Throwable) {
                if (cancelToken.isCancelled()) {
                    ArchiveJobTracker.publish(ArchiveJobStatus.Cancelled(jobId, request.kind))
                } else {
                    ArchiveJobTracker.publish(
                        ArchiveJobStatus.Failed(
                            jobId = jobId,
                            kind = request.kind,
                            message = FfiErrorMapper.toUserMessage(t),
                        ),
                    )
                }
            } finally {
                wipeRequestSecrets(request)
                activeTokens.remove(jobId)
                runCatching { cancelToken.close() }
                if (activeTokens.isEmpty()) {
                    ServiceCompat.stopForeground(this@ExtractionForegroundService, ServiceCompat.STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }

    private fun executeRequest(
        gateway: ArchiveEngineGateway,
        request: ArchiveJobRequest,
        cancelToken: FfiCancelToken,
        listener: FfiProgressListener,
    ) {
        when (request) {
            is ArchiveJobRequest.ExtractSafUri -> {
                validateNonInteractivePolicy(request.options)
                val bridge = SafFdBridge(contentResolver)
                if (request.vault != null && request.vaultRecordId != null) {
                    bridge.extractArchiveWithVault(
                        engine = gateway,
                        uri = request.uri,
                        vault = request.vault,
                        recordId = request.vaultRecordId,
                        options = request.options,
                        cancelToken = cancelToken,
                        listener = listener,
                    )
                } else {
                    val password = request.passwordChars?.let { String(it) }
                    bridge.extractArchive(
                        engine = gateway,
                        uri = request.uri,
                        password = password,
                        options = request.options,
                        cancelToken = cancelToken,
                        listener = listener,
                    )
                }
            }

            is ArchiveJobRequest.ExtractPath -> {
                validateNonInteractivePolicy(request.options)
                if (request.vault != null && request.vaultRecordId != null) {
                    gateway.extractPathWithVaultRecord(
                        archivePath = request.archivePath,
                        vault = request.vault,
                        recordId = request.vaultRecordId,
                        options = request.options,
                        cancel = cancelToken,
                        listener = listener,
                    )
                } else {
                    val password = request.passwordChars?.let { String(it) }
                    gateway.extractPath(
                        archivePath = request.archivePath,
                        password = password,
                        options = request.options,
                        cancel = cancelToken,
                        listener = listener,
                    )
                }
            }

            is ArchiveJobRequest.TestSafUri -> {
                val bridge = SafFdBridge(contentResolver)
                val password = request.passwordChars?.let { String(it) }
                bridge.testArchive(
                    engine = gateway,
                    uri = request.uri,
                    password = password,
                    threads = request.threads,
                    cancelToken = cancelToken,
                    listener = listener,
                )
            }

            is ArchiveJobRequest.TestPath -> {
                val password = request.passwordChars?.let { String(it) }
                gateway.testArchivePath(
                    archivePath = request.archivePath,
                    password = password,
                    threads = request.threads,
                    cancel = cancelToken,
                    listener = listener,
                )
            }

            is ArchiveJobRequest.CompressRequest -> {
                throw UnsupportedOperationException(
                    "Archive compression via sealbox-ffi is planned for the next FFI revision (current sealbox-ffi exports open/extract/test/probe/preview/vault/hash/sync).",
                )
            }
        }
    }

    private fun validateNonInteractivePolicy(options: FfiExtractOptions) {
        if (options.conflictPolicy == FfiConflictPolicy.ASK) {
            throw IllegalArgumentException(
                "ConflictPolicy.ASK must be resolved in UI before launching background extraction.",
            )
        }
    }

    private fun wipeRequestSecrets(request: ArchiveJobRequest) {
        when (request) {
            is ArchiveJobRequest.ExtractSafUri -> request.passwordChars?.fill('\u0000')
            is ArchiveJobRequest.ExtractPath -> request.passwordChars?.fill('\u0000')
            is ArchiveJobRequest.TestSafUri -> request.passwordChars?.fill('\u0000')
            is ArchiveJobRequest.TestPath -> request.passwordChars?.fill('\u0000')
            is ArchiveJobRequest.CompressRequest -> Unit
        }
    }

    @Synchronized
    private fun getOrCreateEngine(): ArchiveEngineGateway {
        return engineGateway ?: UniFfiArchiveEngineGateway.loadFromContext(applicationContext).also {
            engineGateway = it
        }
    }

    private fun promoteToForeground(
        jobId: String,
        title: String,
        progress: Int,
        max: Int,
        indeterminate: Boolean,
    ) {
        val notification = buildNotification(jobId, title, "", progress, max, indeterminate)
        val fgType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, fgType)
    }

    private fun updateNotification(jobId: String, title: String, event: FfiProgressEvent) {
        val (progress, max, indeterminate) = if (event.totalBytes > 0UL) {
            val pct = ((event.completedBytes.coerceAtMost(event.totalBytes) * 100UL) / event.totalBytes).toInt()
            Triple(pct.coerceIn(0, 100), 100, false)
        } else {
            Triple(0, 0, true)
        }
        val notification = buildNotification(jobId, title, event.currentEntry, progress, max, indeterminate)
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(NOTIFICATION_ID, notification)
    }

    private fun buildNotification(
        jobId: String,
        title: String,
        detail: String,
        progress: Int,
        max: Int,
        indeterminate: Boolean,
    ): Notification {
        val cancelIntent = Intent(this, ExtractionForegroundService::class.java).apply {
            action = ACTION_CANCEL_JOB
            putExtra(EXTRA_JOB_ID, jobId)
        }
        val cancelPendingIntent = PendingIntent.getService(
            this,
            jobId.hashCode(),
            cancelIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .setContentTitle(title)
            .setContentText(detail.ifBlank { "Processing archive..." })
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setProgress(max, progress, indeterminate)
            .addAction(0, getString(R.string.action_cancel), cancelPendingIntent)
            .build()
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_jobs_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.notification_channel_jobs_desc)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    companion object {
        const val CHANNEL_ID = "sealbox_archive_jobs"
        const val NOTIFICATION_ID = 4101
        const val ACTION_START_JOB = "dev.sealbox.android.action.START_JOB"
        const val ACTION_CANCEL_JOB = "dev.sealbox.android.action.CANCEL_JOB"
        const val EXTRA_JOB_ID = "extra_job_id"

        fun enqueue(context: Context, request: ArchiveJobRequest): String {
            val jobId = ArchiveJobTracker.register(request)
            val intent = Intent(context, ExtractionForegroundService::class.java).apply {
                action = ACTION_START_JOB
                putExtra(EXTRA_JOB_ID, jobId)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
            return jobId
        }

        fun requestCancel(context: Context, jobId: String) {
            val intent = Intent(context, ExtractionForegroundService::class.java).apply {
                action = ACTION_CANCEL_JOB
                putExtra(EXTRA_JOB_ID, jobId)
            }
            context.startService(intent)
        }
    }
}
