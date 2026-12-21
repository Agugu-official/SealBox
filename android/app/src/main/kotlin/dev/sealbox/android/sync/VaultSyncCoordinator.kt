package dev.sealbox.android.sync

import android.content.Context
import android.net.Uri
import android.util.Base64
import androidx.documentfile.provider.DocumentFile
import dev.sealbox.android.saf.SafNameSanitizer
import dev.sealbox.android.security.SecretBufferGuard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.sealbox_ffi.FfiException
import uniffi.sealbox_ffi.FfiMergeStats
import uniffi.sealbox_ffi.FfiSyncTransport
import uniffi.sealbox_ffi.FfiWebDavSyncConfig
import uniffi.sealbox_ffi.syncVaultWithFolder
import uniffi.sealbox_ffi.syncVaultWithTransport
import uniffi.sealbox_ffi.validateWebdavConfig
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets

/**
 * Foreign [FfiSyncTransport] bridging an Android SAF document tree (e.g., Syncthing or Nextcloud
 * local sync folder) directly into Rust's deterministic `.sbvault` merge engine.
 */
class SafTreeSyncTransport(
    private val context: Context,
    private val treeUri: Uri,
    vaultFilename: String = DEFAULT_VAULT_FILENAME,
) : FfiSyncTransport {

    private val safeFilename: String =
        SafNameSanitizer.sanitizeDisplayName(vaultFilename, DEFAULT_VAULT_FILENAME)

    override fun pullRemoteCopy(destPath: String): Boolean {
        val rootDir = DocumentFile.fromTreeUri(context, treeUri)
            ?: throw FfiException.Io("Selected SAF sync folder is no longer accessible.")
        val remoteDoc = rootDir.findFile(safeFilename) ?: return false

        val destFile = File(destPath)
        destFile.parentFile?.mkdirs()

        try {
            val input = context.contentResolver.openInputStream(remoteDoc.uri)
                ?: throw FfiException.Io("Failed to open SAF remote vault for reading.")
            input.use { src ->
                BufferedOutputStream(FileOutputStream(destFile)).use { out ->
                    copyBounded(src, out, MAX_VAULT_SYNC_BYTES)
                }
            }
            return true
        } catch (e: FfiException) {
            throw e
        } catch (e: Exception) {
            throw FfiException.Io("SAF vault pull failed: ${e.message ?: "unknown I/O error"}")
        }
    }

    override fun pushMergedCopy(srcPath: String) {
        val rootDir = DocumentFile.fromTreeUri(context, treeUri)
            ?: throw FfiException.Io("Selected SAF sync folder is no longer accessible.")
        val srcFile = File(srcPath)
        if (!srcFile.isFile) {
            throw FfiException.Io("Merged local vault file missing before SAF push.")
        }

        val targetDoc = rootDir.findFile(safeFilename)
            ?: rootDir.createFile("application/octet-stream", safeFilename)
            ?: throw FfiException.Io("Unable to create remote vault file in SAF folder.")

        try {
            val output = context.contentResolver.openOutputStream(targetDoc.uri, "wt")
                ?: throw FfiException.Io("Failed to open SAF remote vault for writing.")
            BufferedInputStream(FileInputStream(srcFile)).use { src ->
                output.use { dst ->
                    copyBounded(src, dst, MAX_VAULT_SYNC_BYTES)
                }
            }
        } catch (e: FfiException) {
            throw e
        } catch (e: Exception) {
            throw FfiException.Io("SAF vault push failed: ${e.message ?: "unknown I/O error"}")
        }
    }

    companion object {
        const val DEFAULT_VAULT_FILENAME = "sealbox.sbvault"
        const val MAX_VAULT_SYNC_BYTES = 64L * 1024L * 1024L // 64 MiB defensive cap

        internal fun copyBounded(
            input: java.io.InputStream,
            output: java.io.OutputStream,
            maxBytes: Long,
        ) {
            val buffer = ByteArray(16 * 1024)
            var total = 0L
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                total += read
                if (total > maxBytes) {
                    throw FfiException.LimitExceeded("Remote vault exceeds ${maxBytes / (1024 * 1024)} MiB safety cap.")
                }
                output.write(buffer, 0, read)
            }
            output.flush()
        }
    }
}

/**
 * Zero-dependency WebDAV [FfiSyncTransport] built on [HttpURLConnection] (adds 0 KB to APK size).
 *
 * Security invariants:
 * - Validates URL and remote path through Rust `validateWebdavConfig` before any network call.
 * - Rejects plaintext `http://` unless [allowInsecureHttp] is explicitly opted into.
 * - Never logs Basic Auth credentials; zeros transient credential byte arrays in `finally`.
 * - Transfers ONLY end-to-end encrypted `.sbvault` blobs (Argon2id + AES-256-GCM inside Rust).
 */
class WebDavSyncTransport(
    private val validatedUrl: String,
    private val username: String,
    private val passwordChars: CharArray,
    private val connectTimeoutMs: Int = 15_000,
    private val readTimeoutMs: Int = 30_000,
) : FfiSyncTransport {

    override fun pullRemoteCopy(destPath: String): Boolean {
        val conn = openConnection("GET")
        return try {
            when (val code = conn.responseCode) {
                HttpURLConnection.HTTP_OK -> {
                    val destFile = File(destPath)
                    destFile.parentFile?.mkdirs()
                    conn.inputStream.use { src ->
                        BufferedOutputStream(FileOutputStream(destFile)).use { out ->
                            SafTreeSyncTransport.copyBounded(src, out, SafTreeSyncTransport.MAX_VAULT_SYNC_BYTES)
                        }
                    }
                    true
                }
                HttpURLConnection.HTTP_NOT_FOUND -> false
                HttpURLConnection.HTTP_UNAUTHORIZED, HttpURLConnection.HTTP_FORBIDDEN ->
                    throw FfiException.Vault("WebDAV authentication rejected (HTTP $code).")
                else -> throw FfiException.Io("WebDAV GET failed with HTTP $code.")
            }
        } catch (e: FfiException) {
            throw e
        } catch (e: Exception) {
            throw FfiException.Io("WebDAV pull failed: ${e.message ?: "network error"}")
        } finally {
            conn.disconnect()
        }
    }

    override fun pushMergedCopy(srcPath: String) {
        val srcFile = File(srcPath)
        if (!srcFile.isFile) {
            throw FfiException.Io("Merged vault file missing before WebDAV upload.")
        }

        val conn = openConnection("PUT")
        try {
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/octet-stream")
            conn.setFixedLengthStreamingMode(srcFile.length())

            BufferedInputStream(FileInputStream(srcFile)).use { src ->
                conn.outputStream.use { dst ->
                    SafTreeSyncTransport.copyBounded(src, dst, SafTreeSyncTransport.MAX_VAULT_SYNC_BYTES)
                }
            }

            val code = conn.responseCode
            if (code !in setOf(HttpURLConnection.HTTP_OK, HttpURLConnection.HTTP_CREATED, HttpURLConnection.HTTP_NO_CONTENT)) {
                if (code == HttpURLConnection.HTTP_UNAUTHORIZED || code == HttpURLConnection.HTTP_FORBIDDEN) {
                    throw FfiException.Vault("WebDAV authentication rejected on upload (HTTP $code).")
                }
                throw FfiException.Io("WebDAV PUT failed with HTTP $code.")
            }
        } catch (e: FfiException) {
            throw e
        } catch (e: Exception) {
            throw FfiException.Io("WebDAV push failed: ${e.message ?: "network error"}")
        } finally {
            conn.disconnect()
        }
    }

    private fun openConnection(method: String): HttpURLConnection {
        val connection = URL(validatedUrl).openConnection() as HttpURLConnection
        connection.requestMethod = method
        connection.connectTimeout = connectTimeoutMs
        connection.readTimeout = readTimeoutMs
        connection.instanceFollowRedirects = false // Prevent credential leakage across redirects

        val userBytes = username.toByteArray(StandardCharsets.UTF_8)
        val encodedPassBuf = StandardCharsets.UTF_8.encode(CharBuffer.wrap(passwordChars))
        val passBytes = ByteArray(encodedPassBuf.remaining())
        encodedPassBuf.get(passBytes)
        if (encodedPassBuf.hasArray()) {
            encodedPassBuf.array().fill(0)
        }
        val combined = ByteArray(userBytes.size + 1 + passBytes.size)
        try {
            System.arraycopy(userBytes, 0, combined, 0, userBytes.size)
            combined[userBytes.size] = ':'.code.toByte()
            System.arraycopy(passBytes, 0, combined, userBytes.size + 1, passBytes.size)
            val encoded = Base64.encodeToString(combined, Base64.NO_WRAP)
            connection.setRequestProperty("Authorization", "Basic $encoded")
        } finally {
            userBytes.fill(0)
            passBytes.fill(0)
            combined.fill(0)
        }
        return connection
    }
}

/**
 * Coordinates end-to-end encrypted `.sbvault` synchronization across SAF Syncthing/local folders
 * and user-configured WebDAV endpoints using `sealbox-ffi` merge primitives.
 */
class VaultSyncCoordinator(
    private val context: Context,
) {
    /**
     * Validates a WebDAV config via Rust `validateWebdavConfig` and enforces HTTPS unless
     * [allowInsecureHttp] is explicitly enabled.
     */
    fun validateWebDavTarget(
        config: FfiWebDavSyncConfig,
        allowInsecureHttp: Boolean = false,
    ): String {
        val resolvedUrl = validateWebdavConfig(config)
        if (!allowInsecureHttp && !resolvedUrl.startsWith("https://", ignoreCase = true)) {
            throw FfiException.Vault("Refusing cleartext HTTP WebDAV endpoint; use https://.")
        }
        return resolvedUrl
    }

    /**
     * Synchronizes [localVaultPath] with an Android SAF tree directory (e.g. Syncthing folder).
     */
    suspend fun syncWithSafTree(
        localVaultPath: String,
        masterPassword: String,
        treeUri: Uri,
        vaultFilename: String = SafTreeSyncTransport.DEFAULT_VAULT_FILENAME,
    ): FfiMergeStats = withContext(Dispatchers.IO) {
        val transport = SafTreeSyncTransport(context, treeUri, vaultFilename)
        syncVaultWithTransport(localVaultPath, masterPassword, transport)
    }

    /**
     * Synchronizes [localVaultPath] with a direct POSIX directory path via Rust `syncVaultWithFolder`.
     */
    suspend fun syncWithLocalFolder(
        localVaultPath: String,
        masterPassword: String,
        syncDirPath: String,
        vaultFilename: String = SafTreeSyncTransport.DEFAULT_VAULT_FILENAME,
    ): FfiMergeStats = withContext(Dispatchers.IO) {
        val safeName = SafNameSanitizer.sanitizeDisplayName(vaultFilename, SafTreeSyncTransport.DEFAULT_VAULT_FILENAME)
        syncVaultWithFolder(localVaultPath, masterPassword, syncDirPath, safeName)
    }

    /**
     * Synchronizes [localVaultPath] with a WebDAV server using [WebDavSyncTransport].
     * Zeros [webDavPassword] in `finally` regardless of outcome.
     */
    suspend fun syncWithWebDav(
        localVaultPath: String,
        vaultMasterPassword: String,
        config: FfiWebDavSyncConfig,
        webDavPassword: CharArray,
        allowInsecureHttp: Boolean = false,
    ): FfiMergeStats = withContext(Dispatchers.IO) {
        SecretBufferGuard.useAndZeroChars(webDavPassword) { passChars ->
            val validatedUrl = validateWebDavTarget(config, allowInsecureHttp)
            val transport = WebDavSyncTransport(
                validatedUrl = validatedUrl,
                username = config.username,
                passwordChars = passChars,
            )
            syncVaultWithTransport(localVaultPath, vaultMasterPassword, transport)
        }
    }
}
