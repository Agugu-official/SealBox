package dev.sealbox.android.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import dev.sealbox.android.ffi.PasswordVaultHandle
import dev.sealbox.android.ffi.UniFfiPasswordVaultHandle
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Pure-Kotlin transient secret buffer helper guaranteeing deterministic zero-fill in `finally`
 * even when callers throw an exception.
 */
object SecretBufferGuard {
    inline fun <T> useAndZero(secret: ByteArray, block: (ByteArray) -> T): T {
        return try {
            block(secret)
        } finally {
            secret.fill(0)
        }
    }

    inline fun <T> useAndZeroChars(secret: CharArray, block: (CharArray) -> T): T {
        return try {
            block(secret)
        } finally {
            secret.fill('\u0000')
        }
    }

    /**
     * Converts raw master key bytes into lowercase hex inside a [CharArray], matching Rust's
     * `encode_secret_bytes_as_hex` in `crates/sealbox-ffi/src/types.rs`.
     * Caller MUST zero the returned [CharArray] after use via [useAndZeroChars].
     */
    fun toLowercaseHexChars(bytes: ByteArray): CharArray {
        val hexChars = charArrayOf(
            '0', '1', '2', '3', '4', '5', '6', '7',
            '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
        )
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = hexChars[v ushr 4]
            out[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return out
    }
}

/**
 * Android Keystore (`AES/GCM/NoPadding`, `setUserAuthenticationRequired(true)`) +
 * `BiometricPrompt.CryptoObject` manager for unlocking `.sbvault` without storing plaintext keys.
 *
 * Security invariants:
 * - Only hardware/Keystore-wrapped AES-256-GCM ciphertext + 12-byte IV is persisted in app-private
 *   storage (`MODE_PRIVATE`, `android:allowBackup="false"`).
 * - Unwrapped 32-byte raw master key material is passed directly to `FfiPasswordVault.openWithKeyBytes`
 *   and immediately zeroed (`fill(0)`) inside a `finally` block via [SecretBufferGuard.useAndZero].
 * - Never logs key bytes, IVs, or vault passwords.
 */
class BiometricVaultKeystore(
    private val context: Context,
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val secureRandom = SecureRandom()

    fun isStrongBiometricAvailable(): Boolean {
        val manager = BiometricManager.from(context)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun isEnrolled(): Boolean {
        return prefs.contains(KEY_WRAPPED_CIPHERTEXT) &&
            prefs.contains(KEY_WRAPPED_IV) &&
            getKeyStore().containsAlias(keyAlias)
    }

    /**
     * Generates (or recreates) the Android Keystore AES-256-GCM wrapping key requiring strong
     * biometric authentication per crypto operation, and returns an initialized ENCRYPT-mode
     * [BiometricPrompt.CryptoObject].
     */
    fun createEnrollmentCryptoObject(): BiometricPrompt.CryptoObject {
        val secretKey = generateKeystoreWrappingKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        return BiometricPrompt.CryptoObject(cipher)
    }

    /**
     * Creates a DECRYPT-mode [BiometricPrompt.CryptoObject] bound to the persisted GCM IV.
     *
     * @throws KeyPermanentlyInvalidatedException if the user enrolled new biometrics since setup.
     * @throws IllegalStateException if biometric vault unlock has not been enrolled yet.
     */
    fun createUnlockCryptoObject(): BiometricPrompt.CryptoObject {
        val ivB64 = prefs.getString(KEY_WRAPPED_IV, null)
            ?: throw IllegalStateException("Biometric vault unlock is not enrolled")
        val iv = Base64.decode(ivB64, Base64.NO_WRAP)
        val secretKey = loadKeystoreWrappingKey()
            ?: throw IllegalStateException("Keystore key alias missing; re-enrollment required")

        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        return BiometricPrompt.CryptoObject(cipher)
    }

    /**
     * Completes enrollment after [BiometricPrompt] authenticates the ENCRYPT-mode [cipher].
     *
     * Generates a fresh 32-byte random `.sbvault` master key (or wraps a caller-provided buffer),
     * seals it with Keystore AES-GCM, opens the vault via `FfiPasswordVault.openWithKeyBytes`,
     * and zeroes the transient [ByteArray] in `finally`.
     */
    fun sealMasterKeyAndOpenVault(
        cipher: Cipher,
        vaultPath: String,
        suppliedKeyBytes: ByteArray? = null,
        openVault: (String, ByteArray) -> PasswordVaultHandle = UniFfiPasswordVaultHandle::openWithKeyBytes,
    ): PasswordVaultHandle {
        val rawMasterKey = suppliedKeyBytes ?: ByteArray(MASTER_KEY_BYTES).also {
            secureRandom.nextBytes(it)
        }
        return SecretBufferGuard.useAndZero(rawMasterKey) { keyMaterial ->
            val wrappedCiphertext = cipher.doFinal(keyMaterial)
            val iv = cipher.iv
                ?: throw IllegalStateException("Keystore AES-GCM cipher did not produce an IV")

            // Open/verify the vault BEFORE persisting wrapped key metadata so a failed open
            // (e.g., existing vault protected by another key) never corrupts enrollment state.
            val handle = openVault(vaultPath, keyMaterial)
            val committed = prefs.edit()
                .putString(KEY_WRAPPED_CIPHERTEXT, Base64.encodeToString(wrappedCiphertext, Base64.NO_WRAP))
                .putString(KEY_WRAPPED_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                .commit()
            if (!committed) {
                runCatching { handle.close() }
                throw IllegalStateException("Failed to persist wrapped vault key metadata to storage")
            }
            handle
        }
    }

    /**
     * Unwraps the sealed 32-byte master key using the biometric-authenticated DECRYPT-mode [cipher],
     * passes the raw bytes to [block] (e.g., `FfiPasswordVault.openWithKeyBytes`), and guarantees
     * immediate zeroing of the transient [ByteArray] in `finally`.
     */
    fun <T> unwrapMasterKey(
        cipher: Cipher,
        block: (rawKeyBytes: ByteArray) -> T,
    ): T {
        val ciphertextB64 = prefs.getString(KEY_WRAPPED_CIPHERTEXT, null)
            ?: throw IllegalStateException("Wrapped vault key missing")
        val ciphertext = Base64.decode(ciphertextB64, Base64.NO_WRAP)
        val unwrapped = cipher.doFinal(ciphertext)
        return SecretBufferGuard.useAndZero(unwrapped, block)
    }

    fun unwrapAndOpenVault(
        cipher: Cipher,
        vaultPath: String,
        openVault: (String, ByteArray) -> PasswordVaultHandle = UniFfiPasswordVaultHandle::openWithKeyBytes,
    ): PasswordVaultHandle = unwrapMasterKey(cipher) { rawKeyBytes ->
        openVault(vaultPath, rawKeyBytes)
    }

    /**
     * Clears persisted wrapped key material and deletes the Keystore alias (e.g., on biometric
     * invalidation or user-initiated reset).
     */
    fun clearEnrollment() {
        prefs.edit()
            .remove(KEY_WRAPPED_CIPHERTEXT)
            .remove(KEY_WRAPPED_IV)
            .apply()
        val ks = getKeyStore()
        if (ks.containsAlias(keyAlias)) {
            ks.deleteEntry(keyAlias)
        }
    }

    /**
     * Presents a strong [BiometricPrompt] bound to [cryptoObject] on [activity].
     */
    fun authenticateWithPrompt(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        negativeButtonText: String,
        cryptoObject: BiometricPrompt.CryptoObject,
        onAuthenticated: (Cipher) -> Unit,
        onError: (String) -> Unit,
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authenticatedCipher = result.cryptoObject?.cipher
                    if (authenticatedCipher == null) {
                        onError("Biometric authentication did not return a valid CryptoObject cipher.")
                        return
                    }
                    onAuthenticated(authenticatedCipher)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            },
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText(negativeButtonText)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(promptInfo, cryptoObject)
    }

    private fun generateKeystoreWrappingKey(): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder.setInvalidatedByBiometricEnrollment(true)
        }

        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    private fun loadKeystoreWrappingKey(): SecretKey? {
        val ks = getKeyStore()
        return ks.getKey(keyAlias, null) as? SecretKey
    }

    private fun getKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val DEFAULT_KEY_ALIAS = "dev.sealbox.android.vault.master.v1"
        private const val PREFS_NAME = "sealbox_vault_keystore_meta"
        private const val KEY_WRAPPED_CIPHERTEXT = "wrapped_master_key_b64"
        private const val KEY_WRAPPED_IV = "wrapped_master_iv_b64"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val MASTER_KEY_BYTES = 32
    }
}
