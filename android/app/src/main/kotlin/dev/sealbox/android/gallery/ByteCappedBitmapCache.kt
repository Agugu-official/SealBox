package dev.sealbox.android.gallery

import android.graphics.Bitmap
import uniffi.sealbox_ffi.FfiDecodedImage
import java.nio.ByteBuffer

/**
 * Thread-safe, byte-capped LRU cache (default 32 MiB, matching SealBox desktop gallery budget).
 *
 * Generic over value type [V] so core eviction & byte accounting invariants can be verified in
 * pure JVM unit tests without Android [Bitmap] runtime dependencies.
 */
class ByteCappedLruCache<K : Any, V : Any>(
    val maxBytes: Long = DEFAULT_MAX_BYTES,
    private val sizeOf: (V) -> Long,
    private val onEvict: ((key: K, value: V) -> Unit)? = null,
) {
    init {
        require(maxBytes > 0L) { "maxBytes must be positive" }
    }

    private val entries = LinkedHashMap<K, V>(32, 0.75f, true)
    private var currentBytes: Long = 0L

    @Synchronized
    fun sizeBytes(): Long = currentBytes

    @Synchronized
    fun entryCount(): Int = entries.size

    @Synchronized
    fun get(key: K): V? = entries[key]

    /**
     * Inserts or replaces [key] with [value], evicting least-recently-used entries until
     * `sizeBytes() <= maxBytes`.
     *
     * Returns `false` (without modifying existing cache contents) if the single item exceeds
     * [maxBytes] or reports a negative byte size.
     */
    @Synchronized
    fun put(key: K, value: V): Boolean {
        val itemBytes = sizeOf(value)
        if (itemBytes < 0L || itemBytes > maxBytes) {
            return false
        }

        val previous = entries.put(key, value)
        if (previous != null) {
            currentBytes -= sizeOf(previous).coerceAtLeast(0L)
        }
        currentBytes += itemBytes

        trimToBudgetLocked(protectedKey = key)
        return true
    }

    @Synchronized
    fun remove(key: K): V? {
        val removed = entries.remove(key) ?: return null
        currentBytes = (currentBytes - sizeOf(removed).coerceAtLeast(0L)).coerceAtLeast(0L)
        return removed
    }

    @Synchronized
    fun clear() {
        val snapshot = entries.entries.map { it.key to it.value }
        entries.clear()
        currentBytes = 0L
        if (onEvict != null) {
            for ((k, v) in snapshot) {
                onEvict.invoke(k, v)
            }
        }
    }

    private fun trimToBudgetLocked(protectedKey: K) {
        val iterator = entries.entries.iterator()
        while (currentBytes > maxBytes && iterator.hasNext()) {
            val oldest = iterator.next()
            if (oldest.key == protectedKey) continue
            val evictedKey = oldest.key
            val evictedValue = oldest.value
            val evictedBytes = sizeOf(evictedValue).coerceAtLeast(0L)
            iterator.remove()
            currentBytes = (currentBytes - evictedBytes).coerceAtLeast(0L)
            onEvict?.invoke(evictedKey, evictedValue)
        }
    }

    companion object {
        const val DEFAULT_MAX_BYTES: Long = 32L * 1024L * 1024L // 32 MiB
    }
}

/**
 * Decodes Rust-side [FfiDecodedImage] (`rgba8` pixel buffer) into an Android [Bitmap] without
 * duplicating image codecs on the JVM side.
 */
object RgbaBitmapDecoder {
    fun decode(image: FfiDecodedImage): Bitmap {
        val width = image.width.toInt()
        val height = image.height.toInt()
        require(width > 0 && height > 0) { "Decoded image dimensions must be positive" }
        val expectedBytes = width.toLong() * height.toLong() * 4L
        require(image.rgba8.size.toLong() >= expectedBytes) {
            "RGBA8 buffer truncated: expected at least $expectedBytes bytes, got ${image.rgba8.size}"
        }
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        bitmap.copyPixelsFromBuffer(ByteBuffer.wrap(image.rgba8, 0, expectedBytes.toInt()))
        return bitmap
    }

    fun newBitmapCache(maxBytes: Long = ByteCappedLruCache.DEFAULT_MAX_BYTES): ByteCappedLruCache<String, Bitmap> =
        ByteCappedLruCache(
            maxBytes = maxBytes,
            sizeOf = { bmp -> bmp.allocationByteCount.toLong() },
        )
}
