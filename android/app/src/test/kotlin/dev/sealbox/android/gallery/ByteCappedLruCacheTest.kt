package dev.sealbox.android.gallery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ByteCappedLruCacheTest {

    @Test
    fun evictsLeastRecentlyUsedEntriesWhenByteCapExceeded() {
        val evicted = mutableListOf<String>()
        val cache = ByteCappedLruCache<String, ByteArray>(
            maxBytes = 100L,
            sizeOf = { it.size.toLong() },
            onEvict = { k, _ -> evicted.add(k) },
        )

        assertTrue(cache.put("a", ByteArray(40)))
        assertTrue(cache.put("b", ByteArray(40)))
        assertEquals(80L, cache.sizeBytes())

        // Touch "a" so "b" becomes least-recently-used.
        assertNotNull(cache.get("a"))

        // Adding 40 bytes pushes total to 120 -> must evict "b", retaining "a" and "c".
        assertTrue(cache.put("c", ByteArray(40)))
        assertEquals(80L, cache.sizeBytes())
        assertEquals(listOf("b"), evicted)
        assertNotNull(cache.get("a"))
        assertNull(cache.get("b"))
        assertNotNull(cache.get("c"))
    }

    @Test
    fun rejectsSingleItemExceedingBudgetWithoutEvictingExistingEntries() {
        val cache = ByteCappedLruCache<String, ByteArray>(
            maxBytes = 64L,
            sizeOf = { it.size.toLong() },
        )
        assertTrue(cache.put("small", ByteArray(32)))
        assertFalse(cache.put("huge", ByteArray(128)))
        assertEquals(32L, cache.sizeBytes())
        assertEquals(1, cache.entryCount())
        assertNotNull(cache.get("small"))
    }

    @Test
    fun updatesByteAccountingOnOverwriteAndClear() {
        val cache = ByteCappedLruCache<String, ByteArray>(
            maxBytes = 100L,
            sizeOf = { it.size.toLong() },
        )
        assertTrue(cache.put("k", ByteArray(30)))
        assertEquals(30L, cache.sizeBytes())

        assertTrue(cache.put("k", ByteArray(55)))
        assertEquals(55L, cache.sizeBytes())
        assertEquals(1, cache.entryCount())

        cache.clear()
        assertEquals(0L, cache.sizeBytes())
        assertEquals(0, cache.entryCount())
    }
}
