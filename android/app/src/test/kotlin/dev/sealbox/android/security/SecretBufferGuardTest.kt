package dev.sealbox.android.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class SecretBufferGuardTest {

    @Test
    fun zeroesByteArrayOnNormalReturnAndException() {
        val secret = byteArrayOf(0x12, 0x34, 0x56, 0x78)
        val sum = SecretBufferGuard.useAndZero(secret) { buf ->
            buf.sumOf { it.toInt() and 0xFF }
        }
        assertEquals(0x12 + 0x34 + 0x56 + 0x78, sum)
        assertArrayEquals(byteArrayOf(0, 0, 0, 0), secret)

        val secret2 = byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())
        assertThrows(IllegalStateException::class.java) {
            SecretBufferGuard.useAndZero(secret2) {
                throw IllegalStateException("simulated vault open error")
            }
        }
        assertArrayEquals(byteArrayOf(0, 0, 0, 0), secret2)
    }

    @Test
    fun zeroesCharArrayAndMatchesRustLowercaseHexEncoding() {
        val key = byteArrayOf(0x00, 0x0F, 0xA5.toByte(), 0xFF.toByte())
        val hexChars = SecretBufferGuard.toLowercaseHexChars(key)
        val result = SecretBufferGuard.useAndZeroChars(hexChars) { chars ->
            String(chars)
        }
        assertEquals("000fa5ff", result)
        assertArrayEquals(CharArray(8) { '\u0000' }, hexChars)
    }
}
