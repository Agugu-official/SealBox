package dev.sealbox.android.saf

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SafNameSanitizerTest {

    @Test
    fun stripsPathSeparatorsAndTraversalSegments() {
        assertEquals("payload.7z", SafNameSanitizer.sanitizeDisplayName("../../evil/payload.7z"))
        assertEquals("secret.zip", SafNameSanitizer.sanitizeDisplayName("C:\\Users\\Alice\\secret.zip"))
        assertEquals("archive.bin", SafNameSanitizer.sanitizeDisplayName("../.."))
        assertEquals("archive.bin", SafNameSanitizer.sanitizeDisplayName("///"))
    }

    @Test
    fun removesControlCharsAndUnicodeBidiSpoofing() {
        val spoofed = "invoice_\u202Egpj.exe"
        val sanitized = SafNameSanitizer.sanitizeDisplayName(spoofed)
        assertFalse(sanitized.contains('\u202E'))
        assertEquals("invoice_gpj.exe", sanitized)

        val withNullAndNewline = "report\u0000\r\n.7z"
        assertEquals("report.7z", SafNameSanitizer.sanitizeDisplayName(withNullAndNewline))
    }

    @Test
    fun prefixesCrossPlatformReservedDeviceNames() {
        assertEquals("_CON.7z", SafNameSanitizer.sanitizeDisplayName("CON.7z"))
        assertEquals("_nul", SafNameSanitizer.sanitizeDisplayName("nul"))
        assertEquals("_LPT1.zip", SafNameSanitizer.sanitizeDisplayName("LPT1.zip"))
    }

    @Test
    fun fallsBackOnBlankNullOrDotOnlyInputs() {
        assertEquals("archive.bin", SafNameSanitizer.sanitizeDisplayName(null))
        assertEquals("archive.bin", SafNameSanitizer.sanitizeDisplayName("   "))
        assertEquals("archive.bin", SafNameSanitizer.sanitizeDisplayName("..."))
        assertEquals("fallback.7z", SafNameSanitizer.sanitizeDisplayName("", fallback = "fallback.7z"))
    }

    @Test
    fun truncatesOverlongNamesWhilePreservingExtension() {
        val longStem = "a".repeat(300)
        val sanitized = SafNameSanitizer.sanitizeDisplayName("$longStem.cb7")
        assertEquals(255, sanitized.length)
        assertTrue(sanitized.endsWith(".cb7"))
    }
}
