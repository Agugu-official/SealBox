package dev.sealbox.android.config

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FlavorConfigTest {

    @Test
    fun fullEditionEnablesUnrarAndOsiFormats() {
        val full = FlavorCapabilities.forEdition(enableUnrar = true)
        assertEquals("full", full.editionName)
        assertTrue(full.enableUnrar)
        assertTrue(full.isExtensionSupported("7z"))
        assertTrue(full.isExtensionSupported("zip"))
        assertTrue(full.isExtensionSupported("rar"))
        assertTrue(full.isExtensionSupported("cbr"))
        assertTrue(full.isExtensionSupported("cbz"))
        assertTrue(full.isExtensionSupported("cb7"))
        assertTrue(full.isFilenameSupported("backup.part1.rar"))
    }

    @Test
    fun fossEditionStrictlyDisablesUnrarWhilePreservingOsiFormats() {
        val foss = FlavorCapabilities.forEdition(enableUnrar = false)
        assertEquals("foss", foss.editionName)
        assertFalse(foss.enableUnrar)

        assertTrue(foss.isExtensionSupported("7z"))
        assertTrue(foss.isExtensionSupported("zip"))
        assertTrue(foss.isExtensionSupported("tar"))
        assertTrue(foss.isExtensionSupported("zst"))
        assertTrue(foss.isExtensionSupported("cbz"))
        assertTrue(foss.isExtensionSupported("cb7"))

        assertFalse(foss.isExtensionSupported("rar"))
        assertFalse(foss.isExtensionSupported(".RAR"))
        assertFalse(foss.isExtensionSupported("cbr"))
        assertFalse(foss.isExtensionSupported("r00"))
        assertFalse(foss.isFilenameSupported("manga.cbr"))
        assertFalse(foss.isFilenameSupported("archive.r12"))
        assertTrue(foss.isRarExtension("r09"))
    }
}
