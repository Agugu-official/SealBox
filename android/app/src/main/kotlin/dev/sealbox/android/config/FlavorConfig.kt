package dev.sealbox.android.config

import dev.sealbox.android.BuildConfig

/**
 * Runtime representation of the active Gradle edition flavor (`full` vs `foss`),
 * strictly aligned with native `SEALBOX_ENABLE_UNRAR` and `sealbox-ffi --features foss`.
 */
data class FlavorCapabilities(
    val editionName: String,
    val enableUnrar: Boolean,
) {
    val supportedExtensions: Set<String> = if (enableUnrar) {
        BASE_OSI_EXTENSIONS + UNRAR_EXTENSIONS
    } else {
        BASE_OSI_EXTENSIONS
    }

    fun isExtensionSupported(extension: String): Boolean {
        val normalized = extension.trim().trimStart('.').lowercase()
        if (normalized.isEmpty()) return false
        return normalized in supportedExtensions
    }

    fun isRarExtension(extension: String): Boolean {
        val normalized = extension.trim().trimStart('.').lowercase()
        return normalized in UNRAR_EXTENSIONS || RAR_PART_REGEX.matches(normalized)
    }

    fun isFilenameSupported(fileName: String): Boolean {
        val ext = fileName.substringAfterLast('.', missingDelimiterValue = "").lowercase()
        if (ext.isEmpty()) return true // Let native magic-byte discovery inspect extensionless files
        if (!enableUnrar && isRarExtension(ext)) return false
        return ext in supportedExtensions
    }

    companion object {
        private val BASE_OSI_EXTENSIONS: Set<String> = setOf(
            "7z", "zip", "tar", "gz", "tgz", "xz", "txz", "bz2", "tbz2",
            "zst", "tzst", "lz4", "lzma", "cab", "iso", "cbz", "cb7", "cbt",
            "apk", "jar", "epub", "001",
        )

        private val UNRAR_EXTENSIONS: Set<String> = setOf(
            "rar", "cbr", "rev", "r00", "r01", "r02",
        )

        private val RAR_PART_REGEX = Regex("^r\\d{2}$")

        fun current(): FlavorCapabilities = FlavorCapabilities(
            editionName = BuildConfig.EDITION_NAME,
            enableUnrar = BuildConfig.ENABLE_UNRAR,
        )

        fun forEdition(enableUnrar: Boolean): FlavorCapabilities = FlavorCapabilities(
            editionName = if (enableUnrar) "full" else "foss",
            enableUnrar = enableUnrar,
        )
    }
}
