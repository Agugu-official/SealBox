package dev.sealbox.android.ui

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.NavigateBefore
import androidx.compose.material.icons.automirrored.filled.NavigateNext
import androidx.compose.material.icons.filled.BrokenImage
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.dp
import dev.sealbox.android.gallery.ByteCappedLruCache
import dev.sealbox.android.gallery.RgbaBitmapDecoder
import uniffi.sealbox_ffi.FfiCancelToken
import uniffi.sealbox_ffi.FfiPreviewLimits

/**
 * In-archive continuous image viewer with 32 MiB byte-capped LRU bitmap cache,
 * async Rust-side decoding (`decodeThumbnail` + `previewEntry`), pinch-to-zoom, pan,
 * and double-tap zoom reset.
 */
@Composable
fun GalleryViewerScreen(
    imageEntryIndices: List<UInt>,
    previewLimits: FfiPreviewLimits,
    decodeThumbnail: suspend (entryIndex: UInt, maxW: UInt, maxH: UInt, limits: FfiPreviewLimits, cancel: FfiCancelToken) -> uniffi.sealbox_ffi.FfiDecodedImage?,
    decodeFullImage: suspend (entryIndex: UInt, limits: FfiPreviewLimits, cancel: FfiCancelToken) -> uniffi.sealbox_ffi.FfiDecodedImage?,
    modifier: Modifier = Modifier,
) {
    if (imageEntryIndices.isEmpty()) {
        Box(modifier = modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(
                    imageVector = Icons.Default.PhotoLibrary,
                    contentDescription = null,
                    modifier = Modifier.size(56.dp),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = "No previewable images in the active archive.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        return
    }

    val bitmapCache = remember { RgbaBitmapDecoder.newBitmapCache(ByteCappedLruCache.DEFAULT_MAX_BYTES) }
    DisposableEffect(Unit) {
        onDispose { bitmapCache.clear() }
    }

    var currentIndex by remember(imageEntryIndices) { mutableIntStateOf(0) }
    val safeIndex = currentIndex.coerceIn(0, imageEntryIndices.lastIndex)
    val activeEntryIndex = imageEntryIndices[safeIndex]

    var activeBitmap by remember(activeEntryIndex) { mutableStateOf<Bitmap?>(null) }
    var activeError by remember(activeEntryIndex) { mutableStateOf<String?>(null) }
    var scale by remember(activeEntryIndex) { mutableFloatStateOf(1f) }
    var offset by remember(activeEntryIndex) { mutableStateOf(Offset.Zero) }

    LaunchedEffect(activeEntryIndex) {
        val cacheKey = "full:$activeEntryIndex"
        val cached = bitmapCache.get(cacheKey)
        if (cached != null) {
            activeBitmap = cached
            activeError = null
            return@LaunchedEffect
        }

        val cancel = FfiCancelToken()
        try {
            val decoded = decodeFullImage(activeEntryIndex, previewLimits, cancel)
            if (decoded != null) {
                val bmp = RgbaBitmapDecoder.decode(decoded)
                bitmapCache.put(cacheKey, bmp)
                activeBitmap = bmp
                activeError = null
            } else {
                activeError = "Entry #$activeEntryIndex is not an image."
            }
        } catch (t: Throwable) {
            activeError = t.message ?: "Failed to decode image."
        } finally {
            cancel.close()
        }
    }

    Column(modifier = modifier.fillMaxSize().background(Color.Black)) {
        // Header bar with counter + cache telemetry
        Surface(color = Color.Black.copy(alpha = 0.72f), modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(
                    enabled = safeIndex > 0,
                    onClick = { currentIndex = (safeIndex - 1).coerceAtLeast(0) },
                ) {
                    Icon(Icons.AutoMirrored.Filled.NavigateBefore, contentDescription = "Previous", tint = Color.White)
                }
                Text(
                    text = "${safeIndex + 1} / ${imageEntryIndices.size}  (Cache ${bitmapCache.sizeBytes() / (1024 * 1024)} / 32 MiB)",
                    color = Color.White,
                    style = MaterialTheme.typography.labelLarge,
                    modifier = Modifier.weight(1f),
                )
                IconButton(
                    enabled = safeIndex < imageEntryIndices.lastIndex,
                    onClick = { currentIndex = (safeIndex + 1).coerceAtMost(imageEntryIndices.lastIndex) },
                ) {
                    Icon(Icons.AutoMirrored.Filled.NavigateNext, contentDescription = "Next", tint = Color.White)
                }
            }
        }

        // Pinch-to-zoom & pan main viewport
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .pointerInput(activeEntryIndex) {
                    detectTapGestures(
                        onDoubleTap = {
                            if (scale > 1.05f) {
                                scale = 1f
                                offset = Offset.Zero
                            } else {
                                scale = 2.5f
                            }
                        },
                    )
                }
                .pointerInput(activeEntryIndex) {
                    detectTransformGestures { _, pan, zoom, _ ->
                        val nextScale = (scale * zoom).coerceIn(1f, 6f)
                        scale = nextScale
                        offset = if (nextScale > 1f) {
                            Offset(offset.x + pan.x, offset.y + pan.y)
                        } else {
                            Offset.Zero
                        }
                    }
                },
            contentAlignment = Alignment.Center,
        ) {
            val bmp = activeBitmap
            when {
                bmp != null -> {
                    Image(
                        bitmap = bmp.asImageBitmap(),
                        contentDescription = "Archive image #$activeEntryIndex",
                        contentScale = ContentScale.Fit,
                        modifier = Modifier
                            .fillMaxSize()
                            .graphicsLayer(
                                scaleX = scale,
                                scaleY = scale,
                                translationX = offset.x,
                                translationY = offset.y,
                            ),
                    )
                }
                activeError != null -> {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(Icons.Default.BrokenImage, contentDescription = null, tint = Color.LightGray)
                        Spacer(Modifier.height(6.dp))
                        Text(activeError ?: "", color = Color.LightGray)
                    }
                }
                else -> CircularProgressIndicator(color = Color.White)
            }
        }

        // Thumbnail strip backed by the same 32 MiB byte-capped LRU cache
        LazyRow(
            modifier = Modifier
                .fillMaxWidth()
                .background(Color(0xFF121212))
                .padding(vertical = 8.dp),
            contentPadding = PaddingValues(horizontal = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            itemsIndexed(imageEntryIndices, key = { _, idx -> idx.toLong() }) { pos, entryIdx ->
                GalleryThumbnailTile(
                    entryIndex = entryIdx,
                    selected = pos == safeIndex,
                    cache = bitmapCache,
                    limits = previewLimits,
                    decodeThumbnail = decodeThumbnail,
                    onClick = { currentIndex = pos },
                )
            }
        }
    }
}

@Composable
private fun GalleryThumbnailTile(
    entryIndex: UInt,
    selected: Boolean,
    cache: ByteCappedLruCache<String, Bitmap>,
    limits: FfiPreviewLimits,
    decodeThumbnail: suspend (UInt, UInt, UInt, FfiPreviewLimits, FfiCancelToken) -> uniffi.sealbox_ffi.FfiDecodedImage?,
    onClick: () -> Unit,
) {
    val thumbKey = "thumb:$entryIndex"
    var thumbBitmap by remember(entryIndex) { mutableStateOf(cache.get(thumbKey)) }

    LaunchedEffect(entryIndex) {
        if (thumbBitmap != null) return@LaunchedEffect
        val cancel = FfiCancelToken()
        try {
            val decoded = decodeThumbnail(entryIndex, 192u, 192u, limits, cancel)
            if (decoded != null) {
                val bmp = RgbaBitmapDecoder.decode(decoded)
                cache.put(thumbKey, bmp)
                thumbBitmap = bmp
            }
        } catch (_: Throwable) {
            // Keep placeholder on individual thumbnail failure
        } finally {
            cancel.close()
        }
    }

    val borderColor = if (selected) MaterialTheme.colorScheme.primary else Color.DarkGray
    Box(
        modifier = Modifier
            .size(64.dp)
            .border(if (selected) 2.dp else 1.dp, borderColor)
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        val bmp = thumbBitmap
        if (bmp != null) {
            Image(
                bitmap = bmp.asImageBitmap(),
                contentDescription = "Thumbnail #$entryIndex",
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize(),
            )
        } else {
            Text(text = "#$entryIndex", color = Color.Gray, style = MaterialTheme.typography.labelSmall)
        }
    }
}
