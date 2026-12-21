package dev.sealbox.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Unarchive
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.sealbox.android.service.ArchiveJobStatus
import uniffi.sealbox_ffi.FfiCodepage
import uniffi.sealbox_ffi.FfiConflictPolicy
import uniffi.sealbox_ffi.FfiDirItem
import uniffi.sealbox_ffi.FfiPreviewContent
import uniffi.sealbox_ffi.FfiSortColumn
import uniffi.sealbox_ffi.FfiSortOrder

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ArchiveBrowserScreen(
    state: ArchiveUiState,
    jobStatus: ArchiveJobStatus,
    onPickArchive: () -> Unit,
    onNavigateDir: (String) -> Unit,
    onNavigateUp: () -> Unit,
    onSearchChange: (String, Boolean) -> Unit,
    onSortChange: (FfiSortColumn, FfiSortOrder) -> Unit,
    onCodepageChange: (FfiCodepage) -> Unit,
    onLoadMore: () -> Unit,
    onToggleSelect: (UInt) -> Unit,
    onPreviewItem: (FfiDirItem, Boolean) -> Unit,
    onClosePreview: () -> Unit,
    onExtractArchive: (FfiConflictPolicy) -> Unit,
    onTestIntegrity: () -> Unit,
    onCancelJob: (String) -> Unit,
    onSubmitPassword: (String, Boolean) -> Unit,
    onDismissPassword: () -> Unit,
    onDismissError: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var showCodepageMenu by remember { mutableStateOf(false) }
    var showSortMenu by remember { mutableStateOf(false) }
    var showConflictDialog by remember { mutableStateOf(false) }

    Column(modifier = modifier.fillMaxSize()) {
        TopAppBar(
            title = {
                Column {
                    Text(
                        text = state.sourceLabel ?: "SealBox (${state.flavor.editionName.uppercase()})",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    val summary = state.summary
                    if (summary != null) {
                        Text(
                            text = "${summary.formatName.uppercase()} • ${summary.entryCount} items • ${formatBytes(summary.totalUncompressedSize)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            },
            actions = {
                if (state.summary != null) {
                    IconButton(onClick = { showConflictDialog = true }) {
                        Icon(Icons.Default.Unarchive, contentDescription = "Extract")
                    }
                    IconButton(onClick = onTestIntegrity) {
                        Icon(Icons.Default.VerifiedUser, contentDescription = "Test integrity")
                    }
                }
                IconButton(onClick = onPickArchive) {
                    Icon(Icons.Default.FolderOpen, contentDescription = "Open archive")
                }
            },
        )

        JobProgressBanner(jobStatus = jobStatus, onCancelJob = onCancelJob)

        if (state.errorMessage != null) {
            Surface(
                color = MaterialTheme.colorScheme.errorContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = state.errorMessage,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(onClick = onDismissError) {
                        Icon(Icons.Default.Close, contentDescription = "Dismiss error")
                    }
                }
            }
        }

        if (state.summary == null && !state.isLoading) {
            EmptyArchiveLanding(
                editionName = state.flavor.editionName,
                enableUnrar = state.flavor.enableUnrar,
                onPickArchive = onPickArchive,
            )
        } else {
            // Search + Sort + Codepage control bar
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = state.searchQuery,
                    onValueChange = { onSearchChange(it, state.globalSearch) },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                    placeholder = { Text("Filter entries...") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                FilterChip(
                    selected = state.globalSearch,
                    onClick = { onSearchChange(state.searchQuery, !state.globalSearch) },
                    label = { Text("All") },
                )
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Box {
                    AssistChip(
                        onClick = { showSortMenu = true },
                        label = { Text("Sort: ${state.sortColumn.name} ${state.sortOrder.name}") },
                    )
                    DropdownMenu(expanded = showSortMenu, onDismissRequest = { showSortMenu = false }) {
                        FfiSortColumn.entries.forEach { col ->
                            DropdownMenuItem(
                                text = { Text(col.name) },
                                onClick = {
                                    val nextOrder = if (state.sortColumn == col && state.sortOrder == FfiSortOrder.ASC) {
                                        FfiSortOrder.DESC
                                    } else {
                                        FfiSortOrder.ASC
                                    }
                                    onSortChange(col, nextOrder)
                                    showSortMenu = false
                                },
                            )
                        }
                    }
                }

                Box {
                    AssistChip(
                        onClick = { showCodepageMenu = true },
                        label = { Text("CP: ${state.codepage.name}") },
                    )
                    DropdownMenu(expanded = showCodepageMenu, onDismissRequest = { showCodepageMenu = false }) {
                        FfiCodepage.entries.forEach { cp ->
                            DropdownMenuItem(
                                text = { Text(cp.name) },
                                onClick = {
                                    onCodepageChange(cp)
                                    showCodepageMenu = false
                                },
                            )
                        }
                    }
                }
            }

            // Breadcrumbs
            if (state.breadcrumbs.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 12.dp, vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (state.currentDir.isNotEmpty()) {
                        IconButton(onClick = onNavigateUp, modifier = Modifier.size(32.dp)) {
                            Icon(Icons.Default.ArrowUpward, contentDescription = "Up")
                        }
                    }
                    state.breadcrumbs.forEach { crumb ->
                        AssistChip(
                            onClick = { onNavigateDir(crumb.path) },
                            label = { Text(crumb.label.ifBlank { "/" }) },
                        )
                    }
                }
            }

            if (state.isLoading) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            // Paginated Rust VirtualTree rows
            LazyColumn(
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(bottom = 24.dp),
            ) {
                items(
                    items = state.visibleItems,
                    key = { "${it.fullPath}:${it.entryIndex ?: -1}" },
                ) { item ->
                    ArchiveRowItem(
                        item = item,
                        isSelected = item.entryIndex != null && item.entryIndex in state.selectedEntryIndices,
                        onToggleSelect = { item.entryIndex?.let(onToggleSelect) },
                        onClick = {
                            if (item.isDir) {
                                onNavigateDir(item.fullPath)
                            } else {
                                onPreviewItem(item, false)
                            }
                        },
                    )
                    HorizontalDivider()
                }

                if (state.hasMorePages) {
                    item(key = "__load_more__") {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(16.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            OutlinedButton(onClick = onLoadMore) {
                                Text("Load more (${state.visibleItems.size} / ${state.totalFilteredCount})")
                            }
                        }
                    }
                }
            }
        }
    }

    if (showConflictDialog) {
        ExtractConflictDialog(
            onSelectPolicy = { policy ->
                showConflictDialog = false
                onExtractArchive(policy)
            },
            onDismiss = { showConflictDialog = false },
        )
    }

    state.passwordPrompt?.let { prompt ->
        ArchivePasswordDialog(
            prompt = prompt,
            onSubmit = onSubmitPassword,
            onDismiss = onDismissPassword,
        )
    }

    if (state.previewState !is PreviewUiState.Closed) {
        EntryPreviewDialog(
            previewState = state.previewState,
            onDismiss = onClosePreview,
        )
    }
}

@Composable
private fun ArchiveRowItem(
    item: FfiDirItem,
    isSelected: Boolean,
    onToggleSelect: () -> Unit,
    onClick: () -> Unit,
) {
    ListItem(
        modifier = Modifier.clickable(onClick = onClick),
        leadingContent = {
            Icon(
                imageVector = if (item.isDir) Icons.Default.Folder else Icons.Default.Description,
                contentDescription = null,
                tint = if (item.isDir) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
        },
        headlineContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = item.name,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (item.isEncrypted) {
                    Spacer(Modifier.width(6.dp))
                    Icon(
                        imageVector = Icons.Default.Lock,
                        contentDescription = "Encrypted",
                        modifier = Modifier.size(16.dp),
                        tint = MaterialTheme.colorScheme.tertiary,
                    )
                }
            }
        },
        supportingContent = {
            if (!item.isDir) {
                Text(
                    text = "${formatBytes(item.sizeBytes)} (packed ${formatBytes(item.packedBytes)})",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        },
        trailingContent = {
            if (item.entryIndex != null) {
                Checkbox(checked = isSelected, onCheckedChange = { onToggleSelect() })
            }
        },
    )
}

@Composable
private fun JobProgressBanner(
    jobStatus: ArchiveJobStatus,
    onCancelJob: (String) -> Unit,
) {
    when (jobStatus) {
        is ArchiveJobStatus.Running -> {
            Surface(
                color = MaterialTheme.colorScheme.secondaryContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = "${jobStatus.kind.name}: ${jobStatus.label}",
                            style = MaterialTheme.typography.labelLarge,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = { onCancelJob(jobStatus.jobId) }) {
                            Text("Cancel")
                        }
                    }
                    if (jobStatus.totalBytes > 0UL) {
                        val frac = (jobStatus.completedBytes.toDouble() / jobStatus.totalBytes.toDouble())
                            .toFloat()
                            .coerceIn(0f, 1f)
                        LinearProgressIndicator(progress = { frac }, modifier = Modifier.fillMaxWidth())
                    } else {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                    if (jobStatus.currentEntry.isNotBlank()) {
                        Text(
                            text = jobStatus.currentEntry,
                            style = MaterialTheme.typography.bodySmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }

        is ArchiveJobStatus.Succeeded -> {
            Surface(color = MaterialTheme.colorScheme.primaryContainer, modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = jobStatus.message,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }

        is ArchiveJobStatus.Failed -> {
            Surface(color = MaterialTheme.colorScheme.errorContainer, modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = jobStatus.message,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }

        is ArchiveJobStatus.Cancelled -> {
            Surface(color = MaterialTheme.colorScheme.surfaceVariant, modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Archive task cancelled.",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }

        ArchiveJobStatus.Idle -> Unit
    }
}

@Composable
private fun EmptyArchiveLanding(
    editionName: String,
    enableUnrar: Boolean,
    onPickArchive: () -> Unit,
) {
    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.padding(24.dp),
        ) {
            Icon(
                imageVector = Icons.Default.FolderOpen,
                contentDescription = null,
                modifier = Modifier.size(64.dp),
                tint = MaterialTheme.colorScheme.primary,
            )
            Spacer(Modifier.height(12.dp))
            Text("Open an Archive", style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(6.dp))
            Text(
                text = "Zero-copy SAF streaming via native 7-Zip-zstd ($editionName, UnRAR=${if (enableUnrar) "ON" else "OFF"}).",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(16.dp))
            Button(onClick = onPickArchive) {
                Text("Select Archive")
            }
        }
    }
}

@Composable
private fun ExtractConflictDialog(
    onSelectPolicy: (FfiConflictPolicy) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Conflict Policy") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Choose how existing destination files should be handled:")
                OutlinedButton(
                    onClick = { onSelectPolicy(FfiConflictPolicy.AUTO_RENAME) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Auto-Rename (Recommended)") }
                OutlinedButton(
                    onClick = { onSelectPolicy(FfiConflictPolicy.SKIP) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Skip Existing") }
                OutlinedButton(
                    onClick = { onSelectPolicy(FfiConflictPolicy.OVERWRITE_OLDER) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Overwrite Older") }
                OutlinedButton(
                    onClick = { onSelectPolicy(FfiConflictPolicy.OVERWRITE) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Overwrite All") }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@Composable
private fun ArchivePasswordDialog(
    prompt: PasswordPromptState,
    onSubmit: (String, Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    var password by remember { mutableStateOf("") }
    var saveToVault by remember { mutableStateOf(true) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Password Required") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = if (prompt.isRetryAfterInvalid) {
                        "Invalid password for ${prompt.archiveLabel}. Please retry:"
                    } else {
                        "Enter password for ${prompt.archiveLabel}:"
                    },
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    label = { Text("Password") },
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = saveToVault, onCheckedChange = { saveToVault = it })
                    Text("Save to encrypted vault on success")
                }
            }
        },
        confirmButton = {
            Button(onClick = { onSubmit(password, saveToVault) }) { Text("Unlock") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@Composable
private fun EntryPreviewDialog(
    previewState: PreviewUiState,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            val title = when (previewState) {
                is PreviewUiState.Loading -> previewState.entryName
                is PreviewUiState.Loaded -> previewState.entryName
                is PreviewUiState.Error -> previewState.entryName
                PreviewUiState.Closed -> ""
            }
            Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis)
        },
        text = {
            when (previewState) {
                is PreviewUiState.Loading -> {
                    Box(modifier = Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator()
                    }
                }
                is PreviewUiState.Error -> Text(previewState.message, color = MaterialTheme.colorScheme.error)
                is PreviewUiState.Loaded -> {
                    when (val content = previewState.content) {
                        is FfiPreviewContent.Text -> {
                            Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                                Text(
                                    text = "Encoding: ${content.text.encodingUsed} • Lines: ${content.text.lineCount}" +
                                        if (content.text.truncated) " (truncated)" else "",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    text = content.text.content,
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }
                        is FfiPreviewContent.Hex -> {
                            Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                                content.hex.lines.take(128).forEach { line ->
                                    Text(
                                        text = "${line.offset.toString(16).padStart(8, '0')}  ${line.hex}  ${line.ascii}",
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                            }
                        }
                        is FfiPreviewContent.Image -> {
                            Text(
                                "Image ${content.image.originalWidth}×${content.image.originalHeight} (${content.image.formatName}). Switch to the Gallery tab for pinch-zoom continuous viewing.",
                            )
                        }
                        is FfiPreviewContent.ExternalOnly -> {
                            Text(
                                "External-only file (.${content.extension}, ${formatBytes(content.size)}). Extract to open with a system app.",
                            )
                        }
                    }
                }
                PreviewUiState.Closed -> Unit
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        },
    )
}

internal fun formatBytes(bytes: ULong): String {
    val v = bytes.toDouble()
    return when {
        v < 1024.0 -> "$bytes B"
        v < 1024.0 * 1024.0 -> String.format("%.1f KiB", v / 1024.0)
        v < 1024.0 * 1024.0 * 1024.0 -> String.format("%.1f MiB", v / (1024.0 * 1024.0))
        else -> String.format("%.2f GiB", v / (1024.0 * 1024.0 * 1024.0))
    }
}
