package dev.sealbox.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.FolderCopy
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import uniffi.sealbox_ffi.FfiMergeStats
import uniffi.sealbox_ffi.FfiPasswordRecord
import uniffi.sealbox_ffi.FfiWebDavSyncConfig

data class VaultUiState(
    val isUnlocked: Boolean = false,
    val isBiometricAvailable: Boolean = false,
    val isBiometricEnrolled: Boolean = false,
    val records: List<FfiPasswordRecord> = emptyList(),
    val lastSyncStats: FfiMergeStats? = null,
    val syncStatusMessage: String? = null,
    val errorMessage: String? = null,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultScreen(
    state: VaultUiState,
    onUnlockBiometric: () -> Unit,
    onEnrollBiometric: () -> Unit,
    onUnlockPassphrase: (String) -> Unit,
    onLockVault: () -> Unit,
    onAddRecord: (label: String, secret: String, tags: List<String>, priority: Int) -> Unit,
    onDeleteRecordSoft: (Long) -> Unit,
    onRevealSecret: (Long) -> String?,
    onSyncSafFolder: () -> Unit,
    onSyncWebDav: (FfiWebDavSyncConfig, CharArray) -> Unit,
    modifier: Modifier = Modifier,
) {
    var showAddDialog by remember { mutableStateOf(false) }
    var showWebDavDialog by remember { mutableStateOf(false) }
    var revealedRecord by remember { mutableStateOf<Pair<String, String>?>(null) }

    Scaffold(
        modifier = modifier,
        topBar = {
            TopAppBar(
                title = { Text("Encrypted Password Vault") },
                actions = {
                    if (state.isUnlocked) {
                        IconButton(onClick = onSyncSafFolder) {
                            Icon(Icons.Default.FolderCopy, contentDescription = "Sync SAF Folder")
                        }
                        IconButton(onClick = { showWebDavDialog = true }) {
                            Icon(Icons.Default.CloudSync, contentDescription = "Sync WebDAV")
                        }
                        IconButton(onClick = onLockVault) {
                            Icon(Icons.Default.Lock, contentDescription = "Lock Vault")
                        }
                    }
                },
            )
        },
        floatingActionButton = {
            if (state.isUnlocked) {
                FloatingActionButton(onClick = { showAddDialog = true }) {
                    Icon(Icons.Default.Add, contentDescription = "Add Password")
                }
            }
        },
    ) { innerPadding ->
        if (!state.isUnlocked) {
            VaultLockedView(
                state = state,
                onUnlockBiometric = onUnlockBiometric,
                onEnrollBiometric = onEnrollBiometric,
                onUnlockPassphrase = onUnlockPassphrase,
                modifier = Modifier.padding(innerPadding),
            )
        } else {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                state.lastSyncStats?.let { stats ->
                    Card(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
                        Text(
                            text = "Last Sync: +${stats.inserted} new, ${stats.updatedLocal} local, ${stats.updatedRemote} remote, ${stats.tombstonesApplied} deleted",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(12.dp),
                        )
                    }
                }
                state.syncStatusMessage?.let { msg ->
                    Text(
                        text = msg,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    )
                }
                state.errorMessage?.let { err ->
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    )
                }

                LazyColumn(modifier = Modifier.weight(1f)) {
                    items(state.records, key = { it.id }) { rec ->
                        ListItem(
                            headlineContent = { Text(rec.label) },
                            supportingContent = {
                                val tags = if (rec.tags.isEmpty()) "no tags" else rec.tags.joinToString(", ")
                                Text("Priority ${rec.manualPriority} • Hits ${rec.successCount} • $tags")
                            },
                            trailingContent = {
                                Row {
                                    IconButton(onClick = {
                                        val secret = onRevealSecret(rec.id)
                                        if (secret != null) {
                                            revealedRecord = rec.label to secret
                                        }
                                    }) {
                                        Icon(Icons.Default.Visibility, contentDescription = "Reveal secret")
                                    }
                                    IconButton(onClick = { onDeleteRecordSoft(rec.id) }) {
                                        Icon(Icons.Default.Delete, contentDescription = "Soft delete")
                                    }
                                }
                            },
                        )
                        HorizontalDivider()
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        AddPasswordRecordDialog(
            onConfirm = { label, secret, tags, priority ->
                showAddDialog = false
                onAddRecord(label, secret, tags, priority)
            },
            onDismiss = { showAddDialog = false },
        )
    }

    if (showWebDavDialog) {
        WebDavSyncDialog(
            onSync = { cfg, pass ->
                showWebDavDialog = false
                onSyncWebDav(cfg, pass)
            },
            onDismiss = { showWebDavDialog = false },
        )
    }

    revealedRecord?.let { (label, secret) ->
        AlertDialog(
            onDismissRequest = { revealedRecord = null },
            title = { Text(label) },
            text = { Text(secret) },
            confirmButton = {
                TextButton(onClick = { revealedRecord = null }) { Text("Hide") }
            },
        )
    }
}

@Composable
private fun VaultLockedView(
    state: VaultUiState,
    onUnlockBiometric: () -> Unit,
    onEnrollBiometric: () -> Unit,
    onUnlockPassphrase: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var passphrase by remember { mutableStateOf("") }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(
            imageVector = Icons.Default.Fingerprint,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
        )
        Spacer(Modifier.height(12.dp))
        Text("SealBox Local Vault (.sbvault)", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(4.dp))
        Text(
            text = "Encrypted locally with Argon2id + AES-256-GCM. Keys never leave this device in plaintext.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(20.dp))

        if (state.isBiometricAvailable) {
            if (state.isBiometricEnrolled) {
                Button(onClick = onUnlockBiometric, modifier = Modifier.fillMaxWidth()) {
                    Text("Unlock with Biometrics")
                }
            } else {
                Button(onClick = onEnrollBiometric, modifier = Modifier.fillMaxWidth()) {
                    Text("Setup Biometric Keystore Vault")
                }
            }
            Spacer(Modifier.height(16.dp))
        }

        OutlinedTextField(
            value = passphrase,
            onValueChange = { passphrase = it },
            label = { Text("Or Master Passphrase") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(8.dp))
        OutlinedButton(
            onClick = {
                val p = passphrase
                passphrase = ""
                onUnlockPassphrase(p)
            },
            enabled = passphrase.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Unlock with Passphrase")
        }

        state.errorMessage?.let { err ->
            Spacer(Modifier.height(12.dp))
            Text(err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun AddPasswordRecordDialog(
    onConfirm: (String, String, List<String>, Int) -> Unit,
    onDismiss: () -> Unit,
) {
    var label by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    var tagsRaw by remember { mutableStateOf("") }
    var priorityRaw by remember { mutableStateOf("0") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add Archive Password") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = label, onValueChange = { label = it }, label = { Text("Label") }, singleLine = true)
                OutlinedTextField(
                    value = secret,
                    onValueChange = { secret = it },
                    label = { Text("Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                )
                OutlinedTextField(value = tagsRaw, onValueChange = { tagsRaw = it }, label = { Text("Tags (comma separated)") }, singleLine = true)
                OutlinedTextField(value = priorityRaw, onValueChange = { priorityRaw = it }, label = { Text("Priority") }, singleLine = true)
            }
        },
        confirmButton = {
            Button(
                enabled = label.isNotBlank() && secret.isNotEmpty(),
                onClick = {
                    val tags = tagsRaw.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    val prio = priorityRaw.toIntOrNull() ?: 0
                    onConfirm(label.trim(), secret, tags, prio)
                },
            ) { Text("Save") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@Composable
private fun WebDavSyncDialog(
    onSync: (FfiWebDavSyncConfig, CharArray) -> Unit,
    onDismiss: () -> Unit,
) {
    var endpoint by remember { mutableStateOf("https://") }
    var username by remember { mutableStateOf("") }
    var remotePath by remember { mutableStateOf("sealbox/default.sbvault") }
    var password by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("WebDAV Encrypted Sync") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = endpoint, onValueChange = { endpoint = it }, label = { Text("HTTPS Endpoint URL") }, singleLine = true)
                OutlinedTextField(value = username, onValueChange = { username = it }, label = { Text("Username") }, singleLine = true)
                OutlinedTextField(value = remotePath, onValueChange = { remotePath = it }, label = { Text("Remote .sbvault Path") }, singleLine = true)
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("WebDAV Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                )
            }
        },
        confirmButton = {
            Button(
                enabled = endpoint.startsWith("https://") && username.isNotBlank() && remotePath.isNotBlank(),
                onClick = {
                    val chars = password.toCharArray()
                    password = ""
                    onSync(FfiWebDavSyncConfig(endpoint.trim(), username.trim(), remotePath.trim()), chars)
                },
            ) { Text("Sync Now") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}
