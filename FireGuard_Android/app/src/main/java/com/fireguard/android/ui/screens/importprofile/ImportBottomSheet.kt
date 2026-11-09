package com.fireguard.android.ui.screens.importprofile

import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.FileOpen
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.fireguard.android.core.model.WgProfile
import com.fireguard.android.core.parser.WgQuickParser
import com.fireguard.android.ui.theme.FireGuardRed
import kotlinx.coroutines.launch
import java.io.BufferedReader
import java.io.InputStreamReader

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ImportBottomSheet(
    onDismiss: () -> Unit,
    onProfileImported: (WgProfile) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var showEditor by remember { mutableStateOf(false) }
    var showQrScanner by remember { mutableStateOf(false) }
    var importError by remember { mutableStateOf<String?>(null) }

    // File Picker for .conf files
    val filePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri != null) {
            try {
                context.contentResolver.openInputStream(uri)?.use { stream ->
                    val text = BufferedReader(InputStreamReader(stream)).readText()
                    val fileName = uri.lastPathSegment?.substringAfterLast('/')?.removeSuffix(".conf") ?: "Imported Tunnel"
                    WgQuickParser.parseConf(text, fileName).fold(
                        onSuccess = { profile ->
                            onProfileImported(profile)
                        },
                        onFailure = { err ->
                            importError = err.message ?: "Failed to parse .conf file"
                        }
                    )
                }
            } catch (e: Exception) {
                importError = "File read failed: ${e.message}"
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "Import Profile",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = "Select an import method for WireGuard or AmneziaWG (AWG) configuration",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            if (importError != null) {
                Text(
                    text = importError!!,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium
                )
            }

            Spacer(modifier = Modifier.height(4.dp))

            // Option 1: File picker for .conf
            ImportOptionRow(
                icon = Icons.Outlined.FileOpen,
                title = "Import from .conf File",
                subtitle = "Select a WireGuard or AmneziaWG configuration file",
                onClick = {
                    filePickerLauncher.launch("*/*")
                }
            )

            // Option 2: Paste from clipboard
            ImportOptionRow(
                icon = Icons.Outlined.ContentPaste,
                title = "Paste from Clipboard",
                subtitle = "Paste raw wg-quick text or awg:// link",
                onClick = {
                    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    val clip = clipboard.primaryClip?.getItemAt(0)?.text?.toString()
                    if (!clip.isNullOrBlank()) {
                        WgQuickParser.parseQrOrUri(clip).fold(
                            onSuccess = { profile ->
                                onProfileImported(profile)
                            },
                            onFailure = { err ->
                                importError = "Clipboard parse error: ${err.message}"
                            }
                        )
                    } else {
                        importError = "Clipboard is empty"
                    }
                }
            )

            // Option 3: In-app editor
            ImportOptionRow(
                icon = Icons.Outlined.Edit,
                title = "Create / In-App Editor",
                subtitle = "Manually configure WireGuard & AWG parameters",
                onClick = {
                    showEditor = true
                }
            )

            // Option 4: QR-code camera scanner
            ImportOptionRow(
                icon = Icons.Outlined.QrCodeScanner,
                title = "Scan QR Code",
                subtitle = "Point camera at a WireGuard or AWG QR code",
                onClick = {
                    showQrScanner = true
                }
            )

            Spacer(modifier = Modifier.height(16.dp))
        }
    }

    if (showEditor) {
        ProfileEditorDialog(
            initialProfile = null,
            onDismiss = { showEditor = false },
            onSave = { profile ->
                showEditor = false
                onProfileImported(profile)
            }
        )
    }

    if (showQrScanner) {
        QrScannerDialog(
            onDismiss = { showQrScanner = false },
            onProfileScanned = { profile ->
                showQrScanner = false
                onProfileImported(profile)
            }
        )
    }
}

@Composable
private fun ImportOptionRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = FireGuardRed.copy(alpha = 0.12f),
                modifier = Modifier.size(44.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        imageVector = icon,
                        contentDescription = title,
                        tint = FireGuardRed,
                        modifier = Modifier.size(24.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.width(16.dp))

            Column {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
