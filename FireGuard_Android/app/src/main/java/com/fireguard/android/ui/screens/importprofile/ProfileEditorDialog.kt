package com.fireguard.android.ui.screens.importprofile

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SecondaryTabRow
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.fireguard.android.core.model.WgProfile
import com.fireguard.android.core.parser.WgQuickParser
import com.fireguard.android.ui.theme.FireGuardRed

@Composable
fun ProfileEditorDialog(
    initialProfile: WgProfile? = null,
    onDismiss: () -> Unit,
    onSave: (WgProfile) -> Unit
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    var name by remember { mutableStateOf(initialProfile?.name ?: "New FireGuard Profile") }

    // [Interface]
    var privateKey by remember { mutableStateOf(initialProfile?.privateKey ?: "") }
    var address by remember { mutableStateOf(initialProfile?.address ?: "10.8.0.2/24") }
    var dns by remember { mutableStateOf(initialProfile?.dns ?: "1.1.1.1, 8.8.8.8") }
    var mtu by remember { mutableStateOf(initialProfile?.mtu?.toString() ?: "1280") }

    // [Peer]
    var publicKey by remember { mutableStateOf(initialProfile?.publicKey ?: "") }
    var presharedKey by remember { mutableStateOf(initialProfile?.presharedKey ?: "") }
    var endpointHost by remember { mutableStateOf(initialProfile?.endpointHost ?: "") }
    var endpointPort by remember { mutableStateOf(initialProfile?.endpointPort?.toString() ?: "51820") }
    var allowedIps by remember { mutableStateOf(initialProfile?.allowedIps ?: "0.0.0.0/0") }

    // AmneziaWG
    var isAmnezia by remember { mutableStateOf(initialProfile?.isAmnezia ?: false) }
    var jc by remember { mutableStateOf(initialProfile?.jc?.toString() ?: "4") }
    var jmin by remember { mutableStateOf(initialProfile?.jmin?.toString() ?: "40") }
    var jmax by remember { mutableStateOf(initialProfile?.jmax?.toString() ?: "70") }
    var s1 by remember { mutableStateOf(initialProfile?.s1?.toString() ?: "15") }
    var s2 by remember { mutableStateOf(initialProfile?.s2?.toString() ?: "25") }
    var h1 by remember { mutableStateOf(initialProfile?.h1?.toString() ?: "1") }
    var h2 by remember { mutableStateOf(initialProfile?.h2?.toString() ?: "2") }
    var h3 by remember { mutableStateOf(initialProfile?.h3?.toString() ?: "3") }
    var h4 by remember { mutableStateOf(initialProfile?.h4?.toString() ?: "4") }

    // Raw .conf tab
    var rawConfText by remember {
        mutableStateOf(
            if (initialProfile != null) WgQuickParser.toConf(initialProfile) else ""
        )
    }

    var errorMessage by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                if (initialProfile == null) "Create Profile" else "Edit Profile",
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(420.dp)
            ) {
                SecondaryTabRow(selectedTabIndex = selectedTab) {
                    Tab(
                        selected = selectedTab == 0,
                        onClick = {
                            if (selectedTab == 1 && rawConfText.isNotBlank()) {
                                WgQuickParser.parseConf(rawConfText, name).onSuccess { p ->
                                    privateKey = p.privateKey
                                    address = p.address
                                    dns = p.dns
                                    mtu = p.mtu.toString()
                                    publicKey = p.publicKey
                                    presharedKey = p.presharedKey ?: ""
                                    endpointHost = p.endpointHost
                                    endpointPort = p.endpointPort.toString()
                                    allowedIps = p.allowedIps
                                    isAmnezia = p.isAmnezia
                                    jc = p.jc.toString()
                                    jmin = p.jmin.toString()
                                    jmax = p.jmax.toString()
                                    s1 = p.s1.toString()
                                    s2 = p.s2.toString()
                                    h1 = p.h1.toString()
                                    h2 = p.h2.toString()
                                    h3 = p.h3.toString()
                                    h4 = p.h4.toString()
                                }
                            }
                            selectedTab = 0
                        },
                        text = { Text("Visual Fields") }
                    )
                    Tab(
                        selected = selectedTab == 1,
                        onClick = {
                            // Sync visual fields to raw conf
                            val temp = WgProfile(
                                name = name,
                                privateKey = privateKey,
                                address = address,
                                dns = dns,
                                mtu = mtu.toIntOrNull() ?: 1280,
                                publicKey = publicKey,
                                presharedKey = presharedKey.takeIf { it.isNotBlank() },
                                endpointHost = endpointHost,
                                endpointPort = endpointPort.toIntOrNull() ?: 51820,
                                allowedIps = allowedIps,
                                isAmnezia = isAmnezia,
                                jc = jc.toIntOrNull() ?: 4,
                                jmin = jmin.toIntOrNull() ?: 40,
                                jmax = jmax.toIntOrNull() ?: 70,
                                s1 = s1.toIntOrNull() ?: 15,
                                s2 = s2.toIntOrNull() ?: 25,
                                h1 = h1.toLongOrNull() ?: 1L,
                                h2 = h2.toLongOrNull() ?: 2L,
                                h3 = h3.toLongOrNull() ?: 3L,
                                h4 = h4.toLongOrNull() ?: 4L
                            )
                            rawConfText = WgQuickParser.toConf(temp)
                            selectedTab = 1
                        },
                        text = { Text("Raw .conf") }
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))

                if (errorMessage != null) {
                    Text(
                        text = errorMessage!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(bottom = 6.dp)
                    )
                }

                if (selectedTab == 0) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = name,
                            onValueChange = { name = it },
                            label = { Text("Profile Name") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = privateKey,
                            onValueChange = { privateKey = it },
                            label = { Text("Private Key") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = address,
                            onValueChange = { address = it },
                            label = { Text("Interface Address (e.g. 10.8.0.2/24)") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = dns,
                            onValueChange = { dns = it },
                            label = { Text("DNS (e.g. 1.1.1.1, 8.8.8.8)") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = mtu,
                            onValueChange = { mtu = it },
                            label = { Text("MTU (clamped to 1280)") },
                            modifier = Modifier.fillMaxWidth()
                        )

                        Text("Peer Settings", fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 8.dp))

                        OutlinedTextField(
                            value = publicKey,
                            onValueChange = { publicKey = it },
                            label = { Text("Peer Public Key") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = endpointHost,
                                onValueChange = { endpointHost = it },
                                label = { Text("Endpoint Host/IP") },
                                modifier = Modifier.weight(2f)
                            )
                            OutlinedTextField(
                                value = endpointPort,
                                onValueChange = { endpointPort = it },
                                label = { Text("Port") },
                                modifier = Modifier.weight(1f)
                            )
                        }
                        OutlinedTextField(
                            value = presharedKey,
                            onValueChange = { presharedKey = it },
                            label = { Text("Preshared Key (Optional)") },
                            modifier = Modifier.fillMaxWidth()
                        )

                        // AmneziaWG DPI Obfuscation Toggle
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 8.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("AmneziaWG Obfuscation (AWG)", fontWeight = FontWeight.Bold)
                                Text(
                                    "Bypasses Iranian carrier DPI packet inspection (Jc, S1, H1-H4)",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Switch(
                                checked = isAmnezia,
                                onCheckedChange = { isAmnezia = it },
                                colors = SwitchDefaults.colors(checkedThumbColor = FireGuardRed, checkedTrackColor = FireGuardRed.copy(alpha = 0.3f))
                            )
                        }

                        if (isAmnezia) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedTextField(value = jc, onValueChange = { jc = it }, label = { Text("Jc") }, modifier = Modifier.weight(1f))
                                OutlinedTextField(value = jmin, onValueChange = { jmin = it }, label = { Text("Jmin") }, modifier = Modifier.weight(1f))
                                OutlinedTextField(value = jmax, onValueChange = { jmax = it }, label = { Text("Jmax") }, modifier = Modifier.weight(1f))
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedTextField(value = s1, onValueChange = { s1 = it }, label = { Text("S1") }, modifier = Modifier.weight(1f))
                                OutlinedTextField(value = s2, onValueChange = { s2 = it }, label = { Text("S2") }, modifier = Modifier.weight(1f))
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedTextField(value = h1, onValueChange = { h1 = it }, label = { Text("H1") }, modifier = Modifier.weight(1f))
                                OutlinedTextField(value = h2, onValueChange = { h2 = it }, label = { Text("H2") }, modifier = Modifier.weight(1f))
                                OutlinedTextField(value = h3, onValueChange = { h3 = it }, label = { Text("H3") }, modifier = Modifier.weight(1f))
                                OutlinedTextField(value = h4, onValueChange = { h4 = it }, label = { Text("H4") }, modifier = Modifier.weight(1f))
                            }
                        }
                    }
                } else {
                    OutlinedTextField(
                        value = rawConfText,
                        onValueChange = { rawConfText = it },
                        modifier = Modifier.fillMaxSize(),
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace)
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    if (selectedTab == 1) {
                        WgQuickParser.parseConf(rawConfText, name).onSuccess { parsed ->
                            onSave(parsed)
                        }.onFailure { e ->
                            errorMessage = e.message ?: "Invalid .conf format"
                        }
                    } else {
                        val profile = WgProfile(
                            id = initialProfile?.id ?: java.util.UUID.randomUUID().toString(),
                            name = name,
                            privateKey = privateKey.trim(),
                            address = address.trim(),
                            dns = dns.trim(),
                            mtu = minOf(mtu.toIntOrNull() ?: 1280, 1280),
                            publicKey = publicKey.trim(),
                            presharedKey = presharedKey.trim().takeIf { it.isNotBlank() },
                            endpointHost = endpointHost.trim(),
                            endpointPort = endpointPort.toIntOrNull() ?: 51820,
                            allowedIps = allowedIps.trim(),
                            isAmnezia = isAmnezia,
                            jc = jc.toIntOrNull() ?: 4,
                            jmin = jmin.toIntOrNull() ?: 40,
                            jmax = jmax.toIntOrNull() ?: 70,
                            s1 = s1.toIntOrNull() ?: 15,
                            s2 = s2.toIntOrNull() ?: 25,
                            h1 = h1.toLongOrNull() ?: 1L,
                            h2 = h2.toLongOrNull() ?: 2L,
                            h3 = h3.toLongOrNull() ?: 3L,
                            h4 = h4.toLongOrNull() ?: 4L
                        )
                        val err = profile.validate()
                        if (err != null) {
                            errorMessage = err
                        } else {
                            onSave(profile)
                        }
                    }
                },
                colors = ButtonDefaults.buttonColors(containerColor = FireGuardRed)
            ) {
                Text("Save Profile")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}
