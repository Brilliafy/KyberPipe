package org.kyberpipe.client.components

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.kyberpipe.client.utils.SettingsManager

/**
 * Unified Privacy, Transport & Mobile Battery settings card.
 *
 * Exposes only the three high-level architectural controls:
 * 1. Direct P2P Acceleration (LAN + NAT hole-punching vs relay-only)
 * 2. Tor Metadata Shield (embedded Arti Tor client hiding client IP from relays)
 * 3. Mobile Background Sync Policy (Adaptive Doze + Push-to-Wake vs Always-On)
 * Plus optional relay overrides (Custom HTTPS Relay URL / Personal Home-PC Relay).
 */
@Composable
internal fun SettingsPrivacyPowerSection(
    settings: SettingsManager,
    meshEndpointId: String,
    activePathDescription: String,
    onApplyMeshSettings: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme

    var directP2p by remember { mutableStateOf(settings.directP2pEnabled) }
    var torShield by remember { mutableStateOf(settings.torShieldEnabled) }
    var alwaysOn by remember { mutableStateOf(settings.alwaysOnLowLatency) }
    var customRelayUrl by remember { mutableStateOf(settings.customRelayUrl) }
    var personalRelayId by remember { mutableStateOf(settings.personalRelayEndpointId) }
    var showAdvancedRelays by remember { mutableStateOf(false) }

    Card(
        colors = CardDefaults.cardColors(containerColor = colors.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = "Mesh Transport & Privacy",
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                color = colors.primary
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "Active Path: $activePathDescription",
                fontSize = 12.sp,
                color = colors.onSurface.copy(alpha = 0.7f)
            )
            if (meshEndpointId.isNotEmpty()) {
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = "Node EndpointId: ${meshEndpointId.take(18)}...",
                    fontSize = 11.sp,
                    color = colors.onSurface.copy(alpha = 0.55f)
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            // 1. Direct P2P Acceleration
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                    Text(
                        text = "Direct P2P Acceleration",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.onSurface
                    )
                    Text(
                        text = "Direct QUIC hole-punching & on-demand HMAC LAN lookup. Disable to route via relays only.",
                        fontSize = 11.sp,
                        color = colors.onSurface.copy(alpha = 0.65f)
                    )
                }
                Switch(
                    checked = directP2p,
                    onCheckedChange = {
                        directP2p = it
                        settings.directP2pEnabled = it
                        onApplyMeshSettings()
                    }
                )
            }

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 10.dp),
                color = colors.onSurface.copy(alpha = 0.08f)
            )

            // 2. Tor Metadata Shield
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                    Text(
                        text = "Tor Metadata Shield",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.onSurface
                    )
                    Text(
                        text = "Tunnel relay connections through embedded Arti Tor so relays never learn your IP address.",
                        fontSize = 11.sp,
                        color = colors.onSurface.copy(alpha = 0.65f)
                    )
                }
                Switch(
                    checked = torShield,
                    onCheckedChange = {
                        torShield = it
                        settings.torShieldEnabled = it
                        onApplyMeshSettings()
                    }
                )
            }

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 10.dp),
                color = colors.onSurface.copy(alpha = 0.08f)
            )

            // 3. Mobile Background Sync Policy
            Text(
                text = "Mobile Background Sync Policy",
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.onSurface
            )
            Spacer(modifier = Modifier.height(4.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                RadioButton(
                    selected = !alwaysOn,
                    onClick = {
                        alwaysOn = false
                        settings.alwaysOnLowLatency = false
                        onApplyMeshSettings()
                    }
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Adaptive Doze + Push-to-Wake (Battery Saver)",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = colors.onSurface
                    )
                    Text(
                        text = "Suspends idle UDP keepalives in Doze and wakes on push/user activity.",
                        fontSize = 11.sp,
                        color = colors.onSurface.copy(alpha = 0.65f)
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                RadioButton(
                    selected = alwaysOn,
                    onClick = {
                        alwaysOn = true
                        settings.alwaysOnLowLatency = true
                        onApplyMeshSettings()
                    }
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Always-On Low Latency",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = colors.onSurface
                    )
                    Text(
                        text = "Keeps live QUIC session warm continuously for instant desktop sync.",
                        fontSize = 11.sp,
                        color = colors.onSurface.copy(alpha = 0.65f)
                    )
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            TextButton(
                onClick = { showAdvancedRelays = !showAdvancedRelays },
                contentPadding = PaddingValues(horizontal = 4.dp, vertical = 2.dp)
            ) {
                Text(
                    text = if (showAdvancedRelays) "Hide Relay Overrides" else "Custom & Home-Node Relay Overrides",
                    fontSize = 12.sp
                )
            }

            if (showAdvancedRelays) {
                Spacer(modifier = Modifier.height(6.dp))
                OutlinedTextField(
                    value = customRelayUrl,
                    onValueChange = { customRelayUrl = it },
                    label = { Text("Custom HTTPS Relay URL (optional)") },
                    placeholder = { Text("https://relay.example.com") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = personalRelayId,
                    onValueChange = { personalRelayId = it },
                    label = { Text("Personal Home-Node Blind Relay EndpointId (optional)") },
                    placeholder = { Text("Hex/base32 iroh EndpointId of your always-on PC") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                val ctx = androidx.compose.ui.platform.LocalContext.current
                Button(
                    onClick = {
                        val trimmedRelay = customRelayUrl.trim()
                        val trimmedPersonal = personalRelayId.trim()
                        if (!org.kyberpipe.client.PairingManager.isValidRelayUrl(trimmedRelay)) {
                            android.widget.Toast.makeText(
                                ctx,
                                "Invalid relay URL: must be public HTTPS without credentials or local targets",
                                android.widget.Toast.LENGTH_LONG,
                            ).show()
                            return@Button
                        }
                        if (trimmedPersonal.isNotEmpty() && !trimmedPersonal.all { it.isLetterOrDigit() || it == '-' || it == '_' }) {
                            android.widget.Toast.makeText(
                                ctx,
                                "Invalid Personal Home-Node EndpointId format",
                                android.widget.Toast.LENGTH_LONG,
                            ).show()
                            return@Button
                        }
                        settings.customRelayUrl = trimmedRelay
                        settings.personalRelayEndpointId = trimmedPersonal
                        onApplyMeshSettings()
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Apply Relay Settings")
                }
            }
        }
    }
}
