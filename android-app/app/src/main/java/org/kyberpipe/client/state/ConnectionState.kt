package org.kyberpipe.client.state

import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kyberpipe.client.PairingManager
import org.kyberpipe.client.service.KyberPipePollEngine
import org.kyberpipe.client.utils.SettingsManager

/**
 * `useConnectionState` — the connection feature state (audit #8 follow-up,
 * structural decomposition). Owns the connectivity state machine (status /
 * method / color), iroh mesh path diagnostics, the ambient light sensor, and the
 * POLL slice that mirrors connection status AND the explicit-unpair signal.
 *
 * AUDIT #1 follow-up: the DISCONNECTED emissions from the engine carry the
 * persisted `isPaired` (never a derived false), and `destroyPairingHandles`
 * runs ONLY when the desktop explicitly reported `is_paired: false`
 * (`update.unpairSignal`) — never on a transient connectivity failure.
 */
class ConnectionState(
    private val settings: SettingsManager,
    private val context: Context,
    private val addLog: (String) -> Unit,
    private val coroutineScope: CoroutineScope,
    private val onExplicitUnpair: () -> Unit,
) {
    var connectionStatus by mutableStateOf("DISCONNECTED")
    var connectionMethod by mutableStateOf("None")
    var connectionColor by mutableStateOf(Color.Red)
    var attemptCount by mutableStateOf(0)
    var ambientLux by mutableStateOf(250.0f)

    var meshEndpointId by mutableStateOf(settings.meshEndpointId)
    var activePathDescription by mutableStateOf("Idle")
    var torShieldActive by mutableStateOf(false)

    val evaluateConnection: () -> Unit = {
        coroutineScope.launch {
            if (!settings.isPaired) {
                connectionStatus = "DISCONNECTED (No paired device)"
                connectionMethod = "None"
                connectionColor = Color.Red
                activePathDescription = "Unpaired"
                addLog("[Mesh] Idle: Waiting for pairing credentials")
                return@launch
            }

            val endpointId = settings.pairedEndpointId.takeIf { it.isNotEmpty() }
            if (endpointId == null) {
                connectionStatus = "DISCONNECTED (No EndpointId)"
                connectionMethod = "None"
                connectionColor = Color.Red
                activePathDescription = "Missing peer EndpointId"
                addLog("[Mesh] No paired EndpointId available")
                return@launch
            }

            connectionStatus = "CONNECTING..."
            connectionColor = Color.Yellow
            addLog("[Mesh] Connecting to peer ${endpointId.take(16)}...")

            val pairResult = withContext(Dispatchers.Default) {
                try {
                    meshEndpointId = PairingManager.ensureMeshConfigured(context)
                    val ok = PairingManager.connectMeshPeer(
                        endpointId = endpointId,
                        relayUrl = settings.pairedRelayUrl.ifEmpty { null },
                        directAddrs = emptyList(),
                        context = context,
                    )
                    if (!ok) {
                        Triple(false, "None", "Relay/direct unreachable")
                    } else {
                        val info = uniffi.core_crypto.meshConnectionInfo(endpointId)
                        torShieldActive = info.torShieldActive
                        val methodLabel = when {
                            info.torShieldActive -> "Tor + Relay"
                            info.isDirectIp -> "Direct QUIC"
                            info.isRelay -> "Encrypted Relay"
                            else -> "iroh Mesh"
                        }
                        Triple(true, methodLabel, info.activePathDescription)
                    }
                } catch (e: Exception) {
                    Triple(false, "None", e.message ?: "Error")
                }
            }

            val (reachable, methodLabel, pathDesc) = pairResult
            activePathDescription = pathDesc
            if (reachable) {
                connectionStatus = "ACTIVE"
                connectionMethod = methodLabel
                connectionColor = Color.Green
                attemptCount = 0
                addLog("[Mesh] Connected via $methodLabel ($pathDesc)")
            } else {
                connectionStatus = "DISCONNECTED (Unreachable)"
                connectionMethod = "None"
                connectionColor = Color.Red
                addLog("[Mesh] Peer unreachable: $pathDesc")
            }
        }
    }

    /** Direct status write used by PairingState's two-phase-commit transitions. */
    fun setConnection(status: String, method: String, color: Color) {
        connectionStatus = status
        connectionMethod = method
        connectionColor = color
    }

    /**
     * Consume the CONNECTION slice of a poll update: status/color mirror plus
     * the explicit-unpair signal. `update.isPaired` alone is NEVER enough to
     * tear down handles — a DISCONNECTED (connectivity) update carries the
     * persisted isPaired and `unpairSignal=false`, so a network blip can never
     * un-pair the phone (audit #1 follow-up).
     */
    fun onPollUpdate(update: KyberPipePollEngine.PollUpdate) {
        connectionStatus = update.status
        connectionMethod = update.method
        connectionColor = when (update.color) {
            "green" -> Color.Green
            "yellow" -> Color.Yellow
            else -> Color.Red
        }
        if (update.unpairSignal) {
            // Audit finding F7 + AUDIT #1 follow-up: the HOST explicitly
            // unpaired us — release every Rust-side pairing handle. This is the
            // ONLY path that destroys pairing handles.
            settings.isPaired = false
            settings.pairedDeviceName = ""
            org.kyberpipe.client.PairingManager.destroyPairingHandles(context)
            onExplicitUnpair()
            connectionStatus = "DISCONNECTED (Host unpaired)"
            connectionMethod = "None"
            connectionColor = Color.Red
        } else if (!update.isPaired) {
            // Not paired and no explicit unpair signal (first run, or a
            // connectivity failure while already unpaired): reflect the UI state
            // without touching pairing handles.
            connectionStatus = "DISCONNECTED (Not paired)"
            connectionMethod = "None"
            connectionColor = Color.Red
        }
    }
}

/** Compose entry point for [ConnectionState] (the `useConnectionState` hook). */
@Composable
fun rememberConnectionState(
    settings: SettingsManager,
    context: Context,
    addLog: (String) -> Unit,
    onExplicitUnpair: () -> Unit,
): ConnectionState {
    val scope = rememberCoroutineScope()
    return remember(settings, context) {
        ConnectionState(
            settings, context, addLog, scope, onExplicitUnpair,
        )
    }
}
