package org.kyberpipe.client.state

import android.content.Context
import org.json.JSONObject
import org.kyberpipe.client.utils.SettingsManager

/**
 * Plain (non-Compose) pairing ORCHESTRATION (audit #19 — structural
 * decomposition). The cryptographic core lives in [org.kyberpipe.client.PairingManager]
 * (single canonical KEM/ratchet/epoch-bump sequence); the UI state lives in
 * [PairingState]; the DECISIONS that connect them — presenting the mTLS
 * identity, sending the KEM ciphertext, parsing the host's two-phase response,
 * deriving the session-key handle, pinning the cert, flipping the commit
 * flags — live HERE as pure functions of their inputs. The controller uses NO
 * Compose types, so the pairing state machine can be unit-tested on the JVM
 * without a Compose runtime (the exact untestability the audit flags).
 *
 * All side effects flow through the injected [SettingsManager] / [Context] /
 * `addLog` callback; return values carry the decisions the UI renders.
 */
object PairingController {

    /**
     * Send the KEM ciphertext to the host over the `iroh` QUIC mesh and parse
     * the host's response.
     *
     * Returns the host's `status` string on a successful round-trip
     * ("pairing_pending_sas" when the host accepted and awaits the human SAS
     * verification), or null when the transport/handshake failed.
     */
    fun sendCiphertextAndGetStatus(
        context: Context,
        settings: SettingsManager,
        endpointId: String,
        relayUrl: String,
        directHint: String,
        deviceName: String,
        kemCiphertext: String,
        clientMlkemPkHex: String,
        clientX25519PkHex: String,
        sasCode: String,
        addLog: (String) -> Unit,
    ): String? {
        val localEndpointId = org.kyberpipe.client.PairingManager.ensureMeshConfigured(context)
        val hints = if (directHint.isNotEmpty()) listOf(directHint) else emptyList()
        val connected = org.kyberpipe.client.PairingManager.connectMeshPeer(
            endpointId = endpointId,
            relayUrl = relayUrl.ifEmpty { null },
            directAddrs = hints,
            context = context,
        )
        if (connected) {
            addLog("[Pairing] iroh QUIC mesh connected to peer ${endpointId.take(16)}...")
        } else {
            addLog("[Pairing] iroh mesh connect failed for ${endpointId.take(16)}...")
            return null
        }

        val nonceHex = settings.pendingPairingNonce
        val jsonBody = JSONObject()
            .put("name", deviceName)
            .put("ciphertext_hex", kemCiphertext)
            .put("client_pk_hex", clientMlkemPkHex)
            .put("client_x25519_pk_hex", clientX25519PkHex)
            .put("endpoint_id", localEndpointId)
            // AUDIT FINDING #10: echo the PHONE's independently computed SAS in
            // the pairing request. The desktop verifies this echo matches the
            // SAS it computed from the same KEM shared secret BEFORE it accepts
            // any human-typed SAS.
            .put("sas_hex", sasCode)
        if (nonceHex.isNotEmpty()) {
            jsonBody.put("pairing_nonce_hex", nonceHex)
        }
        return try {
            val response = uniffi.core_crypto.quicSendAndRecvTo(endpointId, 0x01.toUByte(), jsonBody.toString())
            val respJson = try { JSONObject(response) } catch (_: Exception) { null }
            val status = respJson?.optString("status", "")
            if (status != "pairing_pending_sas") {
                addLog("[Pairing] Host rejected handshake: $response")
            }
            status
        } catch (e: Exception) {
            addLog("[Pairing] Mesh send failed: ${e.message}")
            null
        }
    }
}
