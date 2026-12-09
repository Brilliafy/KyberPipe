package org.kyberpipe.client

import android.content.Context
import android.util.Log
import org.json.JSONObject
import org.kyberpipe.client.utils.SettingsManager
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI

data class PairingResult(
    val success: Boolean,
    val hostPkHex: String,
    val kemCiphertext: String,
    /// Opaque Rust-side session-key handle (ULong). Raw key bytes never leave Rust.
    val sessionKeyHandle: ULong,
    /// Opaque Rust-side KEM shared-secret handle (ULong), destroyed on unpair.
    val kemHandleId: ULong,
    val sasCode: String,
    val hostIp: String,
    val endpointId: String,
    val relayUrl: String,
    val directHint: String,
    val deviceName: String,
    /// OUR client public halves (hex) needed by the UI to build the pairing
    /// ciphertext payload + SAS. Public, so they cross the boundary freely
    /// (audit #2 follow-up — added so the UI no longer re-derives them, keeping
    /// the handshake in ONE place).
    val clientMlkemPkHex: String,
    val clientX25519PkHex: String,
)

/// AUDIT #12: byte→hex uses the SHARED UniFFI codec (`core_crypto.hexEncode`)
/// — the SAME codec the desktop uses — so the two platforms cannot drift on
/// wire-field serialization. This hand-rolled decoder is retained ONLY for
/// decoding QR/local JSON inputs that predate the shared codec; the encoder
/// path never hand-rolls hex anymore.
private fun hexDecode(hex: String): ByteArray {
    require(hex.length % 2 == 0) { "Hex string must have even length" }
    return hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
object PairingManager {
    private const val TAG = "KyberpipePairing"

    @Volatile
    private var configuredMeshFingerprint: String? = null

    /// Ensure our persistent `iroh` node identity exists and the Rust mesh
    /// endpoint is configured with the active privacy & battery settings.
    @Synchronized
    fun ensureMeshConfigured(context: Context, forceReconfigure: Boolean = false): String {
        val settings = SettingsManager(context)
        if (settings.meshSecretKeyHex.isEmpty() || settings.meshEndpointId.isEmpty()) {
            val identity = uniffi.core_crypto.generateMeshIdentity()
            settings.meshSecretKeyHex = identity.secretKeyHex
            settings.meshEndpointId = identity.endpointId
        }
        val fingerprint = listOf(
            settings.meshSecretKeyHex,
            settings.directP2pEnabled,
            settings.torShieldEnabled,
            settings.customRelayUrl,
            settings.alwaysOnLowLatency
        ).joinToString("|")

        if (forceReconfigure || configuredMeshFingerprint != fingerprint) {
            val artiStateDir = File(context.filesDir, "arti_state").apply { mkdirs() }.absolutePath
            val artiCacheDir = File(context.cacheDir, "arti_cache").apply { mkdirs() }.absolutePath
            val endpointId = uniffi.core_crypto.meshConfigureClient(
                secretKeyHex = settings.meshSecretKeyHex,
                directP2pEnabled = settings.directP2pEnabled,
                torShieldEnabled = settings.torShieldEnabled,
                customRelayUrl = settings.customRelayUrl,
                alwaysOnLowLatency = settings.alwaysOnLowLatency,
                artiStateDir = artiStateDir,
                artiCacheDir = artiCacheDir,
            )
            settings.meshEndpointId = endpointId
            configuredMeshFingerprint = fingerprint
        }
        return settings.meshEndpointId
    }

    /// Validate a relay URL: must use HTTPS, have a non-empty host without userinfo,
    /// and avoid localhost, `.local`, `.internal`, `.onion`, non-canonical IPv4,
    /// or private/CGNAT/loopback/link-local/reserved literal IPs.
    internal fun isValidRelayUrl(rawUrl: String): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return true
        return try {
            val uri = URI(trimmed)
            if (!uri.scheme.equals("https", ignoreCase = true)) return false
            if (!uri.userInfo.isNullOrEmpty()) return false
            val host = uri.host?.trimEnd('.')?.lowercase() ?: return false
            if (host.isEmpty() || host == "localhost" || host.endsWith(".localhost")
                || host.endsWith(".local") || host.endsWith(".internal")
                || host == "onion" || host.endsWith(".onion")
            ) {
                return false
            }
            if (isNonCanonicalIpv4(host)) return false
            if (isDisallowedIpLiteral(host)) return false
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun isNonCanonicalIpv4(host: String): Boolean {
        val trimmed = host.removePrefix("[").removeSuffix("]").trimEnd('.')
        if (trimmed.isEmpty() || trimmed.contains(':')) return false
        val parts = trimmed.split('.')
        if (parts.isEmpty() || parts.size > 4) return false
        val allNumeric = parts.all { p ->
            p.isNotEmpty() && (p.startsWith("0x", ignoreCase = true) || p.all { it in '0'..'9' })
        }
        if (!allNumeric) return false
        return parts.size < 4 || parts.any { p ->
            p.startsWith("0x", ignoreCase = true) || (p.length > 1 && p.startsWith('0'))
        }
    }

    private fun isDisallowedInetAddress(addr: InetAddress): Boolean {
        if (addr.isLoopbackAddress || addr.isAnyLocalAddress
            || addr.isLinkLocalAddress || addr.isMulticastAddress
            || addr.isSiteLocalAddress
        ) {
            return true
        }
        if (addr is Inet4Address) {
            val b = addr.address
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            // 0.0.0.0/8, CGNAT 100.64.0.0/10, 240.0.0.0/4 reserved
            if (b0 == 0 || (b0 == 100 && (b1 and 0xC0) == 64) || (b0 and 0xF0) == 240) {
                return true
            }
        } else if (addr is Inet6Address) {
            val b = addr.address
            val seg0 = ((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)
            val seg1 = ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF)
            val isUniqueLocal = (b[0].toInt() and 0xFE) == 0xFC
            val isNat64 = seg0 == 0x0064 && seg1 == 0xFF9B
            val is6to4 = seg0 == 0x2002
            val isTeredoOrDoc = seg0 == 0x2001 && (seg1 == 0x0000 || seg1 == 0x0DB8 || seg1 == 0x0002)
            val isDiscard = seg0 == 0x0100 && seg1 == 0x0000
            if (isUniqueLocal || isNat64 || is6to4 || isTeredoOrDoc || isDiscard) return true
        }
        return false
    }

    private fun isDisallowedIpLiteral(host: String): Boolean {
        val stripped = host.removePrefix("[").removeSuffix("]")
        // Avoid DNS lookups by only validating literal IPv4 / IPv6 addresses.
        val looksNumericV4 = stripped.all { it in '0'..'9' || it == '.' } && stripped.contains('.')
        val looksV6 = stripped.contains(':')
        if (!looksNumericV4 && !looksV6) return false
        return try {
            isDisallowedInetAddress(InetAddress.getByName(stripped))
        } catch (_: Exception) {
            true
        }
    }

    /// Resolve a validated relay URL via DNS and verify none of its addresses
    /// point to loopback, private, link-local, or reserved networks. Only call
    /// when Tor Metadata Shield is OFF (otherwise DNS must stay inside Arti).
    internal fun isRelayDnsPublic(rawUrl: String): Boolean {
        return try {
            val host = URI(rawUrl.trim()).host?.removePrefix("[")?.removeSuffix("]") ?: return false
            val addrs = InetAddress.getAllByName(host)
            addrs.isNotEmpty() && addrs.none { isDisallowedInetAddress(it) }
        } catch (_: Exception) {
            false
        }
    }

    /// Parse and validate a `host:port` direct-address hint (IPv4 or bracketed IPv6).
    internal fun isSafeDirectHint(hint: String): Boolean {
        val trimmed = hint.trim()
        if (trimmed.isEmpty()) return false
        val (host, portStr) = if (trimmed.startsWith("[")) {
            val closeIdx = trimmed.indexOf("]:")
            if (closeIdx <= 1) return false
            trimmed.substring(1, closeIdx) to trimmed.substring(closeIdx + 2)
        } else {
            val colonIdx = trimmed.lastIndexOf(':')
            if (colonIdx <= 0) return false
            val h = trimmed.substring(0, colonIdx)
            if (h.contains(':')) return false
            h to trimmed.substring(colonIdx + 1)
        }
        val port = portStr.toIntOrNull() ?: return false
        if (port !in 1..65535) return false
        // Reject unroutable loopback/any-local/link-local/multicast literal hints; LAN RFC1918 is allowed.
        val cleanHost = host.trim()
        val looksNumericV4 = cleanHost.all { it in '0'..'9' || it == '.' } && cleanHost.contains('.')
        val looksV6 = cleanHost.contains(':')
        if (!looksNumericV4 && !looksV6) return false
        return try {
            val addr = InetAddress.getByName(cleanHost)
            val disallowed = addr.isLoopbackAddress || addr.isAnyLocalAddress
                || addr.isLinkLocalAddress || addr.isMulticastAddress
            !disallowed && (addr is Inet4Address || addr is Inet6Address)
        } catch (_: Exception) {
            false
        }
    }

    /// Collect and validate direct address hints from `direct_addrs` + `local_ip`/`direct_port`.
    internal fun extractDirectHints(json: JSONObject): List<String> {
        val candidates = linkedSetOf<String>()
        val addrsArray = json.optJSONArray("direct_addrs")
        if (addrsArray != null) {
            for (i in 0 until addrsArray.length()) {
                val raw = addrsArray.optString(i, "").trim()
                if (isSafeDirectHint(raw)) {
                    candidates.add(raw)
                }
            }
        }
        val hostIp = json.optString("local_ip", "").trim()
        val directPort = json.optInt("direct_port", 0)
        if (hostIp.isNotEmpty() && directPort in 1..65535) {
            val formatted = if (hostIp.contains(':') && !hostIp.startsWith("[")) {
                "[$hostIp]:$directPort"
            } else {
                "$hostIp:$directPort"
            }
            if (isSafeDirectHint(formatted)) {
                candidates.add(formatted)
            }
        }
        return candidates.toList()
    }

    /// Connect to a peer over the `iroh` P2P/Relay QUIC overlay mesh.
    /// Does not fall back to mutating `ACTIVE_PEER` with `personalRelayEndpointId`;
    /// multi-hop personal relay forwarding uses [sendOrRelayToPeer] via `STREAM_RELAY_FORWARD`.
    fun connectMeshPeer(
        endpointId: String,
        relayUrl: String?,
        directAddrs: List<String>,
        context: Context,
    ): Boolean {
        if (endpointId.isEmpty()) return false
        val settings = SettingsManager(context)
        return try {
            ensureMeshConfigured(context)
            val requestedRelay = relayUrl?.trim()?.takeIf { it.isNotEmpty() }
            if (requestedRelay != null && !isValidRelayUrl(requestedRelay)) {
                Log.w(TAG, "Refused invalid peer relay URL")
                return false
            }
            // Respect a user-pinned custom relay URL over a QR/link-supplied relay URL.
            val userPinnedRelay = settings.customRelayUrl.trim().takeIf { it.isNotEmpty() && isValidRelayUrl(it) }
            val effectiveRelay = userPinnedRelay ?: requestedRelay
            if (effectiveRelay != null && !settings.torShieldEnabled && !isRelayDnsPublic(effectiveRelay)) {
                Log.w(TAG, "Refused relay URL resolving to private/disallowed IP or failing DNS")
                return false
            }
            val effectiveHints = if (settings.directP2pEnabled && !settings.torShieldEnabled) {
                val validInput = directAddrs.filter { isSafeDirectHint(it) }
                if (validInput.isNotEmpty()) {
                    validInput
                } else {
                    settings.pairedDirectHint
                        .takeIf { it.isNotEmpty() && isSafeDirectHint(it) }
                        ?.let { listOf(it) }
                        ?: emptyList()
                }
            } else {
                emptyList()
            }
            uniffi.core_crypto.meshConnect(endpointId, effectiveRelay, effectiveHints)
        } catch (e: Exception) {
            Log.e(TAG, "Mesh connect failed: ${e.message}")
            false
        }
    }

    /// Send a stream payload directly to `targetEndpointId`, falling back to blind
    /// multi-hop `STREAM_RELAY_FORWARD` via `personalRelayEndpointId` if configured.
    fun sendOrRelayToPeer(
        context: Context,
        targetEndpointId: String,
        streamType: UByte,
        bodyJson: String,
    ): String {
        val settings = SettingsManager(context)
        try {
            return uniffi.core_crypto.quicSendAndRecvTo(targetEndpointId, streamType, bodyJson)
        } catch (directErr: Exception) {
            val homeRelay = settings.personalRelayEndpointId.trim()
            if (homeRelay.isNotEmpty() && homeRelay != targetEndpointId) {
                var effectiveBody = bodyJson
                if (streamType == 0x04.toUByte()) {
                    val json = runCatching { JSONObject(bodyJson) }.getOrNull() ?: JSONObject()
                    if (!json.has("sync") && !json.has("rekey_ack_encrypted") && !json.has("poll_auth")) {
                        val peer = settings.peerRatchetIdentity
                        if (peer.isNotEmpty()) {
                            val pingJson = JSONObject()
                                .put("type", "Ping")
                                .put("payload", JSONObject().put("timestamp", System.currentTimeMillis()))
                                .toString()
                            val tlv = uniffi.core_crypto.ratchetEncryptMessageBinary(
                                peer,
                                pingJson.toByteArray(Charsets.UTF_8),
                            )
                            json.put(
                                "poll_auth",
                                JSONObject().put(
                                    "tlv_b64",
                                    android.util.Base64.encodeToString(tlv, android.util.Base64.NO_WRAP),
                                ),
                            )
                            effectiveBody = json.toString()
                        }
                    }
                }
                val peer = settings.peerRatchetIdentity
                if (peer.isEmpty()) {
                    throw IllegalStateException("Cannot relay without an active paired ratchet session")
                }
                val respBytes = uniffi.core_crypto.meshSendE2eRelayForward(
                    relayPeerId = homeRelay,
                    targetPeerIdentity = peer,
                    targetEndpointId = targetEndpointId,
                    innerStreamType = streamType,
                    plaintextPayload = effectiveBody.toByteArray(Charsets.UTF_8),
                )
                return String(respBytes, Charsets.UTF_8)
            }
            throw directErr
        }
    }

    /// Perform the KEM handshake against the host's public keys.
    ///
    /// Everything secret stays in Rust opaque handles (audit finding F7): the
    /// hybrid keypair is referenced by [keyPairHandle], the KEM shared secret by
    /// the returned [PairingResult.kemHandleId], and the derived session key by
    /// [PairingResult.sessionKeyHandle]. Raw x25519Sk/mlkemSk/sharedSecret bytes
    /// never cross the FFI boundary.
    ///
    /// Returns a PairingResult if successful, null on failure. A missing keypair
    /// handle is a hard failure — there is NO legacy keypair-less ratchet init
    /// anymore (the regenerated FFI removed ratchetInitSession), so pairing fails
    /// loudly instead of silently using a fresh ephemeral keypair.
    fun performKemHandshake(
        json: JSONObject,
        keyPairHandle: ULong?,
        context: android.content.Context? = null,
    ): PairingResult? {
        if (keyPairHandle == null) {
            Log.e(TAG, "Pairing aborted: no hybrid keypair handle — a generated keypair is required for the KEM handshake")
            return null
        }
        if (context != null && SettingsManager(context).isPaired) {
            Log.w(TAG, "Pairing aborted: already paired — unpair existing connection first")
            return null
        }
        val hostPkHex = json.optString("pqc_pub", json.optString("host_identity_pk_hex", ""))
        val hostX25519PkHex = json.optString("x25519_pub", json.optString("host_x25519_pk_hex", ""))
        if (hostPkHex.isEmpty() || hostX25519PkHex.isEmpty()) return null

        val hostIp = json.optString("local_ip", "")
        val endpointId = json.optString("endpoint_id", "").trim()
        val serverCertHash = json.optString("server_cert_hash", "").trim()
        if (serverCertHash.isEmpty() || !endpointId.equals(serverCertHash, ignoreCase = true)) {
            Log.e(TAG, "Pairing aborted: missing or mismatched server_cert_hash pin")
            return null
        }
        val rawRelayUrl = json.optString("relay_url", "").trim()
        if (rawRelayUrl.isNotEmpty() && !isValidRelayUrl(rawRelayUrl)) {
            Log.e(TAG, "Pairing aborted: invalid relay_url in QR payload")
            return null
        }
        val relayUrl = rawRelayUrl
        val directHints = extractDirectHints(json)
        val directHint = directHints.firstOrNull().orEmpty()
        val deviceName = json.optString("name", "Linux Desktop workstation")
        val pairingNonce = json.optString("pairing_nonce_hex", "")

        // Wi-Fi Direct (P2P) was removed from the product (audit finding #1) —
        // there is no P2P radio join path anymore; the QR's `method` field, if
        // present, is ignored.

        // KEM encapsulate on the keypair handle — the shared secret stays in Rust
        // and is referenced by kemHandleId. Only the (public) ciphertext and the
        // peer's public halves cross the boundary.
        val kemResponse = uniffi.core_crypto.encapsulatePqSecretHandle(
            hexDecode(hostX25519PkHex),
            hexDecode(hostPkHex)
        )
        val clientPublic = uniffi.core_crypto.getPqKeypairPublic(keyPairHandle)
        val clientMlkemPkBytes = hexDecode(clientPublic.mlkemPkHex)
        val computedSas = uniffi.core_crypto.generateSasCodeWithKemHandle(
            hexDecode(hostPkHex),
            clientMlkemPkBytes,
            kemResponse.handle
        )

        // Initialize ratchet session for peer with hybrid public keys, using the
        // KEM handle (NO raw secrets — audit finding F7). Remove any stale
        // session first (re-pair scenario), then init fresh.
        //
        // AUDIT #10 (MEDIUM, "paired but nothing syncs"): a ratchet-init
        // failure is a HARD pairing failure. The legacy catch swallowed the
        // error and the function proceeded to return success=true — but
        // `ratchetRemoveSession` had already run, so NO ratchet session
        // existed: the phone showed paired and green, yet every poll threw
        // "No ratchet session" and nothing ever synced. Fail loudly, destroy
        // the freshly-created KEM handle (no orphaned secret survives), and
        // return null so the UI surfaces the error.
        val peerIdentity = hostPkHex // Use host PK as peer identity
        uniffi.core_crypto.ratchetRemoveSession(peerIdentity)
        try {
            // The Android side is never the ratchet initiator.
            uniffi.core_crypto.ratchetInitSessionFromKemHandle(
                peerIdentity,
                false,
                keyPairHandle,
                kemResponse.handle,
                hexDecode(hostX25519PkHex), // peer x25519 pk — enables immediate DH ratchet
                hexDecode(hostPkHex)       // peer mlkem pk — enables immediate KEM ratchet
            )
        } catch (e: Exception) {
            Log.e(TAG, "Ratchet init failed — pairing ABORTED: ${e.message}")
            // Destroy the fresh KEM shared-secret handle so no orphaned secret
            // lingers in Rust zeroizing memory; the caller-owned keypair handle
            // stays (it is persisted per-install and reused for re-pairs).
            try {
                uniffi.core_crypto.destroyKemHandle(kemResponse.handle)
            } catch (_: Exception) {}
            return null
        }
        // AUDIT #10: assert the session actually exists before returning
        // success — a silent init no-op would otherwise present as
        // "paired but nothing syncs".
        val sessionExists = runCatching {
            uniffi.core_crypto.ratchetPeerIds().contains(peerIdentity)
        }.getOrDefault(false)
        if (!sessionExists) {
            Log.e(TAG, "Ratchet session missing after init — pairing ABORTED")
            try {
                uniffi.core_crypto.destroyKemHandle(kemResponse.handle)
            } catch (_: Exception) {}
            return null
        }
        // AUDIT FINDING #2 (HIGH): after a re-pair the fresh session starts at
        // epoch 0 but the OLD pairing's snapshot on disk is also epoch 0 (legacy
        // format) — bump the epoch so the import guard can recognize any stale
        // pre-re-pair snapshot as cross-epoch and refuse it. Without this, a
        // MainActivity recreation after a re-pair would import the old snapshot
        // (old master secret/keypair) over the fresh session — silent state
        // rollback that presents as "paired but nothing syncs".
        uniffi.core_crypto.ratchetBumpPairingEpoch(peerIdentity)

        // Derive the opaque session-key handle from the KEM handle. The derived
        // key bytes stay in Rust zeroizing memory; only the handle is returned.
        val sessionKeyHandle = uniffi.core_crypto.deriveSessionKeyHandle(kemResponse.handle)

        // Store pending peer metadata for SAS confirmation — do NOT overwrite
        // `peerRatchetIdentity` until SAS is verified by the user.
        if (context != null) {
            try {
                val settingsManager = SettingsManager(context)
                if (endpointId.isNotEmpty()) {
                    settingsManager.pendingEndpointId = endpointId
                }
                settingsManager.pendingRelayUrl = relayUrl
                settingsManager.pendingDirectHint = directHint
                // The QR nonce binding (audit #20): remember the nonce this QR
                // carried so it can be echoed in the pairing payload.
                if (pairingNonce.isNotEmpty()) {
                    settingsManager.pendingPairingNonce = pairingNonce
                }
            } catch (_: Exception) {}
        }

        return PairingResult(
            success = true,
            hostPkHex = hostPkHex,
            // AUDIT #12: shared codec — the desktop decodes this with the same
            // `hex` implementation this UniFFI call wraps, so the pairing
            // ciphertext cannot drift between platforms.
            kemCiphertext = uniffi.core_crypto.hexEncode(kemResponse.ciphertext),
            sessionKeyHandle = sessionKeyHandle,
            kemHandleId = kemResponse.handle,
            sasCode = computedSas,
            hostIp = hostIp,
            endpointId = endpointId,
            relayUrl = relayUrl,
            directHint = directHint,
            deviceName = deviceName,
            clientMlkemPkHex = clientPublic.mlkemPkHex,
            clientX25519PkHex = clientPublic.x25519PkHex
        )
    }

    /// Destroy every Rust-side pairing handle still referenced by this install
    /// (keypair, KEM shared secret, session key) and clear the stored handles.
    /// Called on unpair/self-destruct so the zeroizing memory is released and
    /// a stale handle can never be reused (audit finding F7).
    fun destroyPairingHandles(context: Context) {
        val settings = SettingsManager(context)
        val keypairHandle = settings.keypairHandle
        if (keypairHandle != 0L) {
            try {
                uniffi.core_crypto.destroyPqKeypairHandle(keypairHandle.toULong())
            } catch (e: Exception) {
                Log.e(TAG, "Keypair handle destroy failed: ${e.message}")
            }
            settings.keypairHandle = 0L
        }
        val kemHandleId = settings.kemHandleId
        if (kemHandleId != 0L) {
            try {
                uniffi.core_crypto.destroyKemHandle(kemHandleId.toULong())
            } catch (e: Exception) {
                Log.e(TAG, "KEM handle destroy failed: ${e.message}")
            }
            settings.kemHandleId = 0L
        }
        val sessionKeyHandle = settings.sessionKeyHandle
        if (sessionKeyHandle != 0L) {
            try {
                uniffi.core_crypto.sessionKeyDestroy(sessionKeyHandle.toULong())
            } catch (e: Exception) {
                Log.e(TAG, "Session key handle destroy failed: ${e.message}")
            }
            settings.sessionKeyHandle = 0L
        }
        val peer = settings.peerRatchetIdentity
        if (peer.isNotEmpty()) {
            try {
                uniffi.core_crypto.ratchetRemoveSession(peer)
            } catch (e: Exception) {
                Log.e(TAG, "Ratchet session removal failed: ${e.message}")
            }
        }
        val endpointId = settings.pairedEndpointId.ifEmpty { settings.pendingEndpointId }
        if (endpointId.isNotEmpty()) {
            try {
                uniffi.core_crypto.quicClosePeer(endpointId)
            } catch (e: Exception) {
                Log.e(TAG, "QUIC close peer failed: ${e.message}")
            }
        }
        settings.ratchetSnapshot = ""
        settings.ratchetSnapshotKey = ""
        settings.ratchetWatermarkJson = ""
        settings.peerRatchetIdentity = ""
        settings.pairedEndpointId = ""
        settings.pairedRelayUrl = ""
        settings.pairedDirectHint = ""
        settings.pendingEndpointId = ""
        settings.pendingRelayUrl = ""
        settings.pendingDirectHint = ""
        settings.pendingPairingNonce = ""
        settings.pendingPairingConfirmation = false
    }

}