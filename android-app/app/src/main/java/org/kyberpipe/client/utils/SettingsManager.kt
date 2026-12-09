package org.kyberpipe.client.utils

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * Split settings storage: security-critical values use EncryptedSharedPreferences
 * (Android Keystore-backed AES-256-GCM), while non-sensitive UI prefs use plain storage.
 */
class SettingsManager(context: Context) : org.kyberpipe.client.service.PollSettings {
    // Encrypted prefs for security-critical data (session key, paired state)
    private val securePrefs: SharedPreferences = run {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context,
            "kyberpipe_secure_prefs",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    // Plain prefs for non-sensitive UI settings
    private val prefs: SharedPreferences = context.getSharedPreferences("kyberpipe_prefs", Context.MODE_PRIVATE)

    // ── Security-critical settings (encrypted) ──

    /// Opaque Rust-side session-key handle (ULong stored as Long; 0 = none).
    /// Raw session key bytes NEVER touch the JVM heap or this prefs file — the
    /// key lives in Rust zeroizing memory and is reached only via the handle
    /// (audit finding F7). Handles are process-scoped: after a process restart
    /// the ratchet is restored from the AEAD-wrapped snapshot instead.
    var sessionKeyHandle: Long
        get() = securePrefs.getLong("session_key_handle", 0L)
        set(value) = securePrefs.edit().putLong("session_key_handle", value).apply()

    /// Opaque Rust-side hybrid keypair handle (0 = none). Zeroized via
    /// destroyPqKeypairHandle on unpair/self-destruct (audit finding F7).
    var keypairHandle: Long
        get() = securePrefs.getLong("keypair_handle", 0L)
        set(value) = securePrefs.edit().putLong("keypair_handle", value).apply()

    /// Opaque Rust-side KEM shared-secret handle (0 = none). Zeroized via
    /// destroyKemHandle on unpair/self-destruct (audit finding F7).
    var kemHandleId: Long
        get() = securePrefs.getLong("kem_handle_id", 0L)
        set(value) = securePrefs.edit().putLong("kem_handle_id", value).apply()

    override var isPaired: Boolean
        get() = securePrefs.getBoolean("is_paired", false)
        set(value) = securePrefs.edit().putBoolean("is_paired", value).apply()

    var meshSecretKeyHex: String
        get() = securePrefs.getString("mesh_secret_key_hex", "") ?: ""
        set(value) = securePrefs.edit().putString("mesh_secret_key_hex", value).apply()

    var meshEndpointId: String
        get() = securePrefs.getString("mesh_endpoint_id", "") ?: ""
        set(value) = securePrefs.edit().putString("mesh_endpoint_id", value).apply()

    var pairedEndpointId: String
        get() = securePrefs.getString("paired_endpoint_id", "") ?: ""
        set(value) = securePrefs.edit().putString("paired_endpoint_id", value).apply()

    var pendingEndpointId: String
        get() = securePrefs.getString("pending_endpoint_id", "") ?: ""
        set(value) = securePrefs.edit().putString("pending_endpoint_id", value).apply()

    var pairedRelayUrl: String
        get() = securePrefs.getString("paired_relay_url", "") ?: ""
        set(value) = securePrefs.edit().putString("paired_relay_url", value).apply()

    var pendingRelayUrl: String
        get() = securePrefs.getString("pending_relay_url", "") ?: ""
        set(value) = securePrefs.edit().putString("pending_relay_url", value).apply()

    var pairedDirectHint: String
        get() = securePrefs.getString("paired_direct_hint", "") ?: ""
        set(value) = securePrefs.edit().putString("paired_direct_hint", value).apply()

    var pendingDirectHint: String
        get() = securePrefs.getString("pending_direct_hint", "") ?: ""
        set(value) = securePrefs.edit().putString("pending_direct_hint", value).apply()

    var peerRatchetIdentity: String
        get() = securePrefs.getString("peer_ratchet_identity", "") ?: ""
        set(value) = securePrefs.edit().putString("peer_ratchet_identity", value).apply()

    /// Base64-encoded encrypted ratchet snapshot for persistence across restarts
    /// (exported via ratchetExportSession and wrapped by the app).
    var ratchetSnapshot: String
        get() = securePrefs.getString("ratchet_snapshot", "") ?: ""
        set(value) = securePrefs.edit().putString("ratchet_snapshot", value).apply()

    /// Independent at-rest wrap key (hex, 32 random bytes) used to AEAD-wrap the
    /// ratchet snapshot before Base64 persistence (audit finding #13). Kept
    /// separate from the session key in EncryptedSharedPreferences.
    var ratchetSnapshotKey: String
        get() = securePrefs.getString("ratchet_snapshot_key", "") ?: ""
        set(value) = securePrefs.edit().putString("ratchet_snapshot_key", value).apply()

    /// 32-byte key (hex) stored in Keystore-backed EncryptedSharedPreferences
    /// for AES-256-GCM encryption of local persisted notification history.
    var notificationStoreKey: String
        get() = securePrefs.getString("notification_store_key", "") ?: ""
        set(value) = securePrefs.edit().putString("notification_store_key", value).apply()

    /// Monotonic ratchet rollback high-water mark, one entry per peer
    /// (audit #2 follow-up). JSON shape: `{ "<peer>": [epoch, gen, send, recv] }`
    /// mirroring the core-crypto `RatchetWatermark` record. Kept in
    /// EncryptedSharedPreferences (Android Keystore-backed) so a same-user
    /// process that restores an OLD wrapped snapshot blob cannot regress it —
    /// the restore path refuses any snapshot whose watermark is strictly below
    /// this recorded value (the same monotonic bound the desktop store enforces
    /// with its keyring watermark). Only ever moves forward.
    var ratchetWatermarkJson: String
        get() = securePrefs.getString("ratchet_watermark_json", "") ?: ""
        set(value) = securePrefs.edit().putString("ratchet_watermark_json", value).apply()

    /// The QR pairing nonce issued by the desktop for THIS pairing attempt.
    /// Echoed in the pairing payload so the server can reject blind races from
    /// arbitrary LAN peers (audit finding #20).
    var pendingPairingNonce: String
        get() = securePrefs.getString("pending_pairing_nonce", "") ?: ""
        set(value) = securePrefs.edit().putString("pending_pairing_nonce", value).apply()

    /// True while the phone awaits the desktop's SAS confirmation before
    /// committing `isPaired`. Gates the two-phase pairing commit (audit finding
    /// #6): the phone must not claim "paired" while the desktop may still reject
    /// the SAS code or time out.
    override var pendingPairingConfirmation: Boolean
        get() = securePrefs.getBoolean("pending_pairing_confirmation", false)
        set(value) = securePrefs.edit().putBoolean("pending_pairing_confirmation", value).apply()


    // ── Forwarding consent gates (encrypted; audit finding #14) ──
    // ALL DEFAULT FALSE: forwarding stays disabled until the user explicitly
    // opts in. Each gate is checked by the corresponding sender before any
    // content leaves the device (SmsReceiver / NotificationHook / outbound SMS).

    /// Master consent for forwarding received SMS to the paired desktop.
    var smsForwardingEnabled: Boolean
        get() = securePrefs.getBoolean("sms_forwarding_enabled", false)
        set(value) = securePrefs.edit().putBoolean("sms_forwarding_enabled", value).apply()

    /// Master consent for forwarding notification (media) content to the
    /// paired desktop over QUIC.
    var notificationForwardingEnabled: Boolean
        get() = securePrefs.getBoolean("notification_forwarding_enabled", false)
        set(value) = securePrefs.edit().putBoolean("notification_forwarding_enabled", value).apply()

    /// Consent for sending OUTBOUND SMS from the paired desktop (delivered via
    /// the approval notification in SmsReceiver.sendOutboundSms).
    var outboundSmsEnabled: Boolean
        get() = securePrefs.getBoolean("outbound_sms_enabled", false)
        set(value) = securePrefs.edit().putBoolean("outbound_sms_enabled", value).apply()


    // ── Non-sensitive UI settings (plain) ──

    var deviceName: String
        get() = prefs.getString("device_name", "Android Companion") ?: "Android Companion"
        set(value) = prefs.edit().putString("device_name", value).apply()

    var devicePicture: String
        get() = prefs.getString("device_picture", "") ?: ""
        set(value) = prefs.edit().putString("device_picture", value).apply()

    override var pairedDeviceName: String
        get() = prefs.getString("paired_device_name", "") ?: ""
        set(value) = prefs.edit().putString("paired_device_name", value).apply()

    var pairedDevicePicture: String
        get() = prefs.getString("paired_device_picture", "") ?: ""
        set(value) = prefs.edit().putString("paired_device_picture", value).apply()

    var directP2pEnabled: Boolean
        get() = if (securePrefs.contains("direct_p2p_enabled")) {
            securePrefs.getBoolean("direct_p2p_enabled", true)
        } else {
            prefs.getBoolean("direct_p2p_enabled", true)
        }
        set(value) {
            securePrefs.edit().putBoolean("direct_p2p_enabled", value).apply()
            prefs.edit().remove("direct_p2p_enabled").apply()
        }

    var torShieldEnabled: Boolean
        get() = if (securePrefs.contains("tor_shield_enabled")) {
            securePrefs.getBoolean("tor_shield_enabled", false)
        } else {
            prefs.getBoolean("tor_shield_enabled", false)
        }
        set(value) {
            securePrefs.edit().putBoolean("tor_shield_enabled", value).apply()
            prefs.edit().remove("tor_shield_enabled").apply()
        }

    var alwaysOnLowLatency: Boolean
        get() = prefs.getBoolean("always_on_low_latency", false)
        set(value) = prefs.edit().putBoolean("always_on_low_latency", value).apply()

    var customRelayUrl: String
        get() = if (securePrefs.contains("custom_relay_url")) {
            securePrefs.getString("custom_relay_url", "") ?: ""
        } else {
            prefs.getString("custom_relay_url", "") ?: ""
        }
        set(value) {
            securePrefs.edit().putString("custom_relay_url", value).apply()
            prefs.edit().remove("custom_relay_url").apply()
        }

    var personalRelayEndpointId: String
        get() = if (securePrefs.contains("personal_relay_endpoint_id")) {
            securePrefs.getString("personal_relay_endpoint_id", "") ?: ""
        } else {
            prefs.getString("personal_relay_endpoint_id", "") ?: ""
        }
        set(value) {
            securePrefs.edit().putString("personal_relay_endpoint_id", value).apply()
            prefs.edit().remove("personal_relay_endpoint_id").apply()
        }

    var fileAccessGrantedPhone: Boolean
        get() = prefs.getBoolean("file_access_granted_phone", false)
        set(value) = prefs.edit().putBoolean("file_access_granted_phone", value).apply()

    var fileAccessGrantedDesktop: Boolean
        get() = prefs.getBoolean("file_access_granted_desktop", false)
        set(value) = prefs.edit().putBoolean("file_access_granted_desktop", value).apply()

    var themeMode: String
        get() = prefs.getString("theme_mode", "auto") ?: "auto"
        set(value) = prefs.edit().putString("theme_mode", value).apply()

    var amoledMode: Boolean
        get() {
            if (!prefs.contains("amoled_mode")) {
                val manufacturer = android.os.Build.MANUFACTURER.lowercase()
                val isOled = manufacturer.contains("samsung") ||
                             manufacturer.contains("google") ||
                             manufacturer.contains("oneplus") ||
                             manufacturer.contains("xiaomi") ||
                             manufacturer.contains("oppo") ||
                             manufacturer.contains("vivo") ||
                             manufacturer.contains("sony") ||
                             manufacturer.contains("huawei") ||
                             manufacturer.contains("motorola") ||
                             manufacturer.contains("nothing") ||
                             manufacturer.contains("asus")
                prefs.edit().putBoolean("amoled_mode", isOled).apply()
                return isOled
            }
            return prefs.getBoolean("amoled_mode", false)
        }
        set(value) = prefs.edit().putBoolean("amoled_mode", value).apply()

    var purgeDays: Int
        get() = prefs.getInt("purge_days", 7)
        set(value) = prefs.edit().putInt("purge_days", value).apply()

    var notificationPermissionShown: Boolean
        get() = prefs.getBoolean("notification_permission_shown", false)
        set(value) = prefs.edit().putBoolean("notification_permission_shown", value).apply()

    /// Ambient light hardware polling gate (default false — prevents continuous battery drain).
    var ambientLightAutomationEnabled: Boolean
        get() = prefs.getBoolean("ambient_light_automation_enabled", false)
        set(value) = prefs.edit().putBoolean("ambient_light_automation_enabled", value).apply()

    /// Media playback control policy from paired PC: "always_allow", "ask_first", "disabled"
    var mediaControlPolicy: String
        get() = prefs.getString("media_control_policy", "ask_first") ?: "ask_first"
        set(value) = prefs.edit().putString("media_control_policy", value).apply()
}
