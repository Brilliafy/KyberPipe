package org.kyberpipe.client

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.*
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.*
import org.kyberpipe.client.components.*
import org.kyberpipe.client.crash.CrashLogger
import org.kyberpipe.client.deeplink.DeepLinkHandler
import org.kyberpipe.client.service.FileTransferClient
import org.kyberpipe.client.service.KyberPipePollEngine
import org.kyberpipe.client.service.PipeService
import org.kyberpipe.client.state.ClipboardState
import org.kyberpipe.client.utils.PermissionHelper
import org.kyberpipe.client.utils.RatchetSessionRestorer
import org.kyberpipe.client.utils.SettingsManager
import org.kyberpipe.client.utils.UriUtils

// FragmentActivity (a ComponentActivity subclass) so the biometric step-up
// prompt (androidx.biometric) can run for the sensitive forwarding opt-ins
// (audit #14 follow-up).
class MainActivity : FragmentActivity() {

    private lateinit var settingsManager: SettingsManager
    private val mainScope = CoroutineScope(Dispatchers.Main + SupervisorJob())
    private val deepLinkData = mutableStateOf<String?>(null)
    // Audit finding #22: a warning set when the deep link lacks the expected
    // pairing token / cert pin — the UI must surface it before consuming the
    // payload.
    private val deepLinkWarning = mutableStateOf<String?>(null)
    private val pendingSharedText = mutableStateOf<String?>(null)
    private val pendingSharedUris = mutableStateOf<List<Uri>?>(null)

    // Image Picker Launcher
    private val pickImageLauncher = registerForActivityResult(
        ActivityResultContracts.GetContent()
    ) { uri ->
        uri?.let {
            val base64 = UriUtils.toBase64(contentResolver, it)
            // AUDIT #11: the avatar is a potentially LARGE base64 blob and
            // EncryptedSharedPreferences performs AES-GCM on the caller thread —
            // write it off the main thread so the UI never blocks on Keystore.
            mainScope.launch(Dispatchers.IO) {
                settingsManager.devicePicture = base64
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Prevent screenshots, screen recording, and recents-switcher previews
        // from capturing QR keys, pairing frames, or synced clipboard secrets.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        settingsManager = SettingsManager(this)

        CrashLogger.install(this)

        // Restore persisted crypto state across process restarts so a kill does
        // not force a full re-pair (ratchet snapshot + session-key handle).
        // AUDIT F1: the restore now lives in the lifecycle-agnostic
        // RatchetSessionRestorer, invoked here AND by the background service's
        // poll engine — a process-wide single-flight gate means whichever path
        // fires first imports the snapshot exactly once, so a reboot that never
        // opens the app still resumes sync.
        restorePersistedCryptoState()

        // Handle initial intent
        val result = DeepLinkHandler.parse(intent)
        if (result.valid && result.data != null) {
            deepLinkData.value = result.data
            deepLinkWarning.value = result.warning
        }
        handleShareIntent(intent)

        setContent {
            var themeMode by remember { mutableStateOf(settingsManager.themeMode) }
            var amoledMode by remember { mutableStateOf(settingsManager.amoledMode) }

            KyberpipeTheme(themeMode = themeMode, amoledMode = amoledMode) {
                MainScreen(
                    settings = settingsManager,
                    initialPairingConfig = deepLinkData.value,
                    initialPairingConfigWarning = deepLinkWarning.value,
                    onClearInitialPairingConfig = {
                        deepLinkData.value = null
                        deepLinkWarning.value = null
                    },
                    onAvatarPickerClick = { pickImageLauncher.launch("image/*") },
                    onStartService = { startPipeForegroundService() },
                    onStopService = { stopPipeForegroundService() },
                    onThemeChanged = { mode, amoled ->
                        themeMode = mode
                        amoledMode = amoled
                    }
                )

                val sharedTextPrompt = pendingSharedText.value
                if (sharedTextPrompt != null) {
                    androidx.compose.material3.AlertDialog(
                        onDismissRequest = { pendingSharedText.value = null },
                        title = { androidx.compose.material3.Text("Send Shared Text to PC?") },
                        text = {
                            androidx.compose.material3.Text(
                                "Another app shared text (${sharedTextPrompt.length} chars) with KyberPipe. Copy to clipboard and sync to your paired desktop?"
                            )
                        },
                        confirmButton = {
                            androidx.compose.material3.TextButton(onClick = {
                                val text = sharedTextPrompt
                                pendingSharedText.value = null
                                sendSharedTextDirectly(text)
                            }) {
                                androidx.compose.material3.Text("Send")
                            }
                        },
                        dismissButton = {
                            androidx.compose.material3.TextButton(onClick = { pendingSharedText.value = null }) {
                                androidx.compose.material3.Text("Cancel")
                            }
                        }
                    )
                }

                val sharedUrisPrompt = pendingSharedUris.value
                if (!sharedUrisPrompt.isNullOrEmpty()) {
                    androidx.compose.material3.AlertDialog(
                        onDismissRequest = { pendingSharedUris.value = null },
                        title = { androidx.compose.material3.Text("Send Shared File(s) to PC?") },
                        text = {
                            androidx.compose.material3.Text(
                                "Send ${sharedUrisPrompt.size} shared file(s) to your paired desktop?"
                            )
                        },
                        confirmButton = {
                            androidx.compose.material3.TextButton(onClick = {
                                val uris = sharedUrisPrompt
                                pendingSharedUris.value = null
                                transferSharedFiles(uris)
                            }) {
                                androidx.compose.material3.Text("Send")
                            }
                        },
                        dismissButton = {
                            androidx.compose.material3.TextButton(onClick = { pendingSharedUris.value = null }) {
                                androidx.compose.material3.Text("Cancel")
                            }
                        }
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val result = DeepLinkHandler.parse(intent)
        if (result.valid && result.data != null) {
            deepLinkData.value = result.data
            deepLinkWarning.value = result.warning
        }
        handleShareIntent(intent)
    }

    private fun isSafeExternalContentUri(uri: Uri): Boolean {
        if (!uri.scheme.equals("content", ignoreCase = true)) return false
        val authority = uri.authority ?: return false
        return !authority.startsWith(packageName)
    }

    private fun handleShareIntent(intent: Intent?) {
        if (intent == null) return
        val action = intent.action
        val type = intent.type ?: return

        when (action) {
            Intent.ACTION_SEND -> {
                if (type.startsWith("text/")) {
                    val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
                    if (!sharedText.isNullOrEmpty()) {
                        pendingSharedText.value = sharedText
                    }
                } else {
                    @Suppress("DEPRECATION")
                    val fileUri = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                    } else {
                        intent.getParcelableExtra(Intent.EXTRA_STREAM)
                    }
                    if (fileUri != null) {
                        if (isSafeExternalContentUri(fileUri)) {
                            pendingSharedUris.value = listOf(fileUri)
                        } else {
                            Toast.makeText(this, "Rejected unsafe file URI scheme", Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                @Suppress("DEPRECATION")
                val uris = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
                }
                val safeUris = uris?.filter(::isSafeExternalContentUri).orEmpty()
                if (safeUris.isNotEmpty()) {
                    pendingSharedUris.value = safeUris
                } else if (!uris.isNullOrEmpty()) {
                    Toast.makeText(this, "Rejected unsafe file URI scheme", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun sendSharedTextDirectly(text: String) {
        if (!settingsManager.isPaired) {
            Toast.makeText(this, "KyberPipe: Device not paired with PC", Toast.LENGTH_LONG).show()
            return
        }
        val targetEndpointId = settingsManager.pairedEndpointId
        val peerId = settingsManager.peerRatchetIdentity
        if (targetEndpointId.isEmpty() || peerId.isEmpty()) {
            Toast.makeText(this, "KyberPipe: Missing paired peer identity", Toast.LENGTH_LONG).show()
            return
        }
        mainScope.launch(Dispatchers.IO) {
            try {
                KyberPipePollEngine.withPeerRoundTrip {
                    val tlv = uniffi.core_crypto.ratchetEncryptMessageBinary(
                        peerId,
                        text.toByteArray(Charsets.UTF_8),
                    )
                    val jsonBody = org.json.JSONObject().put(
                        "encrypted_ratchet",
                        org.json.JSONObject().put(
                            "tlv_b64",
                            android.util.Base64.encodeToString(tlv, android.util.Base64.NO_WRAP),
                        ),
                    ).toString()
                    PairingManager.sendOrRelayToPeer(
                        context = this@MainActivity,
                        targetEndpointId = targetEndpointId,
                        streamType = 0x02.toUByte(),
                        bodyJson = jsonBody,
                    )
                }
                KyberPipePollEngine.recordActivity()
                withContext(Dispatchers.Main) {
                    Toast.makeText(this@MainActivity, "Synced text directly to paired desktop", Toast.LENGTH_SHORT).show()
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    Toast.makeText(this@MainActivity, "Failed to sync shared text: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun transferSharedFiles(uris: List<Uri>) {
        val peerId = settingsManager.peerRatchetIdentity
        if (peerId.isEmpty()) {
            Toast.makeText(this, "KyberPipe: Device not paired with PC", Toast.LENGTH_LONG).show()
            return
        }

        Toast.makeText(this, "Sending ${uris.size} file(s) to PC...", Toast.LENGTH_SHORT).show()
        mainScope.launch(Dispatchers.IO) {
            for (uri in uris) {
                val res = FileTransferClient.sendFile(this@MainActivity, uri, peerId)
                withContext(Dispatchers.Main) {
                    if (res.success) {
                        Toast.makeText(this@MainActivity, "Sent ${res.fileName} to PC", Toast.LENGTH_SHORT).show()
                    } else {
                        Toast.makeText(this@MainActivity, "Send failed: ${res.error}", Toast.LENGTH_LONG).show()
                    }
                }
            }
        }
    }

    /**
     * Restore the ratchet session (from the persisted snapshot) after a process
     * restart. The session-key handle is process-scoped (Rust memory) and the
     * legacy raw-key restore is gone (audit finding F7) — the ratchet snapshot
     * alone is enough to resume.
     *
     * AUDIT F1 (HIGH): the restore is delegated to the lifecycle-agnostic
     * [RatchetSessionRestorer] — the background service's poll engine also
     * invokes it before its first poll, so a reboot / START_STICKY restart
     * that never opens the activity still imports the AEAD-wrapped snapshot and
     * resumes sync. A process-wide single-flight gate (not registry emptiness)
     * ensures MainActivity and the service can never double-import.
     *
     * AUDIT FINDING #2 (HIGH): the restore is a COLD-START-ONLY, single-flight
     * step. It must never run when a live session already exists in the Rust
     * registry — after a RE-PAIR the fresh session (gen 0, new master secret)
     * lives in Rust while the persisted snapshot is from the OLD pairing;
     * importing it would revert the session to pre-pair key material (silent
     * state rollback presenting as "paired but nothing syncs"). The
     * live-registry check plus the pairing-epoch watermark guard both remain.
     *
     * AUDIT #11: the snapshot restore decodes Base64, AES-GCM-decrypts with
     * the Keystore-backed wrap key, parses the watermark JSON + the full
     * snapshot, then `ratchetImportSession` re-parses the whole snapshot — all
     * of it used to run on the UI thread in onCreate (cold-start jank / ANR
     * risk on low-end hardware with large snapshots + slow Keystore). It runs
     * on the IO dispatcher; the UI stays responsive and shows pairing state
     * immediately.
     */
    private fun restorePersistedCryptoState() {
        mainScope.launch(Dispatchers.IO) {
            RatchetSessionRestorer.restoreIfNeeded(settingsManager)
        }
    }

    fun getLatestCrashLog(): String? = CrashLogger.getLatestCrashLog(this)

    fun shareTextFile(filename: String, content: String) {
        try {
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TITLE, filename)
                putExtra(Intent.EXTRA_TEXT, content)
            }
            startActivity(Intent.createChooser(intent, "Export $filename"))
        } catch (e: Exception) {
            Toast.makeText(this, "Export failed: ${e.message}", Toast.LENGTH_SHORT).show()
        }
    }

    private fun requestInitialPermissions() {
        if (!PermissionHelper.isNotificationListenerEnabled(this)) {
            PermissionHelper.requestNotificationListenerPermission(this)
        }
    }

    private fun startPipeForegroundService() {
        val intent = Intent(this, PipeService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun stopPipeForegroundService() {
        val intent = Intent(this, PipeService::class.java)
        stopService(intent)
    }

    override fun onDestroy() {
        super.onDestroy()
        mainScope.cancel()
    }
}


