package org.kyberpipe.client.service

import android.content.Context
import android.content.Intent

/**
 * Pluggable Push-to-Wake abstraction for 24/7 battery-preserving mobile sync.
 *
 * When the phone is in Android Doze and the UDP/QUIC socket is paused via
 * `meshPauseForDoze()`, the peer node can send a zero-payload wake signal over
 * an OS-coalesced push channel (FCM data message, UnifiedPush distributor, etc.).
 * Implementations invoke [onWakeSignalReceived] when a wake message arrives.
 */
interface PushToWakeAdapter {
    val providerName: String

    /** Optional registration token (e.g. FCM/UnifiedPush endpoint) for peer sharing. */
    fun currentWakeToken(context: Context): String? = null

    /** Notify the adapter whether push-to-wake standby is active. */
    fun setStandbyEnabled(context: Context, enabled: Boolean) {}
}

object NoOpPushToWakeAdapter : PushToWakeAdapter {
    override val providerName: String = "Local Alarm / Adaptive Poll"
}

object PushToWakeRegistry {
    @Volatile
    var adapter: PushToWakeAdapter = NoOpPushToWakeAdapter
        private set

    fun register(adapter: PushToWakeAdapter) {
        this.adapter = adapter
    }

    /**
     * Entry point called by FCM/UnifiedPush receivers or local wake intents to
     * wake [PipeService] for an immediate 1-RTT QUIC poll burst before Doze sleep.
     */
    fun onWakeSignalReceived(context: Context, source: String = "push") {
        val intent = Intent(context, PipeService::class.java).apply {
            action = PipeService.ACTION_PUSH_TO_WAKE
            putExtra(PipeService.EXTRA_WAKE_SOURCE, source)
        }
        try {
            context.startService(intent)
        } catch (_: Exception) {
            // If Android 12+ background start limits block startService when idle,
            // fall back cleanly to foreground-service wake when permitted.
            try {
                context.startForegroundService(intent)
            } catch (_: Exception) {
            }
        }
    }
}
