package org.kyberpipe.client.utils

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.util.Log

/**
 * Monitors local Wi-Fi availability for UI diagnostics without registering any
 * unpinned HTTP client bypass paths.
 */
object WifiNetworkHolder {
    @Volatile
    var wifiNetwork: Network? = null
}

fun bindToWifiNetwork(connectivityManager: ConnectivityManager) {
    val request = NetworkRequest.Builder()
        .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .build()

    connectivityManager.registerNetworkCallback(request, object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            WifiNetworkHolder.wifiNetwork = network
            Log.d("KyberPipeNetwork", "WiFi network available: $network")
        }

        override fun onLost(network: Network) {
            if (WifiNetworkHolder.wifiNetwork == network) {
                WifiNetworkHolder.wifiNetwork = null
            }
            Log.d("KyberPipeNetwork", "WiFi network lost: $network")
        }
    })

    val wifiNetwork = connectivityManager.allNetworks.find { net ->
        val caps = connectivityManager.getNetworkCapabilities(net)
        caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }
    if (wifiNetwork != null) {
        WifiNetworkHolder.wifiNetwork = wifiNetwork
        Log.d("KyberPipeNetwork", "Found existing WiFi network: $wifiNetwork")
    }
}
