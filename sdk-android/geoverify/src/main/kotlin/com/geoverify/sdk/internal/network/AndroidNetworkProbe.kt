package com.geoverify.sdk.internal.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager

/**
 * Reads the active network through [ConnectivityManager] (needs ACCESS_NETWORK_STATE, a normal permission the
 * SDK manifest declares) and the network country from [TelephonyManager] (no permission needed).
 */
internal class AndroidNetworkProbe(private val context: Context) : NetworkProbe {

    override fun snapshot(): NetworkSnapshot {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: throw NetworkUnsupportedException()
        val network = cm.activeNetwork
        val transports = network?.let { cm.getNetworkCapabilities(it) }?.let { transportsOf(it) }

        var proxyKnown = true
        val proxyIndicators = ArrayList<String?>()
        try {
            val proxy = cm.defaultProxy
            proxyIndicators += proxy?.host
            proxyIndicators += proxy?.pacFileUrl?.toString()?.takeUnless { it == "" || it == "null" }
        } catch (e: Exception) {
            proxyKnown = false
        }
        proxyIndicators += System.getProperty("http.proxyHost")
        proxyIndicators += System.getProperty("https.proxyHost")

        val iso = try {
            context.getSystemService(TelephonyManager::class.java)?.networkCountryIso
        } catch (e: Exception) {
            null
        }
        return NetworkSnapshot(
            hasActiveNetwork = network != null,
            transports = transports,
            proxyIndicators = proxyIndicators,
            proxyKnown = proxyKnown,
            networkCountryIso = iso,
        )
    }

    private fun transportsOf(caps: NetworkCapabilities): Set<Transport> = buildSet {
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) add(Transport.WIFI)
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) add(Transport.CELLULAR)
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) add(Transport.ETHERNET)
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) add(Transport.VPN)
        if (isEmpty()) add(Transport.OTHER)
    }
}
