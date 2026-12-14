package com.geoverify.sdk.internal.network

import com.geoverify.sdk.internal.core.catchingFailures
import com.geoverify.sdk.internal.evidence.NetworkSection
import com.geoverify.sdk.internal.evidence.SectionStatus
import com.geoverify.sdk.internal.evidence.UnavailableReason
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext

/**
 * What the platform reports about the current network. Deliberately excludes identifiers: no SSID/BSSID, no
 * cell IDs and no IP addresses are read here (protocol §6, AGENT.md §13). The backend uses the connection's source
 * address for IP intelligence. BSSIDs and cell identities are read only by [RadioCollector], when the challenge
 * policy asks for them (protocol §6.4).
 */
internal data class NetworkSnapshot(
    /** False when there is no active (default) network. */
    val hasActiveNetwork: Boolean,
    /** Null when the capabilities of the active network could not be read. */
    val transports: Set<Transport>?,
    /** Host or PAC URL of the default proxy, the `http(s).proxyHost` system properties; null/blank when none. */
    val proxyIndicators: List<String?>,
    /** Whether proxy settings could be read at all. */
    val proxyKnown: Boolean,
    /** `TelephonyManager.networkCountryIso`, raw. */
    val networkCountryIso: String?,
)

internal enum class Transport { WIFI, CELLULAR, ETHERNET, VPN, OTHER }

/** Thrown by a [NetworkProbe] when the platform service is missing on this device. */
internal class NetworkUnsupportedException : Exception()

internal fun interface NetworkProbe {
    fun snapshot(): NetworkSnapshot
}

internal interface NetworkCollector {
    suspend fun collect(): NetworkSection
}

/** Reads the snapshot on [ioDispatcher] (binder calls) and maps it. */
internal class DefaultNetworkCollector(
    private val probe: NetworkProbe,
    private val ioDispatcher: CoroutineDispatcher,
) : NetworkCollector {
    override suspend fun collect(): NetworkSection = catchingFailures({ e ->
        NetworkSection.unavailable(
            when (e) {
                is SecurityException -> UnavailableReason.PERMISSION_DENIED
                is NetworkUnsupportedException -> UnavailableReason.UNSUPPORTED
                else -> UnavailableReason.ERROR
            },
        )
    }) {
        NetworkEvidenceMapper.map(withContext(ioDispatcher) { probe.snapshot() })
    }
}

/** Pure mapping of a [NetworkSnapshot] to the `network` evidence section. Device-side heuristics only. */
internal object NetworkEvidenceMapper {
    private val ISO_COUNTRY = Regex("^[a-z]{2}$")

    fun map(s: NetworkSnapshot): NetworkSection {
        val transports = s.transports
        val connectionType = when {
            !s.hasActiveNetwork -> "none"
            transports == null -> "unknown"
            Transport.WIFI in transports -> "wifi"
            Transport.CELLULAR in transports -> "cellular"
            Transport.ETHERNET in transports -> "ethernet"
            else -> "other"
        }
        val vpnActive = if (s.hasActiveNetwork && transports != null) Transport.VPN in transports else null
        val proxyConfigured = if (s.proxyKnown) s.proxyIndicators.any { !it.isNullOrBlank() } else null
        return NetworkSection(
            status = SectionStatus.COLLECTED,
            connectionType = connectionType,
            vpnActive = vpnActive,
            proxyConfigured = proxyConfigured,
            carrierCountryIso = normaliseCountryIso(s.networkCountryIso),
        )
    }

    /** Lowercase two-letter code, or null when blank or not a two-letter code. */
    fun normaliseCountryIso(raw: String?): String? =
        raw?.trim()?.lowercase()?.takeIf { ISO_COUNTRY.matches(it) }
}
