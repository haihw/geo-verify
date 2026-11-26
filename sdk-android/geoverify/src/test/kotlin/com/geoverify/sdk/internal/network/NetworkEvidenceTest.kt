package com.geoverify.sdk.internal.network

import com.geoverify.sdk.internal.evidence.SectionStatus
import com.geoverify.sdk.internal.evidence.UnavailableReason
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class NetworkEvidenceTest {

    private fun snapshot(
        active: Boolean = true,
        transports: Set<Transport>? = setOf(Transport.WIFI),
        proxies: List<String?> = listOf(null, null, null, null),
        proxyKnown: Boolean = true,
        iso: String? = "vn",
    ) = NetworkSnapshot(active, transports, proxies, proxyKnown, iso)

    @Test
    fun connectionTypes() {
        assertEquals("wifi", NetworkEvidenceMapper.map(snapshot()).connectionType)
        assertEquals("cellular", NetworkEvidenceMapper.map(snapshot(transports = setOf(Transport.CELLULAR))).connectionType)
        assertEquals("ethernet", NetworkEvidenceMapper.map(snapshot(transports = setOf(Transport.ETHERNET))).connectionType)
        assertEquals("other", NetworkEvidenceMapper.map(snapshot(transports = setOf(Transport.OTHER))).connectionType)
        assertEquals("other", NetworkEvidenceMapper.map(snapshot(transports = setOf(Transport.VPN))).connectionType)
        assertEquals("unknown", NetworkEvidenceMapper.map(snapshot(transports = null)).connectionType)
        assertEquals("none", NetworkEvidenceMapper.map(snapshot(active = false, transports = null)).connectionType)
    }

    @Test
    fun vpnOverWifi() {
        val s = NetworkEvidenceMapper.map(snapshot(transports = setOf(Transport.WIFI, Transport.VPN)))
        assertEquals(SectionStatus.COLLECTED, s.status)
        assertEquals("wifi", s.connectionType)
        assertEquals(true, s.vpnActive)
        assertEquals(false, NetworkEvidenceMapper.map(snapshot()).vpnActive)
        assertNull("unknown is null, never false", NetworkEvidenceMapper.map(snapshot(transports = null)).vpnActive)
    }

    @Test
    fun proxyDetection() {
        assertEquals(false, NetworkEvidenceMapper.map(snapshot(proxies = listOf(null, "", " "))).proxyConfigured)
        assertEquals(true, NetworkEvidenceMapper.map(snapshot(proxies = listOf("10.0.0.1", null))).proxyConfigured)
        assertEquals(true, NetworkEvidenceMapper.map(snapshot(proxies = listOf(null, "http://wpad/proxy.pac"))).proxyConfigured)
        assertNull(NetworkEvidenceMapper.map(snapshot(proxyKnown = false)).proxyConfigured)
    }

    @Test
    fun carrierCountryIsLowercaseTwoLettersOrNull() {
        assertEquals("vn", NetworkEvidenceMapper.normaliseCountryIso("VN"))
        assertEquals("us", NetworkEvidenceMapper.normaliseCountryIso(" us "))
        assertNull(NetworkEvidenceMapper.normaliseCountryIso(""))
        assertNull(NetworkEvidenceMapper.normaliseCountryIso("   "))
        assertNull(NetworkEvidenceMapper.normaliseCountryIso(null))
        assertNull(NetworkEvidenceMapper.normaliseCountryIso("usa"))
        assertNull(NetworkEvidenceMapper.normaliseCountryIso("4 "))
    }

    @Test
    fun collectorMapsProbeFailures() = runBlocking {
        assertEquals(
            UnavailableReason.PERMISSION_DENIED,
            DefaultNetworkCollector({ throw SecurityException() }, Dispatchers.IO).collect().reason,
        )
        assertEquals(
            UnavailableReason.UNSUPPORTED,
            DefaultNetworkCollector({ throw NetworkUnsupportedException() }, Dispatchers.IO).collect().reason,
        )
        assertEquals(
            UnavailableReason.ERROR,
            DefaultNetworkCollector({ throw IllegalStateException() }, Dispatchers.IO).collect().reason,
        )
        assertEquals("wifi", DefaultNetworkCollector({ snapshot() }, Dispatchers.IO).collect().connectionType)
    }
}
