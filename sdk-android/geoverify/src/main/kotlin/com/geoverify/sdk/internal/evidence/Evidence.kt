package com.geoverify.sdk.internal.evidence

import com.geoverify.sdk.internal.core.SdkInfo

/** Section `status` (protocol §6). */
internal enum class SectionStatus(val wire: String) {
    COLLECTED("collected"),
    UNAVAILABLE("unavailable"),
    NOT_REQUESTED("not_requested"),
}

/** Section `reason` when unavailable (protocol §6). Unavailable is never negative evidence. */
internal enum class UnavailableReason(val wire: String) {
    PERMISSION_DENIED("permission_denied"),
    SERVICES_DISABLED("services_disabled"),
    TIMEOUT("timeout"),
    UNSUPPORTED("unsupported"),
    RESTRICTED("restricted"),
    ERROR("error"),
}

/** `location.permission` values the Android SDK can produce. */
internal enum class LocationPermission(val wire: String) {
    PRECISE("precise"),
    APPROXIMATE("approximate"),
    DENIED("denied"),
}

/** One fix as it appears in the evidence document (protocol §6 "Fields"). */
internal data class FixEvidence(
    val latitude: Double,
    val longitude: Double,
    val horizontalAccuracyM: Double,
    val altitudeM: Double?,
    val verticalAccuracyM: Double?,
    val speedMps: Double?,
    val speedAccuracyMps: Double?,
    val courseDeg: Double?,
    val courseAccuracyDeg: Double?,
    val timestampMs: Long,
    val ageMs: Long?,
    val provider: String,
    val simulated: Boolean?,
    /** Always null on Android: the platform does not say whether a fix came from an accessory. */
    val fromAccessory: Boolean? = null,
)

internal data class LocationSection(
    val status: SectionStatus,
    val reason: UnavailableReason?,
    val permission: LocationPermission,
    val fixes: List<FixEvidence>,
    val localAnomalies: List<String>,
)

internal data class IntegritySection(
    val status: SectionStatus,
    val reason: UnavailableReason? = null,
    val indicators: List<String> = emptyList(),
) {
    companion object {
        val NOT_REQUESTED: IntegritySection = IntegritySection(SectionStatus.NOT_REQUESTED)
        fun unavailable(reason: UnavailableReason): IntegritySection = IntegritySection(SectionStatus.UNAVAILABLE, reason)
    }
}

internal data class NetworkSection(
    val status: SectionStatus,
    val reason: UnavailableReason? = null,
    val connectionType: String? = null,
    val vpnActive: Boolean? = null,
    val proxyConfigured: Boolean? = null,
    val carrierCountryIso: String? = null,
) {
    companion object {
        val NOT_REQUESTED: NetworkSection = NetworkSection(SectionStatus.NOT_REQUESTED)
        fun unavailable(reason: UnavailableReason): NetworkSection = NetworkSection(SectionStatus.UNAVAILABLE, reason)
    }
}

internal data class MotionSection(
    val status: SectionStatus,
    val reason: UnavailableReason? = null,
    val windowMs: Long? = null,
    val sampleCount: Long? = null,
    val accelMagnitudeMean: Double? = null,
    val accelMagnitudeStddev: Double? = null,
    val gyroMagnitudeMean: Double? = null,
    val gyroMagnitudeStddev: Double? = null,
) {
    companion object {
        val NOT_REQUESTED: MotionSection = MotionSection(SectionStatus.NOT_REQUESTED)
        fun unavailable(reason: UnavailableReason): MotionSection = MotionSection(SectionStatus.UNAVAILABLE, reason)
    }
}

/** `radio.cells[].type` (protocol §6.4). CDMA cells are never reported. */
internal enum class CellType(val wire: String) {
    GSM("gsm"),
    WCDMA("wcdma"),
    TDSCDMA("tdscdma"),
    LTE("lte"),
    NR("nr"),
}

/** One Wi-Fi access point in `radio.wifi` (protocol §6.4). Never carries the network name (SSID). */
internal data class WifiEvidence(
    /** Lowercase `xx:xx:xx:xx:xx:xx`, globally administered unicast. */
    val bssid: String,
    /** −127…0, or null. */
    val rssiDbm: Int?,
    /** 2000–8000, or null. */
    val frequencyMhz: Int?,
    val connected: Boolean,
    /** Age at `collected_at_ms`, 0…86 400 000, or null. */
    val ageMs: Long?,
)

/** One cell in `radio.cells` (protocol §6.4). Every value is within the schema range or null. */
internal data class CellEvidence(
    val type: CellType,
    val mcc: String?,
    val mnc: String?,
    val areaCode: Int?,
    val cellId: Long?,
    val pci: Int?,
    val signalDbm: Int?,
    val timingAdvance: Int?,
    val registered: Boolean,
    val ageMs: Long?,
)

/** `radio` (schema 1.2, protocol §6.4). Always present in the document: `not_requested` when the policy disables it. */
internal data class RadioSection(
    val status: SectionStatus,
    val reason: UnavailableReason? = null,
    /** Connected first, then strongest first; at most `policy.radio.max_wifi`. */
    val wifi: List<WifiEvidence> = emptyList(),
    /** Registered first, then strongest first; at most `policy.radio.max_cells`. */
    val cells: List<CellEvidence> = emptyList(),
) {
    companion object {
        val NOT_REQUESTED: RadioSection = RadioSection(SectionStatus.NOT_REQUESTED)
        fun unavailable(reason: UnavailableReason): RadioSection = RadioSection(SectionStatus.UNAVAILABLE, reason)
    }
}

/** The evidence document, schema 1.2 (protocol §6, schema/evidence-v1.schema.json). */
internal data class EvidenceDocument(
    val challengeId: String,
    val appId: String,
    val appVersion: String?,
    val installId: String,
    val osVersion: String,
    val model: String?,
    val utcOffsetMinutes: Int?,
    val collectedAtMs: Long,
    val collectionDurationMs: Long?,
    val location: LocationSection,
    val integrity: IntegritySection,
    val network: NetworkSection,
    val motion: MotionSection,
    val radio: RadioSection,
    val schemaVersion: String = SCHEMA_VERSION,
    val platform: String = SdkInfo.PLATFORM,
    val sdkName: String = SdkInfo.NAME,
    val sdkVersion: String = SdkInfo.VERSION,
    val osName: String = SdkInfo.OS_NAME,
) {
    companion object {
        /** 1.2 adds the `radio` section (protocol §6.4); Android never emits the iOS-only `device_check` (1.1). */
        const val SCHEMA_VERSION: String = "1.2"
    }
}
