package com.geoverify.sdk.internal.evidence

import com.geoverify.sdk.internal.core.json.JsonArray
import com.geoverify.sdk.internal.core.json.JsonObject
import com.geoverify.sdk.internal.core.json.jsonObject

/**
 * Serialises the evidence document to the exact UTF-8 bytes that are hashed and sent (protocol §3, §6).
 *
 * The orchestrator calls [serialize] **once** per verification and reuses the bytes for the request hash and
 * every submission attempt; the backend hashes the bytes before parsing, so no canonicalisation is needed.
 *
 * Keys are snake_case and follow the order of the protocol samples. Nullable fix, Wi-Fi and cell fields are written
 * as explicit `null` (absent and null mean the same: unknown). Section fields other than `status`/`reason` are written only
 * when the section was collected; `reason` only when it is unavailable.
 */
internal object EvidenceSerializer {

    fun serialize(document: EvidenceDocument): ByteArray = toJson(document).toJsonBytes()

    fun toJson(d: EvidenceDocument): JsonObject = jsonObject {
        put("schema_version", d.schemaVersion)
        put("challenge_id", d.challengeId)
        put("platform", d.platform)
        put("sdk", jsonObject {
            put("name", d.sdkName)
            put("version", d.sdkVersion)
        })
        put("app", jsonObject {
            put("app_id", d.appId)
            put("app_version", d.appVersion)
        })
        put("device", jsonObject {
            put("install_id", d.installId)
            put("os_name", d.osName)
            put("os_version", d.osVersion)
            put("model", d.model)
            put("utc_offset_minutes", d.utcOffsetMinutes)
        })
        put("collected_at_ms", d.collectedAtMs)
        put("collection_duration_ms", d.collectionDurationMs)
        put("location", location(d.location))
        put("integrity", integrity(d.integrity))
        put("network", network(d.network))
        put("motion", motion(d.motion))
        put("radio", radio(d.radio))
    }

    private fun location(s: LocationSection): JsonObject = jsonObject {
        put("status", s.status.wire)
        if (s.status == SectionStatus.UNAVAILABLE) put("reason", s.reason?.wire)
        put("permission", s.permission.wire)
        put("fixes", JsonArray(s.fixes.map { fix(it) }))
        putStrings("local_anomalies", s.localAnomalies)
    }

    private fun fix(f: FixEvidence): JsonObject = jsonObject {
        put("latitude", f.latitude)
        put("longitude", f.longitude)
        put("horizontal_accuracy_m", f.horizontalAccuracyM)
        put("altitude_m", f.altitudeM)
        put("vertical_accuracy_m", f.verticalAccuracyM)
        put("speed_mps", f.speedMps)
        put("speed_accuracy_mps", f.speedAccuracyMps)
        put("course_deg", f.courseDeg)
        put("course_accuracy_deg", f.courseAccuracyDeg)
        put("timestamp_ms", f.timestampMs)
        put("age_ms", f.ageMs)
        put("provider", f.provider)
        put("simulated", f.simulated)
        put("from_accessory", f.fromAccessory)
    }

    private fun integrity(s: IntegritySection): JsonObject = jsonObject {
        put("status", s.status.wire)
        when (s.status) {
            SectionStatus.COLLECTED -> putStrings("indicators", s.indicators)
            SectionStatus.UNAVAILABLE -> put("reason", s.reason?.wire)
            SectionStatus.NOT_REQUESTED -> Unit
        }
    }

    private fun network(s: NetworkSection): JsonObject = jsonObject {
        put("status", s.status.wire)
        when (s.status) {
            SectionStatus.COLLECTED -> {
                put("connection_type", s.connectionType)
                put("vpn_active", s.vpnActive)
                put("proxy_configured", s.proxyConfigured)
                put("carrier_country_iso", s.carrierCountryIso)
            }
            SectionStatus.UNAVAILABLE -> put("reason", s.reason?.wire)
            SectionStatus.NOT_REQUESTED -> Unit
        }
    }

    private fun motion(s: MotionSection): JsonObject = jsonObject {
        put("status", s.status.wire)
        when (s.status) {
            SectionStatus.COLLECTED -> {
                put("window_ms", s.windowMs)
                put("sample_count", s.sampleCount)
                put("accel_magnitude_mean", s.accelMagnitudeMean)
                put("accel_magnitude_stddev", s.accelMagnitudeStddev)
                put("gyro_magnitude_mean", s.gyroMagnitudeMean)
                put("gyro_magnitude_stddev", s.gyroMagnitudeStddev)
            }
            SectionStatus.UNAVAILABLE -> put("reason", s.reason?.wire)
            SectionStatus.NOT_REQUESTED -> Unit
        }
    }

    private fun radio(s: RadioSection): JsonObject = jsonObject {
        put("status", s.status.wire)
        when (s.status) {
            SectionStatus.COLLECTED -> {
                put("wifi", JsonArray(s.wifi.map { wifi(it) }))
                put("cells", JsonArray(s.cells.map { cell(it) }))
            }
            SectionStatus.UNAVAILABLE -> put("reason", s.reason?.wire)
            SectionStatus.NOT_REQUESTED -> Unit
        }
    }

    private fun wifi(w: WifiEvidence): JsonObject = jsonObject {
        put("bssid", w.bssid)
        put("rssi_dbm", w.rssiDbm)
        put("frequency_mhz", w.frequencyMhz)
        put("connected", w.connected)
        put("age_ms", w.ageMs)
    }

    private fun cell(c: CellEvidence): JsonObject = jsonObject {
        put("type", c.type.wire)
        put("mcc", c.mcc)
        put("mnc", c.mnc)
        put("area_code", c.areaCode)
        put("cell_id", c.cellId)
        put("pci", c.pci)
        put("signal_dbm", c.signalDbm)
        put("timing_advance", c.timingAdvance)
        put("registered", c.registered)
        put("age_ms", c.ageMs)
    }
}
