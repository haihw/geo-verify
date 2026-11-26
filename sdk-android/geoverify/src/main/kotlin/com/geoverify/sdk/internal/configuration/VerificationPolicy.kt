package com.geoverify.sdk.internal.configuration

import com.geoverify.sdk.internal.core.json.JsonObject

/** `policy.attestation` (protocol §4). */
internal enum class AttestationRequirement { REQUIRED, PREFERRED, DISABLED }

internal data class LocationPolicy(
    val desiredAccuracyM: Double,
    val timeoutMs: Long,
    val maxFixAgeMs: Long,
    val maxFixes: Int,
)

internal data class MotionPolicy(
    val enabled: Boolean,
    val windowMs: Long,
    val sampleRateHz: Int,
)

/**
 * The remote configuration delivered with each challenge (protocol §4). It replaces the SDK's local defaults
 * for one verification, so operators can tighten collection without an app release.
 */
internal data class VerificationPolicy(
    val attestation: AttestationRequirement,
    val location: LocationPolicy,
    val motion: MotionPolicy,
    val networkEnabled: Boolean,
    val integrityChecksEnabled: Boolean,
) {
    companion object {
        /** Local defaults, equal to the protocol's sample policy. Used for any field the backend omits. */
        val DEFAULT: VerificationPolicy = VerificationPolicy(
            attestation = AttestationRequirement.PREFERRED,
            location = LocationPolicy(desiredAccuracyM = 100.0, timeoutMs = 8_000, maxFixAgeMs = 30_000, maxFixes = 3),
            motion = MotionPolicy(enabled = true, windowMs = 1_000, sampleRateHz = 50),
            networkEnabled = true,
            integrityChecksEnabled = true,
        )

        /** The evidence schema allows at most 20 fixes. */
        const val MAX_FIXES_LIMIT: Int = 20

        /** Without HIGH_SAMPLING_RATE_SENSORS, Android 12+ caps sensors at 200 Hz. */
        const val MAX_SAMPLE_RATE_HZ: Int = 200

        /** Schema bound for `motion.window_ms`. */
        const val MAX_MOTION_WINDOW_MS: Long = 60_000

        /** Collection longer than this would not fit any sensible caller timeout; also bounds battery use. */
        const val MAX_LOCATION_TIMEOUT_MS: Long = 60_000

        /**
         * Parses `policy`, falling back to [DEFAULT] per field and clamping values to what the schema and the
         * platform allow. Unknown fields are ignored. An unknown `attestation` value is treated as `preferred`,
         * so a newer backend value never silently disables attestation.
         */
        fun parse(policy: JsonObject?): VerificationPolicy {
            if (policy == null) return DEFAULT
            val d = DEFAULT
            val attestation = when (policy.string("attestation")) {
                "required" -> AttestationRequirement.REQUIRED
                "disabled" -> AttestationRequirement.DISABLED
                else -> AttestationRequirement.PREFERRED
            }
            val loc = policy.obj("location")
            val location = LocationPolicy(
                desiredAccuracyM = loc?.double("desired_accuracy_m")?.takeIf { it.isFinite() && it > 0 }
                    ?: d.location.desiredAccuracyM,
                timeoutMs = (loc?.long("timeout_ms") ?: d.location.timeoutMs).coerceIn(1, MAX_LOCATION_TIMEOUT_MS),
                maxFixAgeMs = (loc?.long("max_fix_age_ms") ?: d.location.maxFixAgeMs).coerceAtLeast(0),
                maxFixes = (loc?.long("max_fixes") ?: d.location.maxFixes.toLong())
                    .coerceIn(1, MAX_FIXES_LIMIT.toLong()).toInt(),
            )
            val mot = policy.obj("motion")
            val motion = MotionPolicy(
                enabled = mot?.boolean("enabled") ?: d.motion.enabled,
                windowMs = (mot?.long("window_ms") ?: d.motion.windowMs).coerceIn(1, MAX_MOTION_WINDOW_MS),
                sampleRateHz = (mot?.long("sample_rate_hz") ?: d.motion.sampleRateHz.toLong())
                    .coerceIn(1, MAX_SAMPLE_RATE_HZ.toLong()).toInt(),
            )
            return VerificationPolicy(
                attestation = attestation,
                location = location,
                motion = motion,
                networkEnabled = policy.obj("network")?.boolean("enabled") ?: d.networkEnabled,
                integrityChecksEnabled = policy.obj("integrity_checks")?.boolean("enabled") ?: d.integrityChecksEnabled,
            )
        }
    }
}
