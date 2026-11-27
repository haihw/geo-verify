package com.example.geoapp

import com.geoverify.sdk.VerificationReason
import com.geoverify.sdk.VerificationResult
import java.util.Locale

/** What the screen shows for one verification. */
data class Outcome(
    val decision: String,
    val reasons: List<String>,
    val verificationId: String?,
    val location: String?,
    val hint: String?,
    val elapsedMillis: Long,
) {
    companion object {
        fun from(result: VerificationResult, elapsedMillis: Long): Outcome {
            val (decision, reasons, location) = when (result) {
                is VerificationResult.Verified -> Triple(
                    "VERIFIED",
                    emptyList(),
                    format(result.location.latitude, result.location.longitude, result.location.horizontalAccuracyMeters),
                )
                is VerificationResult.Suspicious -> Triple(
                    "SUSPICIOUS",
                    result.reasons,
                    result.location?.let { format(it.latitude, it.longitude, it.horizontalAccuracyMeters) },
                )
                is VerificationResult.Rejected -> Triple("REJECTED", result.reasons, null)
                is VerificationResult.UnableToVerify -> Triple("UNABLE_TO_VERIFY", result.reasons, null)
            }
            return Outcome(
                decision = decision,
                reasons = reasons.map { it.code },
                verificationId = result.receipt?.verificationId,
                location = location,
                hint = reasons.firstNotNullOfOrNull(::hint),
                elapsedMillis = elapsedMillis,
            )
        }

        private fun format(latitude: Double, longitude: Double, accuracy: Double): String =
            String.format(Locale.US, "%.5f, %.5f (±%.0f m)", latitude, longitude, accuracy)

        private fun hint(reason: VerificationReason): String? = when (reason) {
            VerificationReason.CONFIGURATION_INVALID ->
                "The SDK accepts https, or plain http only to localhost, 127.0.0.1 or ::1 (so not 10.0.2.2). " +
                    "Use http://127.0.0.1:8080 after `adb reverse tcp:8080 tcp:8080`."
            VerificationReason.NETWORK_UNAVAILABLE, VerificationReason.SERVICE_UNAVAILABLE ->
                "Is the backend running (cd backend && npm start), and did you run `adb reverse tcp:8080 tcp:8080`?"
            VerificationReason.LOCATION_PERMISSION_DENIED -> "Allow location for GeoVerify Sample in Settings."
            VerificationReason.LOCATION_SERVICES_DISABLED -> "Turn on Location in Settings."
            VerificationReason.LOCATION_UNAVAILABLE ->
                "No fix. On the emulator: Extended controls → Location, or `adb emu geo fix <lon> <lat>`."
            VerificationReason.NETWORK_LOCATION_MISMATCH ->
                "The local backend geolocates 127.0.0.1 to Hanoi (dev.json); simulate a location there."
            else -> null
        }
    }
}
