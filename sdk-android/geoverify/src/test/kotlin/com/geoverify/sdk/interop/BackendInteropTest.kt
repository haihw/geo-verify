package com.geoverify.sdk.interop

import com.geoverify.sdk.Environment
import com.geoverify.sdk.GeoVerifyConfiguration
import com.geoverify.sdk.VerificationLevel
import com.geoverify.sdk.VerificationOptions
import com.geoverify.sdk.VerificationReason
import com.geoverify.sdk.VerificationResult
import com.geoverify.sdk.internal.attestation.AttestationPayload
import com.geoverify.sdk.internal.attestation.AttestationProvider
import com.geoverify.sdk.internal.attestation.AttestationUnavailableReason
import com.geoverify.sdk.internal.configuration.ConfigurationValidator
import com.geoverify.sdk.internal.configuration.LocationPolicy
import com.geoverify.sdk.internal.core.Base64Url
import com.geoverify.sdk.internal.core.Clock
import com.geoverify.sdk.internal.core.Dependencies
import com.geoverify.sdk.internal.core.DeviceSnapshot
import com.geoverify.sdk.internal.core.VerificationOrchestrator
import com.geoverify.sdk.internal.core.json.JsonObject
import com.geoverify.sdk.internal.core.json.JsonReader
import com.geoverify.sdk.internal.evidence.IntegritySection
import com.geoverify.sdk.internal.evidence.LocationPermission
import com.geoverify.sdk.internal.evidence.SectionStatus
import com.geoverify.sdk.internal.location.LocationCollector
import com.geoverify.sdk.internal.location.LocationOutcome
import com.geoverify.sdk.internal.location.RawFix
import com.geoverify.sdk.internal.transport.HttpUrlConnectionTransport
import com.geoverify.sdk.testing.DirectExecutor
import com.geoverify.sdk.testing.FakeIntegrityCollector
import com.geoverify.sdk.testing.FakeLocationAccess
import com.geoverify.sdk.testing.FakeMotionCollector
import com.geoverify.sdk.testing.FakeNetworkCollector
import com.geoverify.sdk.testing.FakeRadioCollector
import com.geoverify.sdk.testing.RecordingBackoff
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.net.HttpURLConnection
import java.net.URI
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.UUID

/**
 * Runs the SDK's real orchestrator and HTTP transport against a running backend, so the wire contract is
 * exercised end to end: challenge parsing, policy, evidence bytes, request binding, decision mapping and the
 * signed decision token.
 *
 * Opt-in: skipped unless `-Dgeoverify.backendUrl` is set (`scripts/interop.sh` starts a backend with
 * `backend/config/dev.json` and sets it). Only the platform collectors are fakes: there is no GPS, Play
 * Integrity, sensor or radio on the JVM. The fake radio reports the shared sample's environment (three access
 * points, two LTE cells), so the cases keep working when the backend's policy enables `radio`.
 */
class BackendInteropTest {

    private val baseUrl: String? = System.getProperty("geoverify.backendUrl")?.takeIf { it.isNotBlank() }

    @Before
    fun requireBackend() {
        assumeTrue("geoverify.backendUrl not set; start a backend with scripts/interop.sh", baseUrl != null)
    }

    /** Real time (the backend checks freshness against its own clock); Hanoi's offset to match the dev IP intel. */
    private object WallClock : Clock {
        override fun wallMillis(): Long = System.currentTimeMillis()
        override fun elapsedRealtimeNanos(): Long = System.nanoTime()
        override fun utcOffsetMinutes(atWallMillis: Long): Int = 420
    }

    /** Produces fixes taken "just now", at collection time. */
    private class LiveLocationCollector(
        private val accuracyM: Double = 6.5,
        private val simulated: Boolean = false,
    ) : LocationCollector {
        override suspend fun collect(policy: LocationPolicy, permission: LocationPermission): LocationOutcome {
            val now = WallClock.wallMillis()
            val elapsed = WallClock.elapsedRealtimeNanos()
            val fixes = listOf(800L, 300L).map { ageMs ->
                RawFix(
                    latitude = 21.028498, longitude = 105.854140, horizontalAccuracyM = accuracyM,
                    altitudeM = 12.9, verticalAccuracyM = 3.5, speedMps = 0.1, speedAccuracyMps = 0.5,
                    bearingDeg = null, bearingAccuracyDeg = null,
                    timeMillis = now - ageMs, elapsedRealtimeNanos = elapsed - ageMs * 1_000_000,
                    provider = "fused", simulated = simulated,
                )
            }
            return LocationOutcome(fixes, null)
        }
    }

    /** No Play Integrity on the JVM: the SDK reports attestation as unavailable, as on a device without Play. */
    private object NoAttestation : AttestationProvider {
        override suspend fun warmUp() = Unit
        override suspend fun attest(requestHash: ByteArray): AttestationPayload =
            AttestationPayload.None(AttestationUnavailableReason.UNSUPPORTED)
    }

    private fun verify(
        level: VerificationLevel = VerificationLevel.STANDARD,
        location: LocationCollector = LiveLocationCollector(),
        permission: LocationPermission = LocationPermission.PRECISE,
        integrity: IntegritySection = IntegritySection(SectionStatus.COLLECTED),
        options: VerificationOptions = VerificationOptions(15_000),
    ): VerificationResult {
        val configuration = GeoVerifyConfiguration(CLIENT_KEY, Environment.Custom(baseUrl!!), level)
        val installId = UUID.randomUUID().toString() // fresh install per case: no cross-test history
        val dependencies = Dependencies(
            clock = WallClock,
            locationAccess = FakeLocationAccess(permission = permission),
            locationCollector = location,
            integrityCollector = FakeIntegrityCollector(integrity),
            networkCollector = FakeNetworkCollector(),
            motionCollector = FakeMotionCollector(),
            // The sample's radio environment, seen just now: plausible whether or not the backend enables `radio`.
            radioCollector = FakeRadioCollector(WallClock),
            attestation = NoAttestation,
            transport = HttpUrlConnectionTransport(Dispatchers.IO),
            installIdStore = { installId },
            deviceInfo = { DeviceSnapshot(appId = APP_ID, appVersion = "1.0 (1)", osVersion = "15", model = "Pixel 8") },
            workDispatcher = Dispatchers.Default,
            mainExecutor = DirectExecutor,
            backgroundScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
            backoff = RecordingBackoff(),
        )
        val orchestrator = VerificationOrchestrator(ConfigurationValidator.validate(configuration)!!, dependencies)
        return runBlocking { orchestrator.verify(options) }
    }

    @Test
    fun genuineFixIsVerifiedAndTheTokenAndRecordCheckOut() {
        val result = verify()
        assertTrue("expected Verified, got $result", result is VerificationResult.Verified)
        result as VerificationResult.Verified
        assertEquals(21.028498, result.location.latitude, 1e-9)

        // The decision token verifies against the backend's published key (what the app's backend does).
        val claims = verifyToken(result.receipt.decisionToken)
        assertEquals(result.receipt.verificationId, claims.string("sub"))
        assertEquals("VERIFIED", claims.string("dec"))
        assertEquals("android", claims.string("plt"))
        assertEquals(APP_ID, claims.string("app"))

        // The server-to-server lookup returns the same decision.
        val record = getJson("/v1/verifications/${result.receipt.verificationId}", "Bearer $SECRET_KEY")
        assertEquals("VERIFIED", record.string("decision"))
    }

    @Test
    fun contextAndSubjectAreEchoedInTheSignedToken() {
        val context = "ctx-" + UUID.randomUUID()
        val subject = "subj-interop-1"
        val result = verify(options = VerificationOptions(15_000, context = context, subject = subject))
        val receipt = result.receipt
        assertNotNull("expected a server decision, got $result", receipt)

        // What the customer's backend checks: ctx is the one-time value it issued, subj is the signed-in account.
        val claims = verifyToken(receipt!!.decisionToken)
        assertEquals(context, claims.string("ctx"))
        assertEquals(subject, claims.string("subj"))
        assertEquals(receipt.verificationId, claims.string("sub"))
    }

    @Test
    fun simulatedFixIsRejected() {
        val result = verify(location = LiveLocationCollector(simulated = true))
        assertTrue("expected Rejected, got $result", result is VerificationResult.Rejected)
        assertEquals(VerificationReason.LOCATION_SIMULATED, (result as VerificationResult.Rejected).reason)
    }

    @Test
    fun approximateOnlyLocationIsUnableToVerify() {
        val result = verify(location = LiveLocationCollector(accuracyM = 3000.0), permission = LocationPermission.APPROXIMATE)
        assertTrue("expected UnableToVerify, got $result", result is VerificationResult.UnableToVerify)
        assertEquals(VerificationReason.PRECISE_LOCATION_REQUIRED, (result as VerificationResult.UnableToVerify).reason)
    }

    @Test
    fun hookingIndicatorsAreNotVerified() {
        val result = verify(integrity = IntegritySection(SectionStatus.COLLECTED, indicators = listOf("hooking.frida", "root.magisk")))
        assertTrue("expected Suspicious or Rejected, got $result", result is VerificationResult.Suspicious || result is VerificationResult.Rejected)
        assertTrue(result.reasons().contains(VerificationReason.DEVICE_INTEGRITY_COMPROMISED))
    }

    @Test
    fun highLevelWithoutAttestationIsUnableToVerify() {
        val result = verify(level = VerificationLevel.HIGH)
        assertTrue("expected UnableToVerify, got $result", result is VerificationResult.UnableToVerify)
        assertEquals(VerificationReason.ATTESTATION_UNAVAILABLE, (result as VerificationResult.UnableToVerify).reason)
    }

    private fun VerificationResult.reasons(): List<VerificationReason> = when (this) {
        is VerificationResult.Verified -> emptyList()
        is VerificationResult.Suspicious -> reasons
        is VerificationResult.Rejected -> reasons
        is VerificationResult.UnableToVerify -> reasons
    }

    private fun getJson(path: String, authorization: String? = null): JsonObject {
        val connection = URI(baseUrl + path).toURL().openConnection() as HttpURLConnection
        try {
            authorization?.let { connection.setRequestProperty("Authorization", it) }
            assertEquals("GET $path", 200, connection.responseCode)
            return JsonReader.parse(connection.inputStream.readBytes()).asObject()!!
        } finally {
            connection.disconnect()
        }
    }

    /** Verifies a compact EdDSA JWS against `/v1/keys` and returns its claims. */
    private fun verifyToken(token: String): JsonObject {
        val parts = token.split('.')
        assertEquals(3, parts.size)
        val header = JsonReader.parse(Base64Url.decode(parts[0])).asObject()!!
        assertEquals("EdDSA", header.string("alg"))
        val jwk = getJson("/v1/keys").array("keys")!!.items.map { it.asObject()!! }.first { it.string("kid") == header.string("kid") }
        // Raw 32-byte Ed25519 key → X.509 SubjectPublicKeyInfo.
        val spki = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00) + Base64Url.decode(jwk.string("x")!!)
        val verifier = Signature.getInstance("Ed25519")
        verifier.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(spki)))
        verifier.update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
        assertTrue("decision token signature", verifier.verify(Base64Url.decode(parts[2])))
        return JsonReader.parse(Base64Url.decode(parts[1])).asObject()!!
    }

    private companion object {
        // Throwaway local-development credentials from backend/config/dev.json.
        const val CLIENT_KEY = "pk_test_localdev"
        const val SECRET_KEY = "sk_test_localdev_only"
        const val APP_ID = "com.example.geoapp"
    }
}
