package com.geoverify.sdk.internal.core

import com.geoverify.sdk.Environment
import com.geoverify.sdk.GeoVerifyConfiguration
import com.geoverify.sdk.VerificationLevel
import com.geoverify.sdk.VerificationOptions
import com.geoverify.sdk.VerificationReason
import com.geoverify.sdk.VerificationResult
import com.geoverify.sdk.internal.attestation.AttestationPayload
import com.geoverify.sdk.internal.attestation.AttestationUnavailableReason
import com.geoverify.sdk.internal.attestation.RequestBinding
import com.geoverify.sdk.internal.configuration.ConfigurationValidator
import com.geoverify.sdk.internal.configuration.RadioPolicy
import com.geoverify.sdk.internal.core.json.JsonObject
import com.geoverify.sdk.internal.core.json.JsonReader
import com.geoverify.sdk.internal.evidence.CellType
import com.geoverify.sdk.internal.evidence.LocationPermission
import com.geoverify.sdk.internal.evidence.UnavailableReason
import com.geoverify.sdk.internal.location.LocationOutcome
import com.geoverify.sdk.internal.network.DefaultRadioCollector
import com.geoverify.sdk.internal.network.RadioCapture
import com.geoverify.sdk.internal.network.RadioCollector
import com.geoverify.sdk.internal.network.RawCell
import com.geoverify.sdk.internal.network.RawWifiAp
import com.geoverify.sdk.internal.network.WifiSnapshot
import com.geoverify.sdk.internal.transport.GeoVerifyApi
import com.geoverify.sdk.internal.transport.HttpRequest
import com.geoverify.sdk.testing.CHALLENGE_ID
import com.geoverify.sdk.testing.FakeRadioProbe
import com.geoverify.sdk.testing.INSTALL_ID
import com.geoverify.sdk.testing.NONCE_B64
import com.geoverify.sdk.testing.NOW_MS
import com.geoverify.sdk.testing.TestEnvironment
import com.geoverify.sdk.testing.TestVectors
import com.geoverify.sdk.testing.challengeBody
import com.geoverify.sdk.testing.decisionBody
import com.geoverify.sdk.testing.jsonResponse
import com.geoverify.sdk.testing.rawFix
import com.geoverify.sdk.testing.textResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CountDownLatch
import kotlin.coroutines.cancellation.CancellationException

class VerificationOrchestratorTest {

    private val env = TestEnvironment()
    private val challenges = GeoVerifyApi.CHALLENGES_PATH
    private val verifications = GeoVerifyApi.VERIFICATIONS_PATH

    private fun orchestrator(
        configuration: GeoVerifyConfiguration = GeoVerifyConfiguration("pk_test_abc", Environment.SANDBOX, VerificationLevel.HIGH, 42L),
    ) = VerificationOrchestrator(ConfigurationValidator.validate(configuration)!!, env.dependencies())

    private fun verify(timeoutMillis: Long = 15_000): VerificationResult = verify(VerificationOptions(timeoutMillis))

    private fun verify(options: VerificationOptions): VerificationResult = runBlocking { orchestrator().verify(options) }

    private fun HttpRequest.json(): JsonObject = JsonReader.parse(body).asObject()!!

    private fun submittedEvidenceBytes(request: HttpRequest): ByteArray = Base64Url.decode(request.json().string("evidence")!!)

    private fun happyBackend() {
        env.transport.always(challenges) { jsonResponse(201, challengeBody()) }
        env.transport.always(verifications) { jsonResponse(200, decisionBody()) }
    }

    @Test
    fun happyPathBindsTheSubmittedEvidenceBytes() {
        happyBackend()
        val result = verify()

        assertTrue("got $result", result is VerificationResult.Verified)
        result as VerificationResult.Verified
        assertEquals("ver_2xP0b8mQ7rYc4Kd1Lw9fZt", result.receipt.verificationId)
        assertEquals(21.028498, result.location.latitude, 0.0)

        // Challenge request (protocol §4) and headers (§10).
        val challengeRequest = env.transport.requestsTo(challenges).single()
        assertEquals("https://sandbox.api.geoverify.example/v1/challenges", challengeRequest.url)
        val c = challengeRequest.json()
        assertEquals("verification", c.string("purpose"))
        assertEquals("android", c.string("platform"))
        assertEquals("com.example.geoapp", c.string("app_id"))
        assertEquals(INSTALL_ID, c.string("install_id"))
        assertEquals("0.1.0", c.string("sdk_version"))
        assertEquals("high", c.string("verification_level"))
        for (request in env.transport.requests) {
            assertEquals("pk_test_abc", request.headers["X-GeoVerify-Client-Key"])
            assertEquals("android/0.1.0", request.headers["X-GeoVerify-SDK"])
            assertEquals("GeoVerify-Android/0.1.0", request.headers["User-Agent"])
            assertEquals("application/json", request.headers["Content-Type"])
        }

        // Submission (§7): the request hash the attestation was asked to bind is §3 over the exact submitted bytes.
        val submission = env.transport.requestsTo(verifications).single()
        val body = submission.json()
        assertEquals(CHALLENGE_ID, body.string("challenge_id"))
        val evidenceBytes = submittedEvidenceBytes(submission)
        val expectedHash = RequestBinding.requestHash(CHALLENGE_ID, Base64Url.decode(NONCE_B64), evidenceBytes)
        assertArrayEquals(expectedHash, env.attestation.hashes.single())
        assertEquals(JsonReader.parse("""{"provider":"play_integrity","token":"token-abc"}"""), body.obj("attestation"))

        // The evidence decodes and is a schema 1.2 Android document with the same key set as the shared sample.
        val evidence = JsonReader.parse(evidenceBytes).asObject()!!
        val sample = TestVectors.json("evidence/android-valid.json")
        assertEquals(sample.members.keys, evidence.members.keys)
        for (section in listOf("sdk", "app", "device", "location", "integrity", "network", "motion", "radio")) {
            assertEquals(section, sample.obj(section)!!.members.keys, evidence.obj(section)!!.members.keys)
        }
        assertEquals(
            sample.obj("location")!!.array("fixes")!!.items[0].asObject()!!.members.keys,
            evidence.obj("location")!!.array("fixes")!!.items[0].asObject()!!.members.keys,
        )
        assertEquals("1.2", evidence.string("schema_version"))
        assertEquals(emptyList<String>(), TestVectors.evidenceSchema.validate(evidence))
        assertEquals(CHALLENGE_ID, evidence.string("challenge_id"))
        assertEquals("geoverify-android", evidence.obj("sdk")!!.string("name"))
        assertEquals(NOW_MS, evidence.long("collected_at_ms"))
        assertEquals("collected", evidence.obj("location")!!.string("status"))
        assertEquals("precise", evidence.obj("location")!!.string("permission"))
        assertEquals(200L, evidence.obj("location")!!.array("fixes")!!.items[0].asObject()!!.long("age_ms"))
        assertEquals(420L, evidence.obj("device")!!.long("utc_offset_minutes"))

        // Radio (§6.4): the policy limits reach the collector; ages are taken at collected_at_ms.
        assertEquals(RadioPolicy(enabled = true, maxWifi = 20, maxCells = 8), env.radio.lastPolicy)
        assertEquals(sample.obj("radio"), evidence.obj("radio"))
    }

    @Test
    fun permissionDeniedMakesNoHttpCalls() {
        happyBackend()
        env.locationAccess.permission = LocationPermission.DENIED
        assertEquals(ResultMapper.local(VerificationReason.LOCATION_PERMISSION_DENIED), verify())
        assertTrue(env.transport.requests.isEmpty())
        assertEquals(0, env.location.calls.get())
    }

    @Test
    fun locationServicesDisabledMakesNoHttpCalls() {
        happyBackend()
        env.locationAccess.enabled = false
        assertEquals(ResultMapper.local(VerificationReason.LOCATION_SERVICES_DISABLED), verify())
        assertTrue(env.transport.requests.isEmpty())
    }

    @Test
    fun networkUnavailableAfterBoundedRetries() {
        env.transport.always(challenges) { throw IOException("unreachable") }
        val result = verify()
        assertEquals(ResultMapper.local(VerificationReason.NETWORK_UNAVAILABLE), result)
        assertNull(result.receipt)
        assertEquals("1 attempt + 2 retries", 3, env.transport.requestsTo(challenges).size)
        assertEquals(listOf(500L, 1_000L), env.backoff.sleeps)
        assertTrue(env.transport.requestsTo(verifications).isEmpty())
    }

    @Test
    fun exhaustedServerErrorsAreServiceUnavailable() {
        env.transport.always(challenges) { textResponse(503, "busy") }
        assertEquals(ResultMapper.local(VerificationReason.SERVICE_UNAVAILABLE), verify())
        assertEquals(3, env.transport.requestsTo(challenges).size)
    }

    @Test
    fun serverErrorThenSuccessResendsTheIdenticalBody() {
        env.transport.always(challenges) { jsonResponse(201, challengeBody()) }
        env.transport.on(verifications, { textResponse(502, "bad gateway") }, { throw IOException("reset") })
        env.transport.always(verifications) { jsonResponse(200, decisionBody()) }

        val result = verify()

        assertTrue(result is VerificationResult.Verified)
        val bodies = env.transport.requestsTo(verifications).map { it.body }
        assertEquals(3, bodies.size)
        assertArrayEquals(bodies[0], bodies[1])
        assertArrayEquals(bodies[0], bodies[2])
        assertEquals("attested once, not per attempt", 1, env.attestation.hashes.size)
        assertEquals("single challenge", 1, env.transport.requestsTo(challenges).size)
        assertEquals(listOf(500L, 1_000L), env.backoff.sleeps)
    }

    @Test
    fun rateLimitedIsNotRetried() {
        env.transport.always(challenges) { textResponse(429, """{"error":{"code":"rate_limited","message":"slow down"}}""") }
        assertEquals(ResultMapper.local(VerificationReason.RATE_LIMITED), verify())
        assertEquals(1, env.transport.requests.size)
        assertTrue(env.backoff.sleeps.isEmpty())
    }

    @Test
    fun rateLimitedSubmissionIsNotRetried() {
        env.transport.always(challenges) { jsonResponse(201, challengeBody()) }
        env.transport.always(verifications) { textResponse(429, "") }
        assertEquals(ResultMapper.local(VerificationReason.RATE_LIMITED), verify())
        assertEquals(1, env.transport.requestsTo(verifications).size)
    }

    @Test
    fun rejectedClientKeyIsConfigurationInvalid() {
        env.transport.always(challenges) { textResponse(401, """{"error":{"code":"invalid_client_key","message":""}}""") }
        assertEquals(ResultMapper.local(VerificationReason.CONFIGURATION_INVALID), verify())
        assertEquals(1, env.transport.requests.size)
    }

    @Test
    fun undecodableResponseIsInternalError() {
        env.transport.always(challenges) { jsonResponse(201, challengeBody()) }
        env.transport.always(verifications) { textResponse(200, "<html>proxy login</html>") }
        assertEquals(ResultMapper.local(VerificationReason.INTERNAL_ERROR), verify())
        assertEquals(1, env.transport.requestsTo(verifications).size)
    }

    @Test
    fun challengeWithoutUsableNonceIsInternalError() {
        env.transport.always(challenges) { textResponse(201, """{"challenge_id":"chl_x","nonce":"!!"}""") }
        assertEquals(ResultMapper.local(VerificationReason.INTERNAL_ERROR), verify())
        assertTrue(env.transport.requestsTo(verifications).isEmpty())
    }

    @Test
    fun challengeExpiredRestartsExactlyOnce() {
        env.transport.on(challenges, { jsonResponse(201, challengeBody("chl_FIRSTFIRSTFIRST01")) }, { jsonResponse(201, challengeBody("chl_SECONDSECONDSEC02")) })
        env.transport.on(
            verifications,
            { jsonResponse(200, decisionBody("REJECTED", listOf("CHALLENGE_EXPIRED"), challengeId = "chl_FIRSTFIRSTFIRST01")) },
            { jsonResponse(200, decisionBody("VERIFIED", challengeId = "chl_SECONDSECONDSEC02")) },
        )
        val result = verify()
        assertTrue("got $result", result is VerificationResult.Verified)
        assertEquals(2, env.transport.requestsTo(challenges).size)
        val submissions = env.transport.requestsTo(verifications)
        assertEquals(listOf("chl_FIRSTFIRSTFIRST01", "chl_SECONDSECONDSEC02"), submissions.map { it.json().string("challenge_id") })
        assertEquals("fresh evidence for the new challenge", 2, env.location.calls.get())
        val secondEvidence = JsonReader.parse(submittedEvidenceBytes(submissions[1])).asObject()!!
        assertEquals("chl_SECONDSECONDSEC02", secondEvidence.string("challenge_id"))
    }

    @Test
    fun challengeExpiredTwiceIsReportedAfterOneRestart() {
        env.transport.always(challenges) { jsonResponse(201, challengeBody()) }
        env.transport.always(verifications) { jsonResponse(200, decisionBody("REJECTED", listOf("CHALLENGE_EXPIRED"))) }
        val result = verify()
        assertTrue(result is VerificationResult.Rejected)
        assertEquals(VerificationReason.CHALLENGE_EXPIRED, (result as VerificationResult.Rejected).reason)
        assertEquals(2, env.transport.requestsTo(challenges).size)
        assertEquals(2, env.transport.requestsTo(verifications).size)
    }

    @Test
    fun otherRejectionsAreNotRestarted() {
        env.transport.always(challenges) { jsonResponse(201, challengeBody()) }
        env.transport.always(verifications) { jsonResponse(200, decisionBody("REJECTED", listOf("REPLAY_DETECTED", "CHALLENGE_EXPIRED"))) }
        val result = verify() as VerificationResult.Rejected
        assertEquals(VerificationReason.REPLAY_DETECTED, result.reason)
        assertEquals(1, env.transport.requestsTo(challenges).size)
    }

    @Test
    fun wholeCallIsBoundedByTheTimeout() {
        happyBackend()
        env.location.hang = true
        val started = System.nanoTime()
        assertEquals(ResultMapper.local(VerificationReason.TIMEOUT), verify(timeoutMillis = 300))
        assertTrue((System.nanoTime() - started) / 1_000_000 < 5_000)
        assertTrue("location listener released", env.location.released.isCompleted)
        assertTrue(env.transport.requestsTo(verifications).isEmpty())
    }

    @Test
    fun slowNetworkIsBoundedByTheTimeout() {
        env.transport.always(challenges) { awaitCancellation() }
        assertEquals(ResultMapper.local(VerificationReason.TIMEOUT), verify(timeoutMillis = 200))
    }

    @Test
    fun coroutineCancellationPropagatesAndReleasesCollectors() = runBlocking {
        happyBackend()
        env.location.hang = true
        val call = async(Dispatchers.Default) { orchestrator().verify(VerificationOptions(60_000)) }
        withTimeout(5_000) { env.location.started.await() }
        call.cancel()
        val outcome = runCatching { call.await() }
        assertTrue("CancellationException propagates", outcome.exceptionOrNull() is CancellationException)
        withTimeout(5_000) { env.location.released.await() }
        assertTrue(env.transport.requestsTo(verifications).isEmpty())
    }

    @Test
    fun unknownReasonCodesArePreserved() {
        env.transport.always(challenges) { jsonResponse(201, challengeBody()) }
        env.transport.always(verifications) { jsonResponse(200, decisionBody("SUSPICIOUS", listOf("QUANTUM_TUNNELLING", "ANONYMIZING_NETWORK"))) }
        val result = verify() as VerificationResult.Suspicious
        assertEquals(listOf("QUANTUM_TUNNELLING", "ANONYMIZING_NETWORK"), result.reasons.map { it.code })
        assertEquals(VerificationReason.ANONYMIZING_NETWORK, result.reasons[1])
        assertTrue(result.receipt.decisionToken.isNotEmpty())
    }

    @Test
    fun attestationDisabledByPolicyIsNotAttempted() {
        env.transport.always(challenges) { jsonResponse(201, challengeBody(attestation = "disabled")) }
        env.transport.always(verifications) { jsonResponse(200, decisionBody()) }
        assertTrue(verify() is VerificationResult.Verified)
        assertTrue("provider not asked", env.attestation.hashes.isEmpty())
        val attestation = env.transport.requestsTo(verifications).single().json().obj("attestation")
        assertEquals(JsonReader.parse("""{"provider":"none","unavailable_reason":"disabled_by_policy"}"""), attestation)
    }

    @Test
    fun unavailableAttestationIsSentHonestly() {
        happyBackend()
        env.attestation.payload = AttestationPayload.None(AttestationUnavailableReason.PLAY_SERVICES_UNAVAILABLE)
        verify()
        val attestation = env.transport.requestsTo(verifications).single().json().obj("attestation")
        assertEquals(JsonReader.parse("""{"provider":"none","unavailable_reason":"play_services_unavailable"}"""), attestation)
    }

    @Test
    fun noFixesIsStillSubmittedAsUnavailable() {
        happyBackend()
        env.location.outcome = LocationOutcome(emptyList(), UnavailableReason.TIMEOUT)
        verify()
        val evidence = JsonReader.parse(submittedEvidenceBytes(env.transport.requestsTo(verifications).single())).asObject()!!
        val location = evidence.obj("location")!!
        assertEquals("unavailable", location.string("status"))
        assertEquals("timeout", location.string("reason"))
        assertEquals(0, location.array("fixes")!!.items.size)
    }

    @Test
    fun policyDisabledCollectorsAreNotRequested() {
        env.transport.always(challenges) { jsonResponse(201, challengeBody(motionEnabled = false)) }
        env.transport.always(verifications) { jsonResponse(200, decisionBody()) }
        verify()
        val evidence = JsonReader.parse(submittedEvidenceBytes(env.transport.requestsTo(verifications).single())).asObject()!!
        assertEquals(JsonReader.parse("""{"status":"not_requested"}"""), evidence.obj("motion"))
        assertEquals(0, env.motion.calls.get())
    }

    @Test
    fun localAnomaliesAreComputedFromTheSubmittedFixes() {
        happyBackend()
        env.location.outcome = LocationOutcome(
            listOf(
                rawFix(lat = 21.028511, lon = 105.854165, accuracy = 5.0, timeMs = NOW_MS - 10_000, elapsedNanos = 40_000_000_000L),
                rawFix(lat = 1.352083, lon = 103.819839, accuracy = 5.0, timeMs = NOW_MS - 5_000, elapsedNanos = 45_000_000_000L),
            ),
            null,
        )
        verify()
        val evidence = JsonReader.parse(submittedEvidenceBytes(env.transport.requestsTo(verifications).single())).asObject()!!
        assertEquals(listOf("fix_jump"), evidence.obj("location")!!.array("local_anomalies")!!.items.map { it.asString() })
    }

    @Test
    fun mismatchedChallengeInResponseIsInternalError() {
        env.transport.always(challenges) { jsonResponse(201, challengeBody()) }
        env.transport.always(verifications) { jsonResponse(200, decisionBody(challengeId = "chl_SOMEONEELSE000000")) }
        assertEquals(ResultMapper.local(VerificationReason.INTERNAL_ERROR), verify())
    }

    @Test
    fun nonPositiveTimeoutIsInvalid() {
        happyBackend()
        assertEquals(ResultMapper.local(VerificationReason.CONFIGURATION_INVALID), verify(timeoutMillis = 0))
        assertTrue(env.transport.requests.isEmpty())
    }

    // ---- Radio environment (§6.4) ----

    private fun submittedEvidence(): JsonObject =
        JsonReader.parse(submittedEvidenceBytes(env.transport.requestsTo(verifications).single())).asObject()!!

    @Test
    fun radioIsNotRequestedWhenThePolicyOmitsOrDisablesIt() {
        for (radio in listOf(null, """{"enabled":false,"max_wifi":20,"max_cells":8}""", """{"enabled":true}""", "\"yes\"")) {
            env.transport.requests.clear()
            env.transport.always(challenges) { jsonResponse(201, challengeBody(radio = radio)) }
            env.transport.always(verifications) { jsonResponse(200, decisionBody()) }
            assertTrue(verify() is VerificationResult.Verified)
            assertEquals("policy.radio = $radio", JsonReader.parse("""{"status":"not_requested"}"""), submittedEvidence().obj("radio"))
        }
        assertEquals("collector never asked", 0, env.radio.calls.get())
    }

    @Test
    fun aFailingRadioCollectorDoesNotFailTheVerification() {
        happyBackend()
        env.radio.failure = IllegalStateException("boom")
        assertTrue(verify() is VerificationResult.Verified)
        assertEquals(JsonReader.parse("""{"status":"unavailable","reason":"error"}"""), submittedEvidence().obj("radio"))
    }

    @Test
    fun aHangingRadioProbeIsBoundedAndTheVerificationCompletes() {
        happyBackend()
        val release = CountDownLatch(1)
        try {
            val probe = FakeRadioProbe(wifi = { release.await(); WifiSnapshot(emptyList(), null) }, fresh = { awaitCancellation() })
            env.radioCollector = DefaultRadioCollector(probe, env.locationAccess, env.clock, Dispatchers.IO, timeoutMs = 300)
            val started = System.nanoTime()
            assertTrue(verify() is VerificationResult.Verified)
            assertTrue("bounded by the radio timeout", (System.nanoTime() - started) / 1_000_000 < 5_000)
            val evidence = submittedEvidence()
            assertEquals(JsonReader.parse("""{"status":"unavailable","reason":"timeout"}"""), evidence.obj("radio"))
            assertEquals("collected", evidence.obj("location")!!.string("status"))
        } finally {
            release.countDown()
        }
    }

    @Test
    fun approximateLocationGivesRadioPermissionDeniedWithoutTouchingTheRadio() {
        happyBackend()
        env.locationAccess.permission = LocationPermission.APPROXIMATE
        val probe = FakeRadioProbe(wifi = { error("must not be read") }, cached = { error("must not be read") })
        env.radioCollector = DefaultRadioCollector(probe, env.locationAccess, env.clock, Dispatchers.IO)
        verify()
        assertEquals(JsonReader.parse("""{"status":"unavailable","reason":"permission_denied"}"""), submittedEvidence().obj("radio"))
        assertEquals(0, probe.cachedCalls.get() + probe.freshCalls.get())
    }

    @Test
    fun realCollectorOutputIsSchemaValidAndAgedAtCollectionTime() {
        happyBackend()
        // Scan results 3 s old and cell info 1 s old when read; collection ends 2 s after the radio was read.
        val readAt = env.clock.elapsedNanos
        val probe = FakeRadioProbe(
            wifi = {
                WifiSnapshot(
                    listOf(RawWifiAp("00:11:22:33:44:55", "Corp", -60, 2412, (readAt - 3_000_000_000L) / 1_000)),
                    RawWifiAp("00:11:22:33:44:66", "\"Home\"", -40, 5240, null),
                )
            },
            cached = {
                listOf(
                    RawCell(
                        CellType.LTE, "452", "04", 12501, 26918913L, 278, -97, 4, true,
                        timestampMillis = null, timestampNanos = readAt - 1_000_000_000L,
                    ),
                )
            },
        )
        val collector = DefaultRadioCollector(probe, env.locationAccess, env.clock, Dispatchers.IO)
        env.radioCollector = object : RadioCollector {
            override suspend fun collect(policy: RadioPolicy): RadioCapture =
                collector.collect(policy).also { env.clock.elapsedNanos = readAt + 2_000_000_000L }
        }
        verify()
        val evidence = submittedEvidence()
        assertEquals(emptyList<String>(), TestVectors.evidenceSchema.validate(evidence))
        assertEquals(
            JsonReader.parse(
                """{"status":"collected","wifi":[
                  {"bssid":"00:11:22:33:44:66","rssi_dbm":-40,"frequency_mhz":5240,"connected":true,"age_ms":2000},
                  {"bssid":"00:11:22:33:44:55","rssi_dbm":-60,"frequency_mhz":2412,"connected":false,"age_ms":5000}],
                  "cells":[{"type":"lte","mcc":"452","mnc":"04","area_code":12501,"cell_id":26918913,"pci":278,
                  "signal_dbm":-97,"timing_advance":4,"registered":true,"age_ms":3000}]}""",
            ),
            evidence.obj("radio"),
        )
    }

    // ---- Binding to the customer's user: context / subject ----

    @Test
    fun contextAndSubjectAreSentInTheChallengeRequest() {
        happyBackend()
        val result = verify(VerificationOptions(context = "ctx_3f9a.b~c:d-e", subject = "subj-Q2hhbmdlTWU"))

        assertTrue("got $result", result is VerificationResult.Verified)
        val c = env.transport.requestsTo(challenges).single().json()
        assertEquals("ctx_3f9a.b~c:d-e", c.string("context"))
        assertEquals("subj-Q2hhbmdlTWU", c.string("subject"))
        assertEquals("verification", c.string("purpose"))
        // Not part of the submission: the backend takes them from the challenge.
        val submission = env.transport.requestsTo(verifications).single().json()
        assertFalse(submission.members.containsKey("context"))
        assertFalse(submission.members.containsKey("subject"))
    }

    @Test
    fun bindingKeysAreOmittedWhenNull() {
        happyBackend()
        verify()
        val c = env.transport.requestsTo(challenges).single().json()
        assertFalse("no context key", c.members.containsKey("context"))
        assertFalse("no subject key", c.members.containsKey("subject"))

        env.transport.requests.clear()
        verify(VerificationOptions(subject = "subj-only"))
        val subjectOnly = env.transport.requestsTo(challenges).single().json()
        assertFalse(subjectOnly.members.containsKey("context"))
        assertEquals("subj-only", subjectOnly.string("subject"))
    }

    @Test
    fun longestAllowedBindingValuesAreAccepted() {
        happyBackend()
        val max = "A".repeat(128)
        val charset = "AZaz09._~:-"
        assertTrue(verify(VerificationOptions(context = max, subject = charset)) is VerificationResult.Verified)
        val c = env.transport.requestsTo(challenges).single().json()
        assertEquals(max, c.string("context"))
        assertEquals(charset, c.string("subject"))
    }

    @Test
    fun malformedBindingValuesAreConfigurationInvalidWithoutRequests() {
        happyBackend()
        val invalid = listOf("has space", "a".repeat(129), "", "trailing\n", "slash/x", "plus+x", "ünïcode", "a=b")
        for (value in invalid) {
            for (options in listOf(VerificationOptions(context = value), VerificationOptions(subject = value))) {
                val result = verify(options)
                assertEquals("$options", ResultMapper.local(VerificationReason.CONFIGURATION_INVALID), result)
                assertNull(result.receipt)
            }
        }
        assertTrue("no request for any malformed value", env.transport.requests.isEmpty())
        assertEquals(0, env.location.calls.get())
    }

    @Test
    fun contextRequiredIsConfigurationInvalid() {
        env.transport.always(challenges) {
            textResponse(400, """{"error":{"code":"context_required","message":"This tenant requires a context."}}""")
        }
        env.transport.always(verifications) { jsonResponse(200, decisionBody()) }
        val result = verify()
        assertEquals(ResultMapper.local(VerificationReason.CONFIGURATION_INVALID), result)
        assertNull(result.receipt)
        assertEquals("not retried", 1, env.transport.requestsTo(challenges).size)
        assertTrue(env.transport.requestsTo(verifications).isEmpty())
        assertTrue(env.backoff.sleeps.isEmpty())
    }

    @Test
    fun registeredContextErrorsAreConfigurationInvalid() {
        for ((status, code) in listOf(400 to "subject_mismatch", 409 to "context_already_used")) {
            env.transport.always(challenges) { textResponse(status, """{"error":{"code":"$code","message":""}}""") }
            assertEquals(code, ResultMapper.local(VerificationReason.CONFIGURATION_INVALID), verify())
        }
        env.transport.always(challenges) { textResponse(409, """{"error":{"code":"subject_mismatch","message":""}}""") }
        assertEquals(ResultMapper.local(VerificationReason.INTERNAL_ERROR), verify())
    }

    @Test
    fun otherBadRequestsAreStillInternalError() {
        env.transport.always(challenges) { textResponse(400, """{"error":{"code":"invalid_request","message":""}}""") }
        assertEquals(ResultMapper.local(VerificationReason.INTERNAL_ERROR), verify())

        // context_required maps only on a 400 from the challenge request.
        env.transport.always(challenges) { textResponse(422, """{"error":{"code":"context_required","message":""}}""") }
        assertEquals(ResultMapper.local(VerificationReason.INTERNAL_ERROR), verify())

        env.transport.always(challenges) { jsonResponse(201, challengeBody()) }
        env.transport.always(verifications) { textResponse(400, """{"error":{"code":"context_required","message":""}}""") }
        assertEquals(ResultMapper.local(VerificationReason.INTERNAL_ERROR), verify())
    }

    @Test
    fun challengeRestartSendsTheSameBinding() {
        env.transport.on(challenges, { jsonResponse(201, challengeBody("chl_FIRSTFIRSTFIRST01")) }, { jsonResponse(201, challengeBody("chl_SECONDSECONDSEC02")) })
        env.transport.on(
            verifications,
            { jsonResponse(200, decisionBody("REJECTED", listOf("CHALLENGE_EXPIRED"), challengeId = "chl_FIRSTFIRSTFIRST01")) },
            { jsonResponse(200, decisionBody("VERIFIED", challengeId = "chl_SECONDSECONDSEC02")) },
        )
        assertTrue(verify(VerificationOptions(context = "ctx-1", subject = "subj-1")) is VerificationResult.Verified)
        val sent = env.transport.requestsTo(challenges).map { it.json() }
        assertEquals(listOf("ctx-1", "ctx-1"), sent.map { it.string("context") })
        assertEquals(listOf("subj-1", "subj-1"), sent.map { it.string("subject") })
    }
}
