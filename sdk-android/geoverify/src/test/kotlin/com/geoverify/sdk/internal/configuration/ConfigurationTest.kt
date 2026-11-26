package com.geoverify.sdk.internal.configuration

import com.geoverify.sdk.Environment
import com.geoverify.sdk.GeoVerifyConfiguration
import com.geoverify.sdk.VerificationLevel
import com.geoverify.sdk.internal.core.json.JsonReader
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ConfigurationValidatorTest {

    private fun validate(key: String = "pk_test_123", env: Environment = Environment.PRODUCTION, project: Long? = null) =
        ConfigurationValidator.validate(GeoVerifyConfiguration(key, env, VerificationLevel.HIGH, project))

    @Test
    fun resolvesBuiltInEnvironments() {
        assertEquals("https://api.geoverify.example", validate()!!.baseUrl)
        assertEquals("https://sandbox.api.geoverify.example", validate(env = Environment.SANDBOX)!!.baseUrl)
        assertEquals(VerificationLevel.HIGH, validate()!!.verificationLevel)
        assertEquals(123L, validate(project = 123L)!!.playIntegrityCloudProjectNumber)
    }

    @Test
    fun rejectsBadClientKeys() {
        assertNull(validate(key = ""))
        assertNull(validate(key = "   "))
        assertNull("secret keys never ship in apps", validate(key = "sk_live_abc"))
        assertNull(validate(key = "pk_live_a b"))
        assertNull(validate(key = "pk_live_é"))
        assertEquals("pk_live_x", validate(key = " pk_live_x ")!!.clientKey)
    }

    @Test
    fun rejectsNonPositiveProjectNumbers() {
        assertNull(validate(project = 0))
        assertNull(validate(project = -5))
    }

    @Test
    fun customUrlsMustBeHttpsOrLoopbackHttp() {
        assertEquals("https://geo.example.com/api", validate(env = Environment.Custom("https://geo.example.com/api/"))!!.baseUrl)
        assertNotNull(validate(env = Environment.Custom("http://localhost:8080")))
        assertNotNull(validate(env = Environment.Custom("http://127.0.0.1:8080")))
        assertNotNull(validate(env = Environment.Custom("http://[::1]:8080")))
        assertNull(validate(env = Environment.Custom("http://geo.example.com")))
        assertNull(validate(env = Environment.Custom("http://localhost.evil.example")))
        assertNull(validate(env = Environment.Custom("http://10.0.2.2:8080")))
        assertNull(validate(env = Environment.Custom("ftp://geo.example.com")))
        assertNull(validate(env = Environment.Custom("geo.example.com")))
        assertNull(validate(env = Environment.Custom("https://user:pw@geo.example.com")))
        assertNull(validate(env = Environment.Custom("https://geo.example.com/?x=1")))
        assertNull(validate(env = Environment.Custom("not a url")))
        assertNull(validate(env = Environment.Custom("")))
    }
}

class VerificationPolicyTest {

    @Test
    fun parsesTheProtocolSamplePolicy() {
        val policy = VerificationPolicy.parse(
            JsonReader.parse(
                """{"verification_level":"standard","attestation":"required",
                "location":{"desired_accuracy_m":50,"timeout_ms":6000,"max_fix_age_ms":20000,"max_fixes":5},
                "motion":{"enabled":false,"window_ms":2000,"sample_rate_hz":100},
                "network":{"enabled":false},"integrity_checks":{"enabled":false}}""",
            ).asObject(),
        )
        assertEquals(AttestationRequirement.REQUIRED, policy.attestation)
        assertEquals(LocationPolicy(50.0, 6_000, 20_000, 5), policy.location)
        assertEquals(MotionPolicy(false, 2_000, 100), policy.motion)
        assertEquals(false, policy.networkEnabled)
        assertEquals(false, policy.integrityChecksEnabled)
    }

    @Test
    fun missingPolicyUsesLocalDefaults() {
        assertEquals(VerificationPolicy.DEFAULT, VerificationPolicy.parse(null))
        assertEquals(VerificationPolicy.DEFAULT, VerificationPolicy.parse(JsonReader.parse("{}").asObject()))
    }

    @Test
    fun clampsToSchemaAndPlatformLimits() {
        val policy = VerificationPolicy.parse(
            JsonReader.parse(
                """{"location":{"desired_accuracy_m":-1,"timeout_ms":999999,"max_fix_age_ms":-5,"max_fixes":100},
                "motion":{"window_ms":999999,"sample_rate_hz":1000}}""",
            ).asObject(),
        )
        assertEquals(100.0, policy.location.desiredAccuracyM, 0.0)
        assertEquals(60_000L, policy.location.timeoutMs)
        assertEquals(0L, policy.location.maxFixAgeMs)
        assertEquals(20, policy.location.maxFixes)
        assertEquals(60_000L, policy.motion.windowMs)
        assertEquals(200, policy.motion.sampleRateHz)
    }

    @Test
    fun unknownAttestationValueNeverDisablesAttestation() {
        assertEquals(AttestationRequirement.PREFERRED, VerificationPolicy.parse(JsonReader.parse("""{"attestation":"strict"}""").asObject()).attestation)
        assertEquals(AttestationRequirement.DISABLED, VerificationPolicy.parse(JsonReader.parse("""{"attestation":"disabled"}""").asObject()).attestation)
    }
}
