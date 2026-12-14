package com.geoverify.sdk.testing

import com.geoverify.sdk.internal.attestation.AttestationPayload
import com.geoverify.sdk.internal.attestation.AttestationProvider
import com.geoverify.sdk.internal.configuration.LocationPolicy
import com.geoverify.sdk.internal.configuration.MotionPolicy
import com.geoverify.sdk.internal.configuration.RadioPolicy
import com.geoverify.sdk.internal.core.Clock
import com.geoverify.sdk.internal.core.Dependencies
import com.geoverify.sdk.internal.core.DeviceSnapshot
import com.geoverify.sdk.internal.core.json.JsonObject
import com.geoverify.sdk.internal.core.json.JsonReader
import com.geoverify.sdk.internal.core.json.jsonObject
import com.geoverify.sdk.internal.evidence.CellType
import com.geoverify.sdk.internal.evidence.IntegritySection
import com.geoverify.sdk.internal.evidence.LocationPermission
import com.geoverify.sdk.internal.evidence.MotionSection
import com.geoverify.sdk.internal.evidence.NetworkSection
import com.geoverify.sdk.internal.evidence.SectionStatus
import com.geoverify.sdk.internal.integrity.IntegrityCollector
import com.geoverify.sdk.internal.location.LocationAccess
import com.geoverify.sdk.internal.location.LocationCollector
import com.geoverify.sdk.internal.location.LocationOutcome
import com.geoverify.sdk.internal.location.RawFix
import com.geoverify.sdk.internal.network.CellObservation
import com.geoverify.sdk.internal.network.NetworkCollector
import com.geoverify.sdk.internal.network.RadioCapture
import com.geoverify.sdk.internal.network.RadioCollector
import com.geoverify.sdk.internal.network.RadioProbe
import com.geoverify.sdk.internal.network.RawCell
import com.geoverify.sdk.internal.network.WifiObservation
import com.geoverify.sdk.internal.network.WifiSnapshot
import com.geoverify.sdk.internal.sensor.MotionCollector
import com.geoverify.sdk.internal.transport.Backoff
import com.geoverify.sdk.internal.transport.HttpRequest
import com.geoverify.sdk.internal.transport.HttpResponse
import com.geoverify.sdk.internal.transport.HttpTransport
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import java.io.IOException
import java.util.Collections
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicInteger

internal const val NOW_MS: Long = 1_795_700_002_500L
internal const val NOW_ELAPSED_NS: Long = 50_000_000_000L
internal const val CHALLENGE_ID: String = "chl_9GmB0yq2lJk3xWc1Zs8n4Q"
internal const val NONCE_B64: String = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
internal const val INSTALL_ID: String = "0b6f3d0e-8c47-4a8f-b1a4-6f2a9c1e7d33"

internal class FakeClock(var wall: Long = NOW_MS, var elapsedNanos: Long = NOW_ELAPSED_NS) : Clock {
    override fun wallMillis(): Long = wall
    override fun elapsedRealtimeNanos(): Long = elapsedNanos
    override fun utcOffsetMinutes(atWallMillis: Long): Int = 420
}

internal class FakeLocationAccess(
    var permission: LocationPermission = LocationPermission.PRECISE,
    var enabled: Boolean = true,
) : LocationAccess {
    override fun permission(): LocationPermission = permission
    override fun isLocationEnabled(): Boolean = enabled
}

internal fun rawFix(
    lat: Double = 21.028498,
    lon: Double = 105.854140,
    accuracy: Double? = 6.5,
    timeMs: Long = NOW_MS - 200,
    elapsedNanos: Long = NOW_ELAPSED_NS - 200_000_000,
    speed: Double? = 0.1,
    bearing: Double? = null,
    provider: String = "fused",
    simulated: Boolean? = false,
) = RawFix(
    latitude = lat, longitude = lon, horizontalAccuracyM = accuracy, altitudeM = 12.9, verticalAccuracyM = 3.5,
    speedMps = speed, speedAccuracyMps = 0.5, bearingDeg = bearing, bearingAccuracyDeg = null,
    timeMillis = timeMs, elapsedRealtimeNanos = elapsedNanos, provider = provider, simulated = simulated,
)

/** Location collector returning a fixed outcome, or suspending forever (to test timeout / cancellation). */
internal class FakeLocationCollector(
    var outcome: LocationOutcome = LocationOutcome(listOf(rawFix()), null),
    var hang: Boolean = false,
) : LocationCollector {
    val started = CompletableDeferred<Unit>()
    val released = CompletableDeferred<Unit>()
    val calls = AtomicInteger()
    override suspend fun collect(policy: LocationPolicy, permission: LocationPermission): LocationOutcome {
        calls.incrementAndGet()
        started.complete(Unit)
        try {
            if (hang) awaitCancellation()
            return outcome
        } finally {
            released.complete(Unit)
        }
    }
}

internal class FakeIntegrityCollector(var section: IntegritySection = IntegritySection(SectionStatus.COLLECTED)) : IntegrityCollector {
    override suspend fun collect(): IntegritySection = section
}

internal class FakeNetworkCollector(
    var section: NetworkSection = NetworkSection(SectionStatus.COLLECTED, connectionType = "wifi", vpnActive = false, proxyConfigured = false, carrierCountryIso = "vn"),
) : NetworkCollector {
    override suspend fun collect(): NetworkSection = section
}

internal class FakeMotionCollector(
    var section: MotionSection = MotionSection(SectionStatus.COLLECTED, windowMs = 1000, sampleCount = 50, accelMagnitudeMean = 9.79, accelMagnitudeStddev = 0.18, gyroMagnitudeMean = 0.03, gyroMagnitudeStddev = 0.012),
) : MotionCollector {
    val calls = AtomicInteger()
    override suspend fun collect(policy: MotionPolicy): MotionSection {
        calls.incrementAndGet()
        return section
    }
}

/**
 * The radio environment of `test-vectors/evidence/android-valid.json`, observed relative to [nowElapsedNanos]: the
 * Wi-Fi scan 2.1 s before, the cell info 0.9 s before. Taking the section at that instant reproduces the sample.
 */
internal fun sampleRadioCapture(nowElapsedNanos: Long): RadioCapture.Collected {
    val wifiSeen = nowElapsedNanos - 2_100_000_000L
    val cellsSeen = nowElapsedNanos - 900_000_000L
    return RadioCapture.Collected(
        wifi = listOf(
            WifiObservation("00:00:5e:00:53:01", -52, 5180, connected = false, observedAtElapsedNanos = wifiSeen),
            WifiObservation("00:00:5e:00:53:02", -67, 2437, connected = false, observedAtElapsedNanos = wifiSeen),
            WifiObservation("00:00:5e:00:53:03", -81, 2462, connected = false, observedAtElapsedNanos = wifiSeen),
        ),
        cells = listOf(
            CellObservation(CellType.LTE, "452", "04", 12501, 26918913L, 278, -97, 4, registered = true, observedAtElapsedNanos = cellsSeen),
            CellObservation(CellType.LTE, null, null, null, null, 131, -106, null, registered = false, observedAtElapsedNanos = cellsSeen),
        ),
    )
}

/** Radio collector returning [capture] (default: the sample environment at [clock]'s current time) or throwing [failure]. */
internal class FakeRadioCollector(private val clock: Clock) : RadioCollector {
    @Volatile var capture: RadioCapture? = null
    @Volatile var failure: Exception? = null
    @Volatile var lastPolicy: RadioPolicy? = null
    val calls = AtomicInteger()
    override suspend fun collect(policy: RadioPolicy): RadioCapture {
        calls.incrementAndGet()
        lastPolicy = policy
        failure?.let { throw it }
        return capture ?: sampleRadioCapture(clock.elapsedRealtimeNanos())
    }
}

/** Scriptable [RadioProbe]; counts calls. */
internal class FakeRadioProbe(
    @Volatile var wifi: () -> WifiSnapshot = { WifiSnapshot(emptyList(), null) },
    @Volatile var telephony: Boolean = true,
    @Volatile var fresh: suspend () -> List<RawCell>? = { null },
    @Volatile var cached: () -> List<RawCell> = { emptyList() },
) : RadioProbe {
    val freshCalls = AtomicInteger()
    val cachedCalls = AtomicInteger()
    override fun wifi(): WifiSnapshot = wifi.invoke()
    override fun hasTelephony(): Boolean = telephony
    override suspend fun freshCells(): List<RawCell>? {
        freshCalls.incrementAndGet()
        return fresh.invoke()
    }
    override fun cachedCells(): List<RawCell> {
        cachedCalls.incrementAndGet()
        return cached.invoke()
    }
}

internal class FakeAttestation(var payload: AttestationPayload = AttestationPayload.PlayIntegrity("token-abc")) : AttestationProvider {
    val hashes: MutableList<ByteArray> = Collections.synchronizedList(ArrayList())
    val warmUps = AtomicInteger()
    override suspend fun warmUp() { warmUps.incrementAndGet() }
    override suspend fun attest(requestHash: ByteArray): AttestationPayload {
        hashes += requestHash.copyOf()
        return payload
    }
}

/** Scripted HTTP backend: one queue of responders per path; records every request. */
internal class FakeTransport : HttpTransport {
    val requests: MutableList<HttpRequest> = Collections.synchronizedList(ArrayList())
    private val scripts = HashMap<String, ArrayDeque<suspend (HttpRequest) -> HttpResponse>>()
    private val defaults = HashMap<String, suspend (HttpRequest) -> HttpResponse>()

    /** Responses used in order; when exhausted the [default] (if any) answers. */
    fun on(path: String, vararg responders: suspend (HttpRequest) -> HttpResponse) {
        scripts.getOrPut(path) { ArrayDeque() }.addAll(responders)
    }

    fun always(path: String, responder: suspend (HttpRequest) -> HttpResponse) { defaults[path] = responder }

    fun requestsTo(path: String): List<HttpRequest> = synchronized(requests) { requests.filter { it.url.endsWith(path) } }

    override suspend fun execute(request: HttpRequest): HttpResponse {
        requests += request
        val path = scripts.keys.plus(defaults.keys).firstOrNull { request.url.endsWith(it) }
            ?: throw IOException("No route for ${request.url}")
        val responder = synchronized(scripts) { scripts[path]?.removeFirstOrNull() } ?: defaults[path]
            ?: throw IOException("No scripted response for ${request.url}")
        return responder(request)
    }
}

internal fun jsonResponse(status: Int, body: JsonObject): HttpResponse = HttpResponse(status, body.toJsonBytes())
internal fun textResponse(status: Int, body: String): HttpResponse = HttpResponse(status, body.toByteArray())

/** The protocol §4 sample challenge. [radio] is the raw `policy.radio` JSON, omitted when null. */
internal fun challengeBody(
    challengeId: String = CHALLENGE_ID,
    attestation: String = "preferred",
    motionEnabled: Boolean = true,
    radio: String? = """{"enabled":true,"max_wifi":20,"max_cells":8}""",
): JsonObject = JsonReader.parse(
    """
    {"challenge_id":"$challengeId","nonce":"$NONCE_B64","issued_at_ms":1795700000000,"expires_at_ms":1795700120000,
     "policy":{"verification_level":"standard","attestation":"$attestation",
       "location":{"desired_accuracy_m":100,"timeout_ms":8000,"max_fix_age_ms":30000,"max_fixes":3},
       "motion":{"enabled":$motionEnabled,"window_ms":1000,"sample_rate_hz":50},
       "network":{"enabled":true},"integrity_checks":{"enabled":true},
       "device_check":{"enabled":false}${radio?.let { ",\"radio\":$it" } ?: ""}},
     "some_future_field":{"ignored":true}}
    """.trimIndent(),
).asObject()!!

internal fun decisionBody(
    decision: String = "VERIFIED",
    reasons: List<String> = emptyList(),
    challengeId: String = CHALLENGE_ID,
    withLocation: Boolean = true,
): JsonObject = jsonObject {
    put("verification_id", "ver_2xP0b8mQ7rYc4Kd1Lw9fZt")
    put("challenge_id", challengeId)
    put("decision", decision)
    putStrings("reasons", reasons)
    put("assurance", "attested")
    if (withLocation) {
        put("location", jsonObject {
            put("latitude", 21.028498)
            put("longitude", 105.85414)
            put("horizontal_accuracy_m", 6.5)
            put("timestamp_ms", NOW_MS - 200)
        })
    } else {
        put("location", null as JsonObject?)
    }
    put("evaluated_at_ms", NOW_MS + 500)
    put("decision_token", "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ2ZXJfMSJ9.c2ln")
}

internal class RecordingBackoff : Backoff {
    val sleeps: MutableList<Long> = Collections.synchronizedList(ArrayList())
    override suspend fun sleep(millis: Long) { sleeps += millis }
}

internal object DirectExecutor : Executor {
    override fun execute(command: Runnable) = command.run()
}

/** A bundle of fakes, with [dependencies] wiring them like production. */
internal class TestEnvironment {
    val clock = FakeClock()
    val locationAccess = FakeLocationAccess()
    val location = FakeLocationCollector()
    val integrity = FakeIntegrityCollector()
    val network = FakeNetworkCollector()
    val motion = FakeMotionCollector()
    val radio = FakeRadioCollector(clock)
    /** The radio collector wired into [dependencies]; replace it to run the real collector over a [FakeRadioProbe]. */
    var radioCollector: RadioCollector = radio
    val attestation = FakeAttestation()
    val transport = FakeTransport()
    val backoff = RecordingBackoff()
    var mainExecutor: Executor = DirectExecutor
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    fun dependencies(): Dependencies = Dependencies(
        clock = clock,
        locationAccess = locationAccess,
        locationCollector = location,
        integrityCollector = integrity,
        networkCollector = network,
        motionCollector = motion,
        radioCollector = radioCollector,
        attestation = attestation,
        transport = transport,
        installIdStore = { INSTALL_ID },
        deviceInfo = { DeviceSnapshot(appId = "com.example.geoapp", appVersion = "1.0 (1)", osVersion = "15", model = "Pixel 8") },
        workDispatcher = Dispatchers.Default,
        mainExecutor = mainExecutor,
        backgroundScope = scope,
        backoff = backoff,
    )
}
