package com.geoverify.sdk.internal.core

import com.geoverify.sdk.VerificationOptions
import com.geoverify.sdk.VerificationReason
import com.geoverify.sdk.VerificationResult
import com.geoverify.sdk.internal.antispoofing.LocalAnomalyDetector
import com.geoverify.sdk.internal.attestation.AttestationPayload
import com.geoverify.sdk.internal.attestation.AttestationUnavailableReason
import com.geoverify.sdk.internal.attestation.RequestBinding
import com.geoverify.sdk.internal.configuration.AttestationRequirement
import com.geoverify.sdk.internal.configuration.ConfigurationValidator
import com.geoverify.sdk.internal.configuration.LocationPolicy
import com.geoverify.sdk.internal.configuration.ResolvedConfiguration
import com.geoverify.sdk.internal.configuration.VerificationPolicy
import com.geoverify.sdk.internal.evidence.EvidenceDocument
import com.geoverify.sdk.internal.evidence.EvidenceSerializer
import com.geoverify.sdk.internal.evidence.IntegritySection
import com.geoverify.sdk.internal.evidence.LocationPermission
import com.geoverify.sdk.internal.evidence.LocationSection
import com.geoverify.sdk.internal.evidence.MotionSection
import com.geoverify.sdk.internal.evidence.NetworkSection
import com.geoverify.sdk.internal.evidence.SectionStatus
import com.geoverify.sdk.internal.evidence.UnavailableReason
import com.geoverify.sdk.internal.location.FixMapper
import com.geoverify.sdk.internal.location.LocationOutcome
import com.geoverify.sdk.internal.network.RadioCapture
import com.geoverify.sdk.internal.network.RadioEvidenceMapper
import com.geoverify.sdk.internal.transport.ApiResult
import com.geoverify.sdk.internal.transport.Challenge
import com.geoverify.sdk.internal.transport.ChallengeRequest
import com.geoverify.sdk.internal.transport.GeoVerifyApi
import com.geoverify.sdk.internal.transport.VerificationRequest
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * One verification, end to end (protocol §2, §10):
 *
 * 1. Local preconditions: location permission granted and location services on. Otherwise a local
 *    `UnableToVerify` without contacting the backend.
 * 2. `POST /v1/challenges` (bounded retries), carrying the caller's `context` / `subject` when set. A restart
 *    after `CHALLENGE_EXPIRED` sends the same values; the first (rejected) decision is discarded, so the app
 *    still receives a single token for that context.
 * 3. Collect location, integrity, network, motion and radio evidence **concurrently**, per the challenge `policy`.
 * 4. Serialise the evidence **once**; compute `request_hash` over those bytes (§3).
 * 5. Attestation bound to `request_hash` (unless the policy disables it).
 * 6. `POST /v1/verifications` with the identical body on every retry; map the decision.
 *
 * A `REJECTED` decision whose primary reason is `CHALLENGE_EXPIRED` restarts the flow once with a new challenge
 * and fresh evidence. The whole call is bounded by [VerificationOptions.timeoutMillis] → `TIMEOUT`.
 * Cancellation of the caller propagates as `CancellationException`; collectors release their listeners.
 */
internal class VerificationOrchestrator(
    private val config: ResolvedConfiguration,
    private val deps: Dependencies,
) {
    private val api = GeoVerifyApi(config.baseUrl, config.clientKey, deps.transport, deps.backoff)

    suspend fun verify(options: VerificationOptions): VerificationResult {
        // Non-positive timeout, or a malformed context/subject: refused before any request.
        if (!ConfigurationValidator.isValid(options)) return ResultMapper.local(VerificationReason.CONFIGURATION_INVALID)
        return withContext(deps.workDispatcher) {
            withTimeoutOrNull(options.timeoutMillis) {
                catchingFailures({ ResultMapper.local(VerificationReason.INTERNAL_ERROR) }) { runWithRestart(options) }
            } ?: ResultMapper.local(VerificationReason.TIMEOUT)
        }
    }

    private suspend fun runWithRestart(options: VerificationOptions): VerificationResult {
        val first = runOnce(options)
        val expired = first is VerificationResult.Rejected && first.reason == VerificationReason.CHALLENGE_EXPIRED
        return if (expired) runOnce(options) else first
    }

    private suspend fun runOnce(options: VerificationOptions): VerificationResult {
        val permission = deps.locationAccess.permission()
        if (permission == LocationPermission.DENIED) return ResultMapper.local(VerificationReason.LOCATION_PERMISSION_DENIED)
        if (!deps.locationAccess.isLocationEnabled()) return ResultMapper.local(VerificationReason.LOCATION_SERVICES_DISABLED)

        val device = deps.deviceInfo.snapshot()
        val installId = deps.installIdStore.installId()
        val challengeRequest = ChallengeRequest(
            appId = device.appId,
            installId = installId,
            verificationLevel = config.verificationLevel,
            context = options.context,
            subject = options.subject,
        )
        val challenge = when (val r = api.createChallenge(challengeRequest)) {
            is ApiResult.Success -> r.value
            is ApiResult.Failure -> return ResultMapper.local(r.reason)
        }

        val document = collectEvidence(challenge, device, installId, permission)
        val evidenceBytes = EvidenceSerializer.serialize(document) // serialised once: hashed and sent as-is
        val requestHash = RequestBinding.requestHash(challenge.challengeId, challenge.nonceBytes, evidenceBytes)
        val attestation = attest(challenge.policy, requestHash)
        val body = VerificationRequest.toJsonBytes(challenge.challengeId, evidenceBytes, attestation)

        return when (val r = api.submitVerification(body)) {
            is ApiResult.Success -> {
                val echoed = r.value.challengeId
                if (echoed != null && echoed != challenge.challengeId) ResultMapper.local(VerificationReason.INTERNAL_ERROR)
                else ResultMapper.map(r.value)
            }
            is ApiResult.Failure -> ResultMapper.local(r.reason)
        }
    }

    private suspend fun collectEvidence(
        challenge: Challenge,
        device: DeviceSnapshot,
        installId: String,
        permission: LocationPermission,
    ): EvidenceDocument = coroutineScope {
        val policy = challenge.policy
        val clock = deps.clock
        val startNanos = clock.elapsedRealtimeNanos()

        val location = async { collectLocation(policy.location, permission) }
        val integrity = async {
            if (!policy.integrityChecksEnabled) IntegritySection.NOT_REQUESTED
            else catchingFailures({ IntegritySection.unavailable(UnavailableReason.ERROR) }) { deps.integrityCollector.collect() }
        }
        val network = async {
            if (!policy.networkEnabled) NetworkSection.NOT_REQUESTED
            else catchingFailures({ NetworkSection.unavailable(UnavailableReason.ERROR) }) { deps.networkCollector.collect() }
        }
        val motion = async {
            if (!policy.motion.enabled) MotionSection.NOT_REQUESTED
            else catchingFailures({ MotionSection.unavailable(UnavailableReason.ERROR) }) { deps.motionCollector.collect(policy.motion) }
        }
        val radio = async {
            // The collector bounds itself (2 s) and never throws; the guard only keeps a faulty one from failing the flow.
            if (!policy.radio.enabled) RadioCapture.NotRequested
            else catchingFailures({ RadioCapture.Unavailable(UnavailableReason.ERROR) }) { deps.radioCollector.collect(policy.radio) }
        }
        val locationOutcome = location.await()
        val integritySection = integrity.await()
        val networkSection = network.await()
        val motionSection = motion.await()
        val radioCapture = radio.await()

        val endNanos = clock.elapsedRealtimeNanos()
        val collectedAt = clock.wallMillis()
        EvidenceDocument(
            challengeId = challenge.challengeId,
            appId = device.appId,
            appVersion = device.appVersion,
            installId = installId,
            osVersion = device.osVersion,
            model = device.model,
            utcOffsetMinutes = clock.utcOffsetMinutes(collectedAt).takeIf { it in -840..840 },
            collectedAtMs = collectedAt,
            collectionDurationMs = ((endNanos - startNanos) / 1_000_000).coerceIn(0, 600_000),
            location = locationSection(locationOutcome, permission, endNanos, collectedAt),
            integrity = integritySection,
            network = networkSection,
            motion = motionSection,
            radio = RadioEvidenceMapper.toSection(radioCapture, endNanos), // ages at collected_at_ms, like fix ages
        )
    }

    private suspend fun collectLocation(policy: LocationPolicy, permission: LocationPermission): LocationOutcome =
        catchingFailures({ e ->
            LocationOutcome(emptyList(), if (e is SecurityException) UnavailableReason.PERMISSION_DENIED else UnavailableReason.ERROR)
        }) {
            deps.locationCollector.collect(policy, permission)
        }

    private fun locationSection(
        outcome: LocationOutcome,
        permission: LocationPermission,
        nowElapsedNanos: Long,
        collectedAt: Long,
    ): LocationSection {
        val fixes = outcome.fixes
            .filter(FixMapper::isUsable)
            .take(VerificationPolicy.MAX_FIXES_LIMIT)
            .map { FixMapper.toEvidence(it, nowElapsedNanos, collectedAt) }
        return if (fixes.isEmpty()) {
            LocationSection(
                status = SectionStatus.UNAVAILABLE,
                reason = outcome.unavailableReason ?: UnavailableReason.TIMEOUT,
                permission = permission,
                fixes = emptyList(),
                localAnomalies = emptyList(),
            )
        } else {
            LocationSection(
                status = SectionStatus.COLLECTED,
                reason = null,
                permission = permission,
                fixes = fixes,
                localAnomalies = LocalAnomalyDetector.detect(fixes, collectedAt),
            )
        }
    }

    private suspend fun attest(policy: VerificationPolicy, requestHash: ByteArray): AttestationPayload {
        if (policy.attestation == AttestationRequirement.DISABLED) {
            return AttestationPayload.None(AttestationUnavailableReason.DISABLED_BY_POLICY)
        }
        return catchingFailures({ AttestationPayload.None(AttestationUnavailableReason.ERROR) }) {
            deps.attestation.attest(requestHash)
        }
    }
}
