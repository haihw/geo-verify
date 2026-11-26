# AGENT.md
# Mobile Location Verification & Anti-Spoofing SDK

## 1. Project Mission

Build a secure, reliable, cross-platform mobile SDK that verifies the trustworthiness of a device's reported physical location.

The SDK must detect and resist:
- GPS spoofing and mock locations.
- Location manipulation and replay attacks.
- Rooted and jailbroken devices.
- Application tampering and runtime instrumentation.
- Emulator-based location manipulation.
- VPN, proxy, and suspicious network configurations.
- Physically impossible location movements.
- Inconsistent location evidence across independent sources.

The SDK targets:
- iOS
- Android
- Backend verification services
- Third-party application developers integrating the SDK.

### Core Principle

**Never trust GPS coordinates alone.**

The SDK collects evidence from multiple sources. The backend evaluates that evidence and makes the final location trust decision.

A mobile device is an untrusted execution environment. No individual client-side signal can guarantee that a device is physically located at its reported coordinates.

---

## 2. Architecture Principles

All implementation decisions must follow these principles:

1. Security first: assume the client environment can be manipulated.
2. Backend authority: final verification decisions must happen server-side.
3. Defense in depth: combine independent evidence sources.
4. Platform-native implementation: use native security and location capabilities.
5. Cross-platform consistency: maintain a common evidence schema and verification contract.
6. Privacy by design: collect only necessary information.
7. Modular architecture: detection capabilities must be independently maintainable.
8. Backward compatibility: SDK updates must not unnecessarily break customer applications.
9. Reliability: missing evidence must not automatically imply fraud.
10. Extensibility: new anti-spoofing techniques should be introduced without redesigning the entire SDK.

---

## 3. System Architecture

The system consists of four major components.

### 3.1 Customer Application

Responsibilities:
- Initialize the SDK.
- Configure verification policies.
- Request location verification.
- Handle verification results.
- Apply business-specific policies.

The customer application must never be responsible for determining whether location evidence is authentic.

### 3.2 Mobile SDK

Responsibilities:
- Collect location information.
- Collect device integrity evidence.
- Collect available network information.
- Collect movement and sensor evidence.
- Perform local anomaly detection.
- Generate structured verification evidence.
- Communicate securely with the backend.
- Expose a stable public API.

### 3.3 Verification Backend

Responsibilities:
- Generate verification challenges.
- Validate request freshness.
- Verify platform attestation.
- Detect replay attacks.
- Correlate location evidence.
- Evaluate device and network risk.
- Analyze historical location patterns.
- Generate final verification decisions.

### 3.4 Risk Intelligence Engine

Responsibilities:
- Evaluate suspicious behavior.
- Calculate risk scores.
- Apply hard security rules.
- Maintain configurable detection policies.
- Support continuous improvement of detection algorithms.

---

## 4. Mobile SDK Architecture

Organize the SDK into independently maintainable modules.

| Module | Responsibility |
|---|---|
| Core | Lifecycle, configuration and orchestration |
| Location | GPS, GNSS and OS location APIs |
| Device Integrity | Root, jailbreak and emulator detection |
| Attestation | Apple App Attest and Google Play Integrity |
| Network | IP and available network evidence |
| Sensor | Accelerometer and gyroscope analysis |
| Anti-Spoofing | Local anomaly detection |
| Transport | Secure backend communication |
| Evidence | Evidence collection and serialization |
| Configuration | Remote and local verification policies |

### Architectural Requirements

- Keep public APIs independent of internal implementations.
- Avoid exposing internal detection mechanisms directly.
- Support optional modules where platform capabilities differ.
- Define clear module interfaces.
- Avoid unnecessary third-party dependencies.
- Keep binary size small.
- Support independent internal module testing.
- Ensure platform-specific implementations remain isolated.

---

## 5. Location Evidence Collection

### 5.1 GPS / GNSS

Collect:
- Latitude and longitude.
- Horizontal accuracy.
- Altitude and vertical accuracy when available.
- Speed.
- Bearing/course.
- Location timestamp.
- Provider/source metadata.
- Mock or simulated location indicators.

Validate:
- Coordinate validity.
- Accuracy thresholds.
- Timestamp consistency.
- Speed consistency.
- Impossible location jumps.
- Suspicious location update patterns.

Never assume that a valid GPS coordinate is genuine.

### 5.2 iOS Implementation

Use:
- Core Location.
- CLLocationManager.
- CLLocation.
- CLLocationSourceInformation.
- App Attest.
- DeviceCheck.

Inspect:
- isSimulatedBySoftware.
- isProducedByAccessory.
- Horizontal accuracy.
- Speed and course.
- Location timestamps.

Use App Attest to establish app-instance authenticity and protect challenge-bound requests.

Important:
- App Attest does not prove GPS coordinates are physically correct.
- Jailbreak detection is supplementary evidence.
- Do not rely exclusively on filesystem-based jailbreak detection.

### 5.3 Android Implementation

Use:
- Google Play Services Fused Location Provider.
- Android Location APIs.
- Location.isMock().
- GnssMeasurementsEvent where appropriate.
- Google Play Integrity API.

Collect:
- Coordinates.
- Accuracy.
- Speed.
- Bearing.
- Elapsed realtime.
- Mock location status.
- Available GNSS measurements.

Detect:
- Mock locations.
- Root indicators.
- Emulator environments.
- Runtime manipulation.
- Application tampering.

Important:
- Location.isMock() is not sufficient against sophisticated attacks.
- Play Integrity does not guarantee physical location authenticity.
- Support devices without Google Play Services where applicable, with an explicit reduced-assurance policy.

---

## 6. Network Evidence

Collect available network evidence:

- Public IP address.
- IP geolocation.
- VPN indicators.
- Proxy indicators.
- Tor or anonymization indicators.
- Network type.
- Available Wi-Fi information.
- Available cellular information.

Correlate network location with GPS location.

Example:

GPS: Hanoi  
IP: Singapore  
Device integrity: Valid

This combination should trigger additional risk evaluation.

Do not automatically reject a location because IP geolocation differs from GPS.

Mobile carrier routing, VPN usage and corporate networks can produce legitimate discrepancies.

Respect iOS and Android restrictions on Wi-Fi and cellular information collection.

Never require unavailable network evidence as a universal prerequisite.

---

## 7. Sensor and Movement Analysis

Use available motion sensors:

- Accelerometer.
- Gyroscope.
- Device motion.
- GPS speed.
- GPS heading.

Detect suspicious movement patterns:

- Impossible travel speed.
- Teleportation.
- Repeated coordinate jumps.
- Stationary device with implausible location movement.
- Inconsistent sensor and location timelines.

Example:

Time 1: Hanoi  
Time 2: Singapore, 5 seconds later  
Time 3: Hanoi, 5 seconds later

This pattern is physically implausible for an ordinary mobile device.

Implement movement analysis as an independent evidence source.

Do not treat sensor consistency as proof of location authenticity because sensor streams can also be manipulated.

---

## 8. Device Integrity and Attestation

### iOS

Implement:
- App Attest key generation.
- Backend attestation validation.
- Challenge-bound assertions.
- Assertion counter validation.
- DeviceCheck where appropriate.
- Supplementary jailbreak and runtime tampering detection.

### Android

Implement:
- Play Integrity token generation.
- Backend token verification.
- App integrity verdict evaluation.
- Device integrity verdict evaluation.
- Request hash binding.
- Supplementary root and emulator detection.

### Security Requirements

- Never trust attestation results supplied as arbitrary client-generated booleans.
- Validate attestation tokens on the backend.
- Bind verification requests to server-generated challenges.
- Prevent replay attacks.
- Handle attestation failures explicitly.
- Support configurable assurance levels.

Attestation establishes specific app/device integrity properties. It does not establish that GPS data is genuine.

---

## 9. Secure Verification Protocol

Use a challenge-response architecture.

### Verification Flow

1. Customer application requests verification.
2. Backend generates a cryptographically random nonce.
3. Backend returns a short-lived challenge.
4. SDK collects location and device evidence.
5. SDK generates platform attestation evidence.
6. SDK binds the evidence to the challenge.
7. SDK sends evidence through TLS.
8. Backend validates challenge freshness.
9. Backend verifies platform attestation.
10. Backend evaluates evidence consistency.
11. Risk engine generates a decision.
12. Customer application receives the verification result.

### Required Security Controls

- Cryptographically secure nonce generation.
- Short challenge expiration.
- Replay protection.
- TLS communication.
- Request integrity validation.
- Rate limiting.
- Device/session correlation.
- Server-side timestamp validation.
- Secure credential and key handling.

Never expose backend secrets inside the mobile SDK.

Never trust client-generated fields such as:

`isLocationVerified = true`

The backend must independently validate evidence.

---

## 10. Evidence Data Model

Use a versioned, platform-neutral evidence schema.

Example:

```json
{
  "schema_version": "1.0",
  "verification_id": "server-generated-id",
  "challenge_id": "challenge-id",
  "platform": "ios",
  "timestamp": 1795700000,
  "location": {
    "latitude": 21.0285,
    "longitude": 105.8542,
    "horizontal_accuracy": 8.0,
    "speed": 0.0,
    "course": -1,
    "is_simulated": false
  },
  "device_integrity": {
    "attestation_available": true,
    "root_or_jailbreak_indicators": [],
    "emulator_detected": false
  },
  "network": {
    "public_ip": "redacted",
    "vpn_detected": false,
    "proxy_detected": false
  },
  "sensor": {
    "motion_available": true
  },
  "attestation": {
    "provider": "apple_app_attest",
    "token": "signed-attestation-data"
  }
}
```

This is an illustrative schema, not a final production protocol.

Requirements:
- Version all evidence formats.
- Validate input types and ranges.
- Distinguish unavailable evidence from negative evidence.
- Avoid collecting unnecessary personal information.
- Never trust client timestamps as the sole source of freshness.
- Avoid logging raw sensitive evidence unnecessarily.

---

## 11. Risk Engine

The backend must evaluate multiple independent dimensions.

Suggested dimensions:

1. Location consistency.
2. Device integrity.
3. Network consistency.
4. Movement plausibility.
5. Application attestation.
6. Historical behavior.
7. Request freshness.

Use a combination of:
- Hard security rules.
- Weighted risk scoring.
- Statistical anomaly detection.
- Historical behavior analysis.
- Configurable business policies.

Do not rely exclusively on a weighted average.

Some security failures should immediately invalidate the evidence request.

### Decision States

Expose four main decisions:

**VERIFIED**
- Sufficient evidence.
- Acceptable integrity.
- Location passes configured policy.

**SUSPICIOUS**
- Conflicting or anomalous evidence.
- Additional verification may be required.

**REJECTED**
- Strong evidence of manipulation.
- Invalid attestation.
- Replay or other hard security failure.

**UNABLE_TO_VERIFY**
- Insufficient evidence.
- Network unavailable.
- Unsupported device capabilities.
- Verification service unavailable.

Missing evidence must not automatically mean fraud.

---

## 12. Public SDK API

Provide a simple and stable customer-facing API.

Example iOS:

```swift
GeoVerify.initialize(
    configuration: GeoVerifyConfiguration(
        environment: .production,
        verificationLevel: .high
    )
)

GeoVerify.verifyLocation { result in
    switch result {
    case .verified(let location):
        print(location)

    case .suspicious(let reasons):
        print(reasons)

    case .rejected(let reason):
        print(reason)

    case .unableToVerify(let reason):
        print(reason)
    }
}
```

Example Android:

```kotlin
GeoVerify.initialize(
    context,
    GeoVerifyConfiguration(
        environment = Environment.PRODUCTION,
        verificationLevel = VerificationLevel.HIGH
    )
)

GeoVerify.verifyLocation { result ->
    when (result) {
        is VerificationResult.Verified ->
            println(result.location)

        is VerificationResult.Suspicious ->
            println(result.reasons)

        is VerificationResult.Rejected ->
            println(result.reason)

        is VerificationResult.UnableToVerify ->
            println(result.reason)
    }
}
```

### API Requirements

- Stable public interfaces.
- Consistent iOS and Android semantics.
- Asynchronous operations.
- Cancellation support.
- Explicit error handling.
- Configurable verification levels.
- Structured verification results.
- Clear developer documentation.
- No unnecessary exposure of internal security implementation.

---

## 13. Privacy and Data Protection

The SDK must follow privacy-by-design principles.

Requirements:

- Collect only necessary evidence.
- Minimize location history retention.
- Encrypt sensitive evidence in transit.
- Apply appropriate protection to stored evidence.
- Avoid unnecessary personally identifiable information.
- Define configurable retention policies.
- Avoid collecting Wi-Fi identifiers or sensor data without a justified purpose.
- Respect platform permissions and user consent.
- Support applicable privacy regulations.

Security must not become an excuse for unrestricted data collection.

---

## 14. Reliability and Performance

The SDK must be production-ready.

### Battery

- Avoid continuous GPS collection by default.
- Use configurable collection strategies.
- Support one-time and continuous verification.
- Avoid excessive sensor sampling.
- Release resources when verification completes.

### Network

- Handle network timeouts.
- Implement bounded retries.
- Avoid duplicate verification submissions.
- Use idempotency where appropriate.
- Support cancellation.

### Offline

- Do not claim successful verification without backend validation.
- Return UNABLE_TO_VERIFY when server verification is required but unavailable.
- Allow customer applications to apply their own offline policies.

### Performance Targets

Initial engineering targets:

| Metric | Target |
|---|---|
| SDK initialization | < 200 ms |
| Local evidence collection | < 3 seconds under normal conditions |
| Backend verification | < 2 seconds under normal network conditions |
| Crash-free sessions | > 99.9% |
| Public API compatibility | Backward compatible within major version |
| Battery impact | Minimized and measured |

These are initial targets and must be validated against real device cohorts.

---

## 15. Testing Strategy

Testing must include normal and adversarial environments.

### Functional Tests

- Valid GPS location.
- Location permission denied.
- Location services disabled.
- Poor GPS accuracy.
- Network unavailable.
- Unsupported device capabilities.
- Background and foreground transitions.

### Anti-Spoofing Tests

- Android mock location.
- GPS spoofing applications.
- Rooted Android device.
- Jailbroken iOS device.
- Emulator.
- Runtime instrumentation.
- Application repackaging.
- VPN.
- Proxy.
- Replay attack.
- Modified device clock.
- Impossible travel.
- Inconsistent GPS and network location.

### Cross-Platform Tests

- Same evidence schema semantics.
- Consistent verification decisions for equivalent evidence.
- Platform-specific capability differences.
- Multiple OS versions.
- Multiple manufacturers.
- Low-end and high-end devices.

### Backend Tests

- Invalid nonce.
- Expired challenge.
- Replayed attestation.
- Invalid signature.
- Missing evidence.
- Malformed payload.
- Concurrent requests.
- Rate limiting.
- Service failure.

Maintain an adversarial testing environment to validate detection effectiveness.

---

## 16. Observability and Metrics

Measure:

- Verification success rate.
- Spoofing detection rate.
- False positive rate.
- Verification latency P50/P95.
- Attestation success rate.
- SDK initialization failures.
- Device and OS compatibility.
- Battery consumption.
- Network failure rate.
- Verification decision distribution.

Metrics must be aggregated and privacy-preserving.

Security policies should be adjustable without requiring customers to immediately release a new application version.

---

## 17. Development Roadmap

### Phase 1: Foundation

- SDK project structure.
- Core API.
- GPS collection.
- Basic mock-location detection.
- IP location comparison.
- Backend verification API.
- Evidence schema.
- Basic risk engine.

Acceptance criteria:
- Both platforms can collect and submit evidence.
- Backend can verify a basic location request.
- Invalid and expired challenges are rejected.

### Phase 2: Device Security

- iOS App Attest.
- Android Play Integrity.
- Root and jailbreak detection.
- Emulator detection.
- Runtime tampering indicators.
- Replay protection.

Acceptance criteria:
- Attestation is verified server-side.
- Challenge-bound requests are protected against replay.
- Integrity failures are represented explicitly.

### Phase 3: Advanced Detection

- Movement consistency.
- GNSS analysis where available.
- Network signal correlation.
- Location anomaly detection.
- Historical behavior.

Acceptance criteria:
- Detection rules are independently testable.
- Missing evidence is distinguished from suspicious evidence.
- False positive rates are measured.

### Phase 4: Production Hardening

- Performance optimization.
- Binary size optimization.
- Battery profiling.
- SDK documentation.
- Sample applications.
- CI/CD.
- Compatibility testing.
- Security testing.

Acceptance criteria:
- Production-ready SDK releases.
- Documented integration workflow.
- Automated regression tests.
- Defined release and compatibility policies.

---

## 18. Engineering Rules for AI Coding Agents

When implementing this project, follow these rules.

### Before Coding

1. Inspect the existing repository.
2. Understand existing architecture and conventions.
3. Identify the target platform and module.
4. Read relevant documentation.
5. Propose a design before introducing major architectural changes.

### During Implementation

1. Keep modules small and focused.
2. Prefer native platform APIs.
3. Avoid unnecessary dependencies.
4. Never hardcode secrets.
5. Never trust client-side security decisions.
6. Avoid unnecessary data collection.
7. Maintain backward compatibility.
8. Write tests alongside implementation.
9. Document public APIs.
10. Handle all failure paths explicitly.

### Security Rules

- Never claim GPS is spoof-proof.
- Never treat jailbreak detection as absolute.
- Never treat App Attest as proof of physical location.
- Never treat Play Integrity as proof of physical location.
- Never trust client-generated risk scores.
- Never accept expired or replayed challenges.
- Never silently downgrade security.
- Never convert missing evidence into an automatic fraud verdict.

### Code Quality

- Follow platform-specific language conventions.
- Use structured concurrency where appropriate.
- Avoid blocking the main thread.
- Avoid memory leaks.
- Handle cancellation.
- Use dependency injection for testability.
- Maintain deterministic unit tests.
- Keep security-sensitive code reviewable.

### Documentation

Every public API must document:
- Purpose.
- Parameters.
- Return values.
- Errors.
- Permissions.
- Platform limitations.
- Security implications.
- Usage examples.

---

## 19. Definition of Done

A feature is complete only when:

- Implementation follows the approved architecture.
- iOS and Android behavior is documented.
- Unit tests pass.
- Integration tests pass.
- Security implications are reviewed.
- Error handling is complete
