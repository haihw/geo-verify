import CoreLocation
import Foundation
import Testing
@testable import GeoVerify

@Suite("Location collection")
struct LocationTests {
    static let nowMs = TestClock.defaultNowMs

    static func fix(accuracy: Double, ageMs: Int64 = 100, lat: Double = 21.0285) -> LocationFix {
        LocationFix(latitude: lat, longitude: 105.8542, horizontalAccuracyM: accuracy, timestampMs: nowMs - ageMs)
    }

    // MARK: Sanitizer

    @Test("Invalid required values drop the fix; invalid optional values become null")
    func sanitizer() {
        #expect(FixSanitizer.sanitize(Self.fix(accuracy: -1)) == nil)
        #expect(FixSanitizer.sanitize(Self.fix(accuracy: 0)) == nil)
        #expect(FixSanitizer.sanitize(Self.fix(accuracy: .nan)) == nil)
        #expect(FixSanitizer.sanitize(Self.fix(accuracy: 5, lat: 91)) == nil)

        var fix = Self.fix(accuracy: 5)
        fix.altitudeM = 10
        fix.verticalAccuracyM = nil
        fix.speedMps = -1
        fix.courseDeg = 360
        fix.courseAccuracyDeg = .infinity
        let sanitized = FixSanitizer.sanitize(fix)
        #expect(sanitized?.altitudeM == nil)
        #expect(sanitized?.speedMps == nil)
        #expect(sanitized?.courseDeg == nil)
        #expect(sanitized?.courseAccuracyDeg == nil)
    }

    // MARK: Accumulator

    @Test("Stops at max_fixes")
    func maxFixes() {
        var accumulator = FixAccumulator(policy: LocationPolicy(desiredAccuracyM: 10, maxFixes: 3))
        for _ in 0..<2 { accumulator.accept(Self.fix(accuracy: 500), nowMs: Self.nowMs) }
        #expect(!accumulator.isComplete(elapsed: 0))
        accumulator.accept(Self.fix(accuracy: 500), nowMs: Self.nowMs)
        #expect(accumulator.isComplete(elapsed: 0))
        let acceptedFourth = accumulator.accept(Self.fix(accuracy: 5), nowMs: Self.nowMs)
        #expect(!acceptedFourth, "no more than max_fixes")
    }

    @Test("Newest fix within desired accuracy: needs 2 fixes, or 1 fix after the 3 s grace")
    func desiredAccuracy() {
        var accumulator = FixAccumulator(policy: LocationPolicy(desiredAccuracyM: 50, maxFixes: 5))
        accumulator.accept(Self.fix(accuracy: 20), nowMs: Self.nowMs)
        #expect(!accumulator.isComplete(elapsed: 1))
        #expect(accumulator.isComplete(elapsed: 3))
        accumulator.accept(Self.fix(accuracy: 30), nowMs: Self.nowMs)
        #expect(accumulator.isComplete(elapsed: 0))

        var coarse = FixAccumulator(policy: LocationPolicy(desiredAccuracyM: 50, maxFixes: 5))
        coarse.accept(Self.fix(accuracy: 20), nowMs: Self.nowMs)
        coarse.accept(Self.fix(accuracy: 80), nowMs: Self.nowMs)
        #expect(!coarse.isComplete(elapsed: 10), "only the newest fix counts")
    }

    @Test("Drops fixes older than max_fix_age_ms and fixes with invalid accuracy")
    func drops() {
        var accumulator = FixAccumulator(policy: LocationPolicy(maxFixAgeMs: 30_000))
        let tooOld = accumulator.accept(Self.fix(accuracy: 5, ageMs: 30_001), nowMs: Self.nowMs)
        let atLimit = accumulator.accept(Self.fix(accuracy: 5, ageMs: 30_000), nowMs: Self.nowMs)
        let invalidAccuracy = accumulator.accept(Self.fix(accuracy: -1), nowMs: Self.nowMs)
        #expect(!tooOld)
        #expect(atLimit)
        #expect(!invalidAccuracy)
        #expect(accumulator.fixes.count == 1)
    }

    // MARK: Streaming collector

    final class FakeSource: LocationUpdateSource, @unchecked Sendable {
        let initialEvents: [LocationEvent]
        let starts = Locked(0)
        let stops = Locked(0)
        let handler = Locked<(@Sendable (LocationEvent) -> Void)?>(nil)

        init(_ events: [LocationEvent] = []) {
            initialEvents = events
        }

        struct Handle: LocationUpdateHandle {
            let source: FakeSource
            func stop() async { source.stops.withLock { $0 += 1 } }
        }

        func start(_ handler: @escaping @Sendable (LocationEvent) -> Void) async -> any LocationUpdateHandle {
            starts.withLock { $0 += 1 }
            self.handler.withLock { $0 = handler }
            initialEvents.forEach(handler)
            return Handle(source: self)
        }
    }

    struct FixedAuthority: LocationAuthorityProviding {
        func servicesEnabled() async -> Bool { true }
        func authorization() async -> LocationAuthorizationSnapshot { .precise }
    }

    private func collector(_ source: FakeSource, grace: TimeInterval = 3) -> StreamingLocationCollector {
        var collector = StreamingLocationCollector(authority: FixedAuthority(), source: source, clock: TestClock().realSleepClock)
        collector.singleFixGrace = grace
        return collector
    }

    @Test("Returns at max_fixes without waiting for the timeout, and stops updates")
    func streamingMaxFixes() async {
        let source = FakeSource([.fixes([Self.fix(accuracy: 500), Self.fix(accuracy: 400), Self.fix(accuracy: 300)])])
        let started = Date()
        let result = await collector(source).collect(policy: LocationPolicy(desiredAccuracyM: 10, timeoutMs: 20_000, maxFixes: 3), permission: .precise)
        #expect(Date().timeIntervalSince(started) < 5)
        #expect(result.status == .collected)
        #expect(result.fixes.count == 3)
        #expect(source.stops.snapshot == 1)
    }

    @Test("One accurate fix completes after the grace period")
    func streamingGrace() async {
        let source = FakeSource([.fixes([Self.fix(accuracy: 5)])])
        let started = Date()
        let result = await collector(source, grace: 0.05).collect(
            policy: LocationPolicy(desiredAccuracyM: 10, timeoutMs: 20_000, maxFixes: 3), permission: .precise
        )
        #expect(Date().timeIntervalSince(started) < 5)
        #expect(result.status == .collected)
        #expect(result.fixes.count == 1)
        #expect(source.stops.snapshot == 1)
    }

    @Test("Inaccurate fixes are kept until the timeout")
    func streamingTimeoutWithFixes() async {
        let source = FakeSource([.fixes([Self.fix(accuracy: 900)])])
        let result = await collector(source, grace: 0.01).collect(
            policy: LocationPolicy(desiredAccuracyM: 10, timeoutMs: 100, maxFixes: 3), permission: .approximate
        )
        #expect(result == .collected([Self.fix(accuracy: 900)], permission: .approximate))
        #expect(source.stops.snapshot == 1)
    }

    @Test("No fixes before the timeout → unavailable/timeout")
    func streamingTimeout() async {
        let source = FakeSource([.failed, .fixes([Self.fix(accuracy: -1)])])
        let result = await collector(source).collect(policy: LocationPolicy(timeoutMs: 50), permission: .precise)
        #expect(result == .unavailable(.timeout, permission: .precise))
        #expect(source.stops.snapshot == 1)
    }

    @Test("Authorisation revoked mid-collection → unavailable/permission_denied")
    func streamingDenied() async {
        let source = FakeSource([.fixes([Self.fix(accuracy: 900)]), .denied])
        let result = await collector(source).collect(policy: LocationPolicy(timeoutMs: 10_000), permission: .precise)
        #expect(result == .unavailable(.permissionDenied, permission: .denied))
        #expect(source.stops.snapshot == 1)
    }

    @Test("Cancellation stops location updates")
    func streamingCancellation() async {
        let source = FakeSource()
        let collector = collector(source)
        let task = Task { await collector.collect(policy: LocationPolicy(timeoutMs: 60_000), permission: .precise) }
        await waitUntil { source.starts.snapshot == 1 }
        task.cancel()
        _ = await task.value
        #expect(source.stops.snapshot == 1)
    }

    @Test("Late fixes delivered by the source are accepted")
    func streamingLateFixes() async {
        let source = FakeSource()
        let collector = collector(source)
        let task = Task {
            await collector.collect(policy: LocationPolicy(desiredAccuracyM: 50, timeoutMs: 10_000, maxFixes: 5), permission: .precise)
        }
        await waitUntil { source.handler.snapshot != nil }
        let handler = source.handler.snapshot
        handler?(.fixes([Self.fix(accuracy: 30)]))
        handler?(.fixes([Self.fix(accuracy: 20)]))
        let result = await task.value
        #expect(result.fixes.map(\.horizontalAccuracyM) == [30, 20])
    }

    // MARK: Core Location mapping

    @Test("CLLocation → fix: negative speed/course/vertical accuracy become null; source information is mapped")
    func coreLocationMapping() {
        let timestamp = Date(epochMilliseconds: 1_795_700_002_100)
        let location = CLLocation(
            coordinate: CLLocationCoordinate2D(latitude: 21.028511, longitude: 105.854165),
            altitude: 14.2, horizontalAccuracy: 8, verticalAccuracy: -1,
            course: -1, courseAccuracy: -1, speed: -1, speedAccuracy: -1,
            timestamp: timestamp,
            sourceInfo: CLLocationSourceInformation(softwareSimulationState: true, andExternalAccessoryState: false)
        )
        let fix = CoreLocationFixMapper.fix(from: location)
        #expect(fix.latitude == 21.028511)
        #expect(fix.longitude == 105.854165)
        #expect(fix.horizontalAccuracyM == 8)
        #expect(fix.altitudeM == nil)
        #expect(fix.verticalAccuracyM == nil)
        #expect(fix.speedMps == nil)
        #expect(fix.speedAccuracyMps == nil)
        #expect(fix.courseDeg == nil)
        #expect(fix.courseAccuracyDeg == nil)
        #expect(fix.timestampMs == 1_795_700_002_100)
        #expect(fix.provider == "core_location")
        #expect(fix.simulated == true)
        #expect(fix.fromAccessory == false)

        let valid = CLLocation(
            coordinate: CLLocationCoordinate2D(latitude: 1, longitude: 2),
            altitude: 5, horizontalAccuracy: 3, verticalAccuracy: 2,
            course: 90, courseAccuracy: 10, speed: 1.5, speedAccuracy: 0.5,
            timestamp: timestamp
        )
        let mapped = CoreLocationFixMapper.fix(from: valid)
        #expect(mapped.altitudeM == 5)
        #expect(mapped.verticalAccuracyM == 2)
        #expect(mapped.speedMps == 1.5)
        #expect(mapped.courseDeg == 90)
        #expect(mapped.courseAccuracyDeg == 10)
    }

    @Test("A CLLocation with invalid horizontal accuracy is dropped")
    func coreLocationInvalidAccuracy() {
        let location = CLLocation(
            coordinate: CLLocationCoordinate2D(latitude: 1, longitude: 2),
            altitude: 0, horizontalAccuracy: -1, verticalAccuracy: -1, timestamp: Date()
        )
        #expect(FixSanitizer.sanitize(CoreLocationFixMapper.fix(from: location)) == nil)
    }

    @Test("Authorisation mapping, including reduced accuracy → approximate")
    func authorizationMapping() {
        #if os(iOS)
        let whenInUse = CLAuthorizationStatus.authorizedWhenInUse
        #else
        let whenInUse = CLAuthorizationStatus.authorizedAlways // When-In-Use does not exist on macOS
        #endif
        #expect(CoreLocationAuthority.snapshot(status: whenInUse, accuracy: .fullAccuracy).evidencePermission == .precise)
        #expect(CoreLocationAuthority.snapshot(status: .authorizedAlways, accuracy: .reducedAccuracy).evidencePermission == .approximate)
        #expect(CoreLocationAuthority.snapshot(status: .denied, accuracy: .fullAccuracy).evidencePermission == .denied)
        #expect(CoreLocationAuthority.snapshot(status: .restricted, accuracy: .fullAccuracy).evidencePermission == .restricted)
        #expect(CoreLocationAuthority.snapshot(status: .notDetermined, accuracy: .fullAccuracy).evidencePermission == .notDetermined)
        #expect(CoreLocationAuthority.snapshot(status: whenInUse, accuracy: .reducedAccuracy).allowsCollection)
        #expect(!CoreLocationAuthority.snapshot(status: .notDetermined, accuracy: .fullAccuracy).allowsCollection)
    }
}
