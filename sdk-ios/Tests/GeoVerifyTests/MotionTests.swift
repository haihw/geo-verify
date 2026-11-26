import Foundation
import Testing
@testable import GeoVerify

@Suite("Motion statistics and collector")
struct MotionTests {
    @Test("Magnitude mean and population standard deviation")
    func knownValues() throws {
        // Magnitudes 5 and 1 → mean 3, population stddev 2.
        let summary = try #require(MotionStatistics.magnitudeSummary([
            Vector3(x: 3, y: 4, z: 0), Vector3(x: 0, y: 0, z: 1),
        ]))
        #expect(abs(summary.mean - 3) < 1e-12)
        #expect(abs(summary.standardDeviation - 2) < 1e-12)
    }

    @Test("Constant samples have zero deviation; gravity magnitude is preserved")
    func constant() throws {
        let gravity = Vector3(x: 0, y: 0, z: -9.80665)
        let summary = try #require(MotionStatistics.magnitudeSummary(Array(repeating: gravity, count: 50)))
        #expect(abs(summary.mean - 9.80665) < 1e-12)
        #expect(summary.standardDeviation == 0)
    }

    @Test("No samples → nil; non-finite samples are ignored")
    func emptyAndNonFinite() throws {
        #expect(MotionStatistics.magnitudeSummary([]) == nil)
        #expect(MotionStatistics.magnitudeSummary([Vector3(x: .nan, y: 0, z: 0)]) == nil)
        let summary = try #require(MotionStatistics.magnitudeSummary([
            Vector3(x: .infinity, y: 0, z: 0), Vector3(x: 0, y: 2, z: 0),
        ]))
        #expect(summary.mean == 2)
        #expect(summary.standardDeviation == 0)
    }

    final class FakeMotionSource: MotionSampleSource, @unchecked Sendable {
        let accelerometerAvailable: Bool
        let gyroAvailable: Bool
        let accel: [Vector3]
        let gyro: [Vector3]
        let starts = Locked(0)
        let stops = Locked(0)
        let interval = Locked<TimeInterval?>(nil)

        init(accelerometer: Bool = true, gyro: Bool = true, accel: [Vector3] = [], gyroSamples: [Vector3] = []) {
            accelerometerAvailable = accelerometer
            gyroAvailable = gyro
            self.accel = accel
            self.gyro = gyroSamples
        }

        var isAccelerometerAvailable: Bool { accelerometerAvailable }
        var isGyroAvailable: Bool { gyroAvailable }

        func start(
            interval: TimeInterval, includeGyro: Bool,
            onAccelerometer: @escaping @Sendable (Vector3) -> Void,
            onGyro: @escaping @Sendable (Vector3) -> Void
        ) {
            starts.withLock { $0 += 1 }
            self.interval.withLock { $0 = interval }
            accel.forEach(onAccelerometer)
            if includeGyro { gyro.forEach(onGyro) }
        }

        func stop() { stops.withLock { $0 += 1 } }
    }

    @Test("Collects aggregates for the policy window and always stops the sensors")
    func collects() async {
        let source = FakeMotionSource(
            accel: [Vector3(x: 3, y: 4, z: 0), Vector3(x: 0, y: 0, z: 1)],
            gyroSamples: [Vector3(x: 0.003, y: 0.004, z: 0)]
        )
        let clock = TestClock()
        let collector = SensorMotionCollector(makeSource: { source }, clock: clock.clock)
        let evidence = await collector.collect(policy: MotionPolicy(enabled: true, windowMs: 1000, sampleRateHz: 50))
        #expect(evidence.status == .collected)
        #expect(evidence.windowMs == 1000)
        #expect(evidence.sampleCount == 2)
        #expect(evidence.accelMagnitudeMean == 3)
        #expect(evidence.accelMagnitudeStddev == 2)
        #expect(abs((evidence.gyroMagnitudeMean ?? 0) - 0.005) < 1e-12)
        #expect(evidence.gyroMagnitudeStddev == 0)
        #expect(source.starts.snapshot == 1)
        #expect(source.stops.snapshot == 1)
        #expect(source.interval.snapshot == 0.02)
        #expect(clock.recordedSleeps == [1.0])
    }

    @Test("Policy disabled → not_requested, sensors untouched")
    func disabled() async {
        let made = Locked(0)
        let collector = SensorMotionCollector(makeSource: { made.withLock { $0 += 1 }; return FakeMotionSource() }, clock: TestClock().clock)
        let evidence = await collector.collect(policy: MotionPolicy(enabled: false))
        #expect(evidence == .notRequested)
        #expect(made.snapshot == 0)
    }

    @Test("No hardware (macOS, or no accelerometer) → unavailable/unsupported")
    func unsupported() async {
        let none = SensorMotionCollector(makeSource: { nil }, clock: TestClock().clock)
        #expect(await none.collect(policy: MotionPolicy()) == .unavailable(.unsupported))
        let noAccelerometer = SensorMotionCollector(makeSource: { FakeMotionSource(accelerometer: false) }, clock: TestClock().clock)
        #expect(await noAccelerometer.collect(policy: MotionPolicy()) == .unavailable(.unsupported))
        #if os(macOS)
        #expect(await SensorMotionCollector.live(clock: .system).collect(policy: MotionPolicy()) == .unavailable(.unsupported))
        #endif
    }

    @Test("No gyroscope → gyro aggregates are null")
    func noGyro() async {
        let source = FakeMotionSource(gyro: false, accel: [Vector3(x: 0, y: 0, z: 9.8)])
        let evidence = await SensorMotionCollector(makeSource: { source }, clock: TestClock().clock)
            .collect(policy: MotionPolicy())
        #expect(evidence.status == .collected)
        #expect(evidence.gyroMagnitudeMean == nil)
        #expect(evidence.gyroMagnitudeStddev == nil)
    }

    @Test("No samples within the window → unavailable/timeout, sensors stopped")
    func noSamples() async {
        let source = FakeMotionSource()
        let evidence = await SensorMotionCollector(makeSource: { source }, clock: TestClock().clock)
            .collect(policy: MotionPolicy())
        #expect(evidence == .unavailable(.timeout))
        #expect(source.stops.snapshot == 1)
    }

    @Test("Cancellation stops the sensors")
    func cancellation() async {
        let source = FakeMotionSource(accel: [Vector3(x: 0, y: 0, z: 9.8)])
        let collector = SensorMotionCollector(makeSource: { source }, clock: .system)
        let task = Task { await collector.collect(policy: MotionPolicy(enabled: true, windowMs: 60_000, sampleRateHz: 50)) }
        await waitUntil { source.starts.snapshot == 1 }
        task.cancel()
        let evidence = await task.value
        #expect(evidence == .unavailable(.error))
        #expect(source.stops.snapshot == 1)
    }
}
