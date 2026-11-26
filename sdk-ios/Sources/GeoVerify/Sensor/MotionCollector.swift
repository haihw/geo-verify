import Foundation

/// A source of accelerometer (m/s², gravity included) and gyroscope (rad/s) samples.
protocol MotionSampleSource: AnyObject, Sendable {
    var isAccelerometerAvailable: Bool { get }
    var isGyroAvailable: Bool { get }
    func start(
        interval: TimeInterval,
        includeGyro: Bool,
        onAccelerometer: @escaping @Sendable (Vector3) -> Void,
        onGyro: @escaping @Sendable (Vector3) -> Void
    )
    /// Stops all updates. Must be safe to call more than once.
    func stop()
}

protocol MotionCollecting: Sendable {
    /// Samples motion for `policy.windowMs`. Must stop the sensors before returning, including on cancellation.
    func collect(policy: MotionPolicy) async -> MotionEvidence
}

/// Samples accelerometer and gyroscope for the policy window and reports magnitude aggregates.
struct SensorMotionCollector: MotionCollecting {
    /// Creates a fresh source per collection; `nil` when the platform has no motion sensors.
    let makeSource: @Sendable () -> (any MotionSampleSource)?
    let clock: GeoClock
    static let maxSamples = 100_000

    func collect(policy: MotionPolicy) async -> MotionEvidence {
        guard policy.enabled else { return .notRequested }
        guard let source = makeSource(), source.isAccelerometerAvailable else { return .unavailable(.unsupported) }

        let accelerometer = Locked<[Vector3]>([])
        let gyroscope = Locked<[Vector3]>([])
        let includeGyro = source.isGyroAvailable
        let interval = 1 / Double(min(max(policy.sampleRateHz, 1), 100))
        source.start(
            interval: interval,
            includeGyro: includeGyro,
            onAccelerometer: { sample in
                accelerometer.withLock { if $0.count < Self.maxSamples { $0.append(sample) } }
            },
            onGyro: { sample in
                gyroscope.withLock { if $0.count < Self.maxSamples { $0.append(sample) } }
            }
        )
        var cancelled = false
        do {
            try await clock.sleep(TimeInterval(policy.windowMs) / 1000)
        } catch {
            cancelled = true
        }
        source.stop()
        if cancelled || Task.isCancelled { return .unavailable(.error) }

        let accel = accelerometer.snapshot
        guard let accelSummary = MotionStatistics.magnitudeSummary(accel) else { return .unavailable(.timeout) }
        let gyroSummary = includeGyro ? MotionStatistics.magnitudeSummary(gyroscope.snapshot) : nil
        return MotionEvidence(
            status: .collected,
            reason: nil,
            windowMs: policy.windowMs,
            sampleCount: accel.count,
            accelMagnitudeMean: Self.bounded(accelSummary.mean),
            accelMagnitudeStddev: Self.bounded(accelSummary.standardDeviation),
            gyroMagnitudeMean: gyroSummary.flatMap { Self.bounded($0.mean) },
            gyroMagnitudeStddev: gyroSummary.flatMap { Self.bounded($0.standardDeviation) }
        )
    }

    /// Schema range for motion aggregates is [0, 1000].
    private static func bounded(_ value: Double) -> Double? {
        guard value.isFinite, value >= 0 else { return nil }
        return min(value, 1000)
    }

    static func live(clock: GeoClock) -> SensorMotionCollector {
        #if os(iOS)
        SensorMotionCollector(makeSource: { CoreMotionSampleSource() }, clock: clock)
        #else
        SensorMotionCollector(makeSource: { nil }, clock: clock)
        #endif
    }
}
