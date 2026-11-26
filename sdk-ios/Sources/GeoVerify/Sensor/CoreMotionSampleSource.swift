#if os(iOS)
import CoreMotion
import Foundation

/// Production `MotionSampleSource` backed by `CMMotionManager` (iOS only; raw accelerometer and
/// gyroscope need no permission prompt).
final class CoreMotionSampleSource: MotionSampleSource, @unchecked Sendable {
    /// Standard gravity: CoreMotion reports acceleration in g.
    static let standardGravity = 9.80665

    // `CMMotionManager` is not thread-safe; every access goes through `lock`.
    private let lock = NSLock()
    private let manager = CMMotionManager()
    private let queue: OperationQueue = {
        let queue = OperationQueue()
        queue.name = "com.geoverify.sdk.motion"
        queue.maxConcurrentOperationCount = 1
        queue.qualityOfService = .userInitiated
        return queue
    }()

    var isAccelerometerAvailable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return manager.isAccelerometerAvailable
    }

    var isGyroAvailable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return manager.isGyroAvailable
    }

    func start(
        interval: TimeInterval,
        includeGyro: Bool,
        onAccelerometer: @escaping @Sendable (Vector3) -> Void,
        onGyro: @escaping @Sendable (Vector3) -> Void
    ) {
        lock.lock()
        defer { lock.unlock() }
        manager.accelerometerUpdateInterval = interval
        manager.startAccelerometerUpdates(to: queue) { data, _ in
            guard let a = data?.acceleration else { return }
            let g = Self.standardGravity
            onAccelerometer(Vector3(x: a.x * g, y: a.y * g, z: a.z * g))
        }
        if includeGyro {
            manager.gyroUpdateInterval = interval
            manager.startGyroUpdates(to: queue) { data, _ in
                guard let r = data?.rotationRate else { return }
                onGyro(Vector3(x: r.x, y: r.y, z: r.z))
            }
        }
    }

    func stop() {
        lock.lock()
        defer { lock.unlock() }
        manager.stopAccelerometerUpdates()
        manager.stopGyroUpdates()
    }

    deinit {
        manager.stopAccelerometerUpdates()
        manager.stopGyroUpdates()
    }
}
#endif
