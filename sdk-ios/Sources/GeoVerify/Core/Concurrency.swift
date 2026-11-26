import Foundation

/// A value protected by a lock.
///
/// The SDK supports iOS 15, so `Synchronization.Mutex` (iOS 18) and
/// `OSAllocatedUnfairLock` (iOS 16) are not available.
final class Locked<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) {
        self.value = value
    }

    @discardableResult
    func withLock<Result>(_ body: (inout Value) throws -> Result) rethrows -> Result {
        lock.lock()
        defer { lock.unlock() }
        return try body(&value)
    }

    var snapshot: Value {
        withLock { $0 }
    }
}

/// Holds a continuation that must be resumed exactly once, by whichever comes first:
/// the operation's own callback or task cancellation.
final class ContinuationBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?
    private var pending: Result<T, Error>?
    private var finished = false

    func install(_ continuation: CheckedContinuation<T, Error>) {
        lock.lock()
        if let pending {
            self.pending = nil
            finished = true
            lock.unlock()
            continuation.resume(with: pending)
            return
        }
        self.continuation = continuation
        lock.unlock()
    }

    func resume(_ result: Result<T, Error>) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        if let continuation {
            self.continuation = nil
            finished = true
            lock.unlock()
            continuation.resume(with: result)
            return
        }
        if pending == nil {
            pending = result
        }
        lock.unlock()
    }
}

/// Bridges a callback API that cannot itself be cancelled (DeviceCheck, NWPathMonitor)
/// into `async`, resuming with `CancellationError` as soon as the current task is cancelled.
/// A late callback after cancellation is ignored.
func withCancellableContinuation<T: Sendable>(
    _ start: (_ resume: @escaping @Sendable (Result<T, Error>) -> Void) -> Void
) async throws -> T {
    let box = ContinuationBox<T>()
    return try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, Error>) in
            box.install(continuation)
            start { result in box.resume(result) }
        }
    } onCancel: {
        box.resume(.failure(CancellationError()))
    }
}

/// Runs short blocking work (syscalls, file checks, `CLLocationManager.locationServicesEnabled()`)
/// on a global queue, so it never runs on the main thread whatever the caller's isolation.
func runOffMain<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
    await withCheckedContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(returning: work())
        }
    }
}
