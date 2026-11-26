import Foundation

/// A FIFO async mutex. Waiting is cancellation-aware: a cancelled waiter leaves the queue and throws
/// `CancellationError`, so the overall timeout and caller cancellation still end a verification promptly.
///
/// Used to serialise the App Attest assertion and its submission: the backend requires a strictly
/// increasing assertion counter per key, so the section from `generateAssertion` through the
/// `POST /v1/verifications` response (including retries) must not interleave between concurrent
/// verifications. Evidence collection still overlaps.
actor AsyncSerialLock {
    private var locked = false
    private var waiters: [(id: UInt64, continuation: CheckedContinuation<Void, Error>)] = []
    private var nextWaiterId: UInt64 = 0

    /// Runs `body` while holding the lock.
    func withLock<T: Sendable>(_ body: @Sendable () async throws -> T) async throws -> T {
        try await acquire()
        do {
            let value = try await body()
            release()
            return value
        } catch {
            release()
            throw error
        }
    }

    private func acquire() async throws {
        try Task.checkCancellation()
        if !locked {
            locked = true
            return
        }
        nextWaiterId += 1
        let id = nextWaiterId
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                if Task.isCancelled {
                    continuation.resume(throwing: CancellationError())
                } else {
                    waiters.append((id, continuation))
                }
            }
        } onCancel: {
            Task { await self.cancelWaiter(id) }
        }
    }

    private func cancelWaiter(_ id: UInt64) {
        guard let index = waiters.firstIndex(where: { $0.id == id }) else { return }
        let waiter = waiters.remove(at: index)
        waiter.continuation.resume(throwing: CancellationError())
    }

    /// Hands the lock to the next waiter, or unlocks.
    private func release() {
        if waiters.isEmpty {
            locked = false
        } else {
            waiters.removeFirst().continuation.resume()
        }
    }
}
