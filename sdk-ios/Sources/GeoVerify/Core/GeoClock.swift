import Foundation

/// Wall clock and sleeping, injected so retries, timers and timestamps are testable.
struct GeoClock: Sendable {
    var now: @Sendable () -> Date
    /// Suspends for `seconds`. Must throw `CancellationError` when the task is cancelled.
    var sleep: @Sendable (_ seconds: TimeInterval) async throws -> Void

    static let system = GeoClock(
        now: { Date() },
        sleep: { seconds in try await Task.sleep(nanoseconds: Nanoseconds.from(seconds: seconds)) }
    )
}

enum Nanoseconds {
    /// Converts seconds to nanoseconds, clamping negative, non-finite and huge values.
    static func from(seconds: TimeInterval) -> UInt64 {
        guard seconds.isFinite, seconds > 0 else { return 0 }
        return UInt64(min(seconds, 86_400) * 1_000_000_000)
    }
}

extension Date {
    /// Integer milliseconds since the Unix epoch (protocol `_ms` convention), rounded to the nearest
    /// millisecond so that `Date(epochMilliseconds:)` round-trips exactly.
    var epochMilliseconds: Int64 {
        Int64((timeIntervalSince1970 * 1000).rounded())
    }

    init(epochMilliseconds: Int64) {
        self.init(timeIntervalSince1970: TimeInterval(epochMilliseconds) / 1000)
    }
}
