import Foundation

/// Events from a running location update source.
enum LocationEvent: Sendable, Equatable {
    case fixes([LocationFix])
    /// Authorisation was revoked while collecting. Terminal.
    case denied
    /// A transient error (for example `kCLErrorLocationUnknown`). Collection continues until the timeout.
    case failed
}

/// A running location update session. `stop()` must stop the underlying updates.
protocol LocationUpdateHandle: Sendable {
    func stop() async
}

/// Starts location updates (CLLocationManager in production, a fake in tests).
protocol LocationUpdateSource: Sendable {
    func start(_ handler: @escaping @Sendable (LocationEvent) -> Void) async -> any LocationUpdateHandle
}

/// The location module as the orchestrator sees it.
protocol LocationCollecting: Sendable {
    func servicesEnabled() async -> Bool
    func authorization() async -> LocationAuthorizationSnapshot
    /// Collects fixes under `policy`. Must stop all updates before returning, including on cancellation.
    func collect(policy: LocationPolicy, permission: LocationPermission) async -> LocationCollection
}

/// Gathers fixes from a `LocationUpdateSource` until the `FixAccumulator` is satisfied or the policy
/// timeout elapses, then always stops the source.
struct StreamingLocationCollector: LocationCollecting {
    let authority: any LocationAuthorityProviding
    let source: any LocationUpdateSource
    let clock: GeoClock
    /// "≥ 1 fix after 3 s" rule.
    var singleFixGrace: TimeInterval = 3

    func servicesEnabled() async -> Bool {
        await authority.servicesEnabled()
    }

    func authorization() async -> LocationAuthorizationSnapshot {
        await authority.authorization()
    }

    func collect(policy: LocationPolicy, permission: LocationPermission) async -> LocationCollection {
        enum Signal: Sendable {
            case event(LocationEvent)
            case graceElapsed
            case timedOut
        }

        if Task.isCancelled {
            return .unavailable(.error, permission: permission)
        }
        let (stream, continuation) = AsyncStream<Signal>.makeStream()
        let clock = self.clock
        let grace = singleFixGrace
        let timeout = TimeInterval(policy.timeoutMs) / 1000
        let startedAt = clock.now()
        let handle = await source.start { event in continuation.yield(.event(event)) }

        var accumulator = FixAccumulator(policy: policy, singleFixGrace: grace)
        var denied = false
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                if (try? await clock.sleep(grace)) != nil { continuation.yield(.graceElapsed) }
            }
            group.addTask {
                if (try? await clock.sleep(timeout)) != nil { continuation.yield(.timedOut) }
            }
            // Ends early when the task is cancelled: AsyncStream iteration is cancellation-aware.
            signals: for await signal in stream {
                let elapsed = clock.now().timeIntervalSince(startedAt)
                switch signal {
                case .event(.fixes(let fixes)):
                    let nowMs = clock.now().epochMilliseconds
                    for fix in fixes {
                        accumulator.accept(fix, nowMs: nowMs)
                    }
                    if accumulator.isComplete(elapsed: elapsed) { break signals }
                case .event(.denied):
                    denied = true
                    break signals
                case .event(.failed):
                    continue
                case .graceElapsed:
                    if accumulator.isComplete(elapsed: max(elapsed, grace)) { break signals }
                case .timedOut:
                    break signals
                }
            }
            group.cancelAll()
        }
        continuation.finish()
        await handle.stop()

        if denied {
            return .unavailable(.permissionDenied, permission: .denied)
        }
        if accumulator.fixes.isEmpty {
            return .unavailable(.timeout, permission: permission)
        }
        return .collected(accumulator.fixes, permission: permission)
    }
}
