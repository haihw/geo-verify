import Foundation

/// Makes a fix safe to put in evidence: invalid required values drop the fix, invalid optional
/// values become `null` (unknown). Ranges follow schema/evidence-v1.schema.json.
enum FixSanitizer {
    static func sanitize(_ fix: LocationFix) -> LocationFix? {
        guard fix.latitude.isFinite, fix.longitude.isFinite,
              (-90.0...90.0).contains(fix.latitude), (-180.0...180.0).contains(fix.longitude)
        else { return nil }
        // iOS reports an invalid fix with horizontalAccuracy < 0; such fixes are dropped, not sent.
        guard fix.horizontalAccuracyM.isFinite, fix.horizontalAccuracyM > 0, fix.horizontalAccuracyM <= 1_000_000
        else { return nil }
        guard fix.timestampMs >= 0 else { return nil }

        var fix = fix
        fix.verticalAccuracyM = within(fix.verticalAccuracyM, 0...100_000)
        // Altitude is meaningful only with a valid vertical accuracy.
        fix.altitudeM = fix.verticalAccuracyM == nil ? nil : within(fix.altitudeM, -12_000...100_000)
        fix.speedMps = within(fix.speedMps, 0...2000)
        fix.speedAccuracyMps = within(fix.speedAccuracyMps, 0...2000)
        if let course = fix.courseDeg, course.isFinite, course >= 0, course < 360 {
            fix.courseDeg = course
        } else {
            fix.courseDeg = nil
        }
        fix.courseAccuracyDeg = within(fix.courseAccuracyDeg, 0...360)
        return fix
    }

    private static func within(_ value: Double?, _ range: ClosedRange<Double>) -> Double? {
        guard let value, value.isFinite, range.contains(value) else { return nil }
        return value
    }
}

/// Collects fixes and decides when collection is complete:
///
/// - `max_fixes` accepted fixes, or
/// - the newest fix is within `desired_accuracy_m` and there are at least 2 fixes, or
/// - the newest fix is within `desired_accuracy_m` and `singleFixGrace` (3 s) has elapsed, or
/// - `timeout_ms` elapsed (handled by the collector).
///
/// Fixes with invalid accuracy, or older than `max_fix_age_ms` on arrival, are dropped.
struct FixAccumulator: Sendable {
    let policy: LocationPolicy
    let singleFixGrace: TimeInterval
    private(set) var fixes: [LocationFix] = []

    init(policy: LocationPolicy, singleFixGrace: TimeInterval = 3) {
        self.policy = policy
        self.singleFixGrace = singleFixGrace
    }

    /// Returns whether the fix was accepted.
    @discardableResult
    mutating func accept(_ candidate: LocationFix, nowMs: Int64) -> Bool {
        guard fixes.count < max(1, policy.maxFixes) else { return false }
        guard let fix = FixSanitizer.sanitize(candidate) else { return false }
        guard nowMs - fix.timestampMs <= Int64(policy.maxFixAgeMs) else { return false }
        fixes.append(fix)
        return true
    }

    func isComplete(elapsed: TimeInterval) -> Bool {
        if fixes.count >= max(1, policy.maxFixes) { return true }
        guard let newest = fixes.last, newest.horizontalAccuracyM <= policy.desiredAccuracyM else { return false }
        return fixes.count >= 2 || elapsed >= singleFixGrace
    }
}
