import Foundation

/// SDK-side local anomaly detection (protocol §6.1).
///
/// The findings are **supplementary**: they travel in `location.local_anomalies`, and the backend
/// recomputes everything it relies on. The detector never decides anything on the device.
enum LocalAnomalyDetector {
    static let fixTimeRegression = "fix_time_regression"
    static let fixJump = "fix_jump"
    static let futureFix = "future_fix"
    static let duplicateFixes = "duplicate_fixes"

    /// Speed of sound at sea level; no ordinary mobile device moves faster between fixes.
    static let maxPlausibleSpeedMps = 340.0
    static let futureToleranceMs: Int64 = 5000
    static let duplicateThreshold = 3

    /// Returns the anomaly codes found in `fixes` (arrival order, oldest first), each at most once,
    /// in the fixed order of §6.1.
    static func detect(fixes: [LocationFix], collectedAtMs: Int64) -> [String] {
        var codes: [String] = []
        if hasTimeRegression(fixes) { codes.append(fixTimeRegression) }
        if hasJump(fixes) { codes.append(fixJump) }
        if fixes.contains(where: { $0.timestampMs > collectedAtMs + futureToleranceMs }) { codes.append(futureFix) }
        if hasDuplicates(fixes) { codes.append(duplicateFixes) }
        return codes
    }

    /// A fix's timestamp is earlier than the previous fix's.
    static func hasTimeRegression(_ fixes: [LocationFix]) -> Bool {
        zip(fixes, fixes.dropFirst()).contains { previous, next in next.timestampMs < previous.timestampMs }
    }

    /// Consecutive fixes imply more than 340 m/s once both accuracy radii are subtracted from the
    /// great-circle distance. Displacement beyond the radii with no elapsed time counts as a jump.
    static func hasJump(_ fixes: [LocationFix]) -> Bool {
        zip(fixes, fixes.dropFirst()).contains { previous, next in
            let distance = Geodesy.haversineDistanceM(
                lat1: previous.latitude, lon1: previous.longitude,
                lat2: next.latitude, lon2: next.longitude
            )
            let beyondAccuracy = distance - previous.horizontalAccuracyM - next.horizontalAccuracyM
            guard beyondAccuracy > 0 else { return false }
            let seconds = Double(abs(next.timestampMs - previous.timestampMs)) / 1000
            guard seconds > 0 else { return true }
            return beyondAccuracy / seconds > maxPlausibleSpeedMps
        }
    }

    /// At least three fixes with bit-identical latitude, longitude and horizontal accuracy.
    static func hasDuplicates(_ fixes: [LocationFix]) -> Bool {
        struct Key: Hashable {
            let latitude: UInt64
            let longitude: UInt64
            let accuracy: UInt64
        }
        var counts: [Key: Int] = [:]
        for fix in fixes {
            let key = Key(
                latitude: fix.latitude.bitPattern,
                longitude: fix.longitude.bitPattern,
                accuracy: fix.horizontalAccuracyM.bitPattern
            )
            counts[key, default: 0] += 1
            if counts[key, default: 0] >= duplicateThreshold { return true }
        }
        return false
    }
}

enum Geodesy {
    /// Mean Earth radius (IUGG), metres.
    static let earthRadiusM = 6_371_008.8

    /// Great-circle distance between two WGS 84 coordinates (haversine), metres.
    static func haversineDistanceM(lat1: Double, lon1: Double, lat2: Double, lon2: Double) -> Double {
        let phi1 = lat1 * .pi / 180
        let phi2 = lat2 * .pi / 180
        let deltaPhi = (lat2 - lat1) * .pi / 180
        let deltaLambda = (lon2 - lon1) * .pi / 180
        let a = sin(deltaPhi / 2) * sin(deltaPhi / 2)
            + cos(phi1) * cos(phi2) * sin(deltaLambda / 2) * sin(deltaLambda / 2)
        let c = 2 * atan2(sqrt(a), sqrt(max(0, 1 - a)))
        return earthRadiusM * c
    }
}
