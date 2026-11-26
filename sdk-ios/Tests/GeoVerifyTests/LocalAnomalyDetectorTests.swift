import Foundation
import Testing
@testable import GeoVerify

@Suite("Local anomaly detector (protocol §6.1)")
struct LocalAnomalyDetectorTests {
    private func fix(_ lat: Double, _ lon: Double, accuracy: Double = 5, at timestampMs: Int64) -> LocationFix {
        LocationFix(latitude: lat, longitude: lon, horizontalAccuracyM: accuracy, timestampMs: timestampMs)
    }

    @Test("The teleport sample (Hanoi → Singapore → Hanoi in 10 s) produces fix_jump")
    func teleportSample() throws {
        let document = try TestVectors.object("evidence/android-emulator-teleport.json")
        let collectedAt = try #require(document["collected_at_ms"] as? NSNumber).int64Value
        let fixes = try TestVectors.fixes("evidence/android-emulator-teleport.json")
        #expect(LocalAnomalyDetector.detect(fixes: fixes, collectedAtMs: collectedAt) == ["fix_jump"])
    }

    @Test("Valid samples produce no anomalies", arguments: [
        "evidence/ios-valid.json", "evidence/android-valid.json", "evidence/ios-jailbroken.json",
        "evidence/ios-approximate-only.json", "evidence/android-mock-location.json",
    ])
    func validSamples(path: String) throws {
        let document = try TestVectors.object(path)
        let collectedAt = try #require(document["collected_at_ms"] as? NSNumber).int64Value
        #expect(LocalAnomalyDetector.detect(fixes: try TestVectors.fixes(path), collectedAtMs: collectedAt).isEmpty)
    }

    @Test("fix_time_regression when a timestamp goes backwards")
    func timeRegression() {
        let fixes = [fix(21.0, 105.0, at: 2000), fix(21.0, 105.0, at: 1000)]
        #expect(LocalAnomalyDetector.detect(fixes: fixes, collectedAtMs: 3000) == ["fix_time_regression"])
    }

    @Test("fix_jump needs > 340 m/s beyond both accuracy radii")
    func jumpThreshold() {
        // ~1.11 km north in 1 s → ~1100 m/s beyond 10 m of radii.
        #expect(LocalAnomalyDetector.hasJump([fix(21.0, 105.0, at: 0), fix(21.01, 105.0, at: 1000)]))
        // Same distance over 10 s → ~111 m/s (a fast car, a train): plausible.
        #expect(!LocalAnomalyDetector.hasJump([fix(21.0, 105.0, at: 0), fix(21.01, 105.0, at: 10_000)]))
        // Large accuracy radii swallow the displacement.
        #expect(!LocalAnomalyDetector.hasJump([
            fix(21.0, 105.0, accuracy: 600, at: 0), fix(21.01, 105.0, accuracy: 600, at: 1000),
        ]))
        // Displacement beyond the radii with zero elapsed time is a jump.
        #expect(LocalAnomalyDetector.hasJump([fix(21.0, 105.0, at: 5000), fix(21.01, 105.0, at: 5000)]))
        // Identical positions at the same time are not a jump.
        #expect(!LocalAnomalyDetector.hasJump([fix(21.0, 105.0, at: 5000), fix(21.0, 105.0, at: 5000)]))
    }

    @Test("future_fix when a fix is more than 5 s after collected_at_ms")
    func futureFix() {
        #expect(LocalAnomalyDetector.detect(fixes: [fix(1, 1, at: 15_001)], collectedAtMs: 10_000) == ["future_fix"])
        #expect(LocalAnomalyDetector.detect(fixes: [fix(1, 1, at: 15_000)], collectedAtMs: 10_000).isEmpty)
    }

    @Test("duplicate_fixes needs at least 3 bit-identical coordinates and accuracy")
    func duplicates() {
        let three = (0..<3).map { fix(21.5, 105.5, accuracy: 7, at: Int64($0) * 1000) }
        #expect(LocalAnomalyDetector.detect(fixes: three, collectedAtMs: 5000) == ["duplicate_fixes"])
        #expect(LocalAnomalyDetector.detect(fixes: Array(three.prefix(2)), collectedAtMs: 5000).isEmpty)
        var different = three
        different[2].horizontalAccuracyM = 7.000001
        #expect(LocalAnomalyDetector.detect(fixes: different, collectedAtMs: 5000).isEmpty)
    }

    @Test("Several anomalies are reported once each, in §6.1 order")
    func ordering() {
        let fixes = [
            fix(10, 10, at: 50_000), fix(10, 10, at: 40_000), fix(10, 10, at: 41_000),
            fix(30, 30, at: 41_000),
        ]
        #expect(LocalAnomalyDetector.detect(fixes: fixes, collectedAtMs: 10_000)
            == ["fix_time_regression", "fix_jump", "future_fix", "duplicate_fixes"])
    }

    @Test("Haversine distances")
    func haversine() {
        let oneDegreeLatitude = Geodesy.haversineDistanceM(lat1: 0, lon1: 0, lat2: 1, lon2: 0)
        #expect(abs(oneDegreeLatitude - 111_195) < 50)
        let hanoiSingapore = Geodesy.haversineDistanceM(lat1: 21.028511, lon1: 105.854165, lat2: 1.352083, lon2: 103.819839)
        #expect(abs(hanoiSingapore - 2_198_000) < 20_000)
        #expect(Geodesy.haversineDistanceM(lat1: 45, lon1: 90, lat2: 45, lon2: 90) == 0)
    }

    @Test("Empty and single-fix inputs have no anomalies")
    func trivialInputs() {
        #expect(LocalAnomalyDetector.detect(fixes: [], collectedAtMs: 0).isEmpty)
        #expect(LocalAnomalyDetector.detect(fixes: [fix(1, 1, at: 0)], collectedAtMs: 0).isEmpty)
    }
}
