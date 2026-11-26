import Foundation

struct Vector3: Sendable, Equatable {
    var x: Double
    var y: Double
    var z: Double

    var magnitude: Double { (x * x + y * y + z * z).squareRoot() }
}

/// Aggregates for the `motion` section. Only these aggregates leave the device, never raw samples.
enum MotionStatistics {
    struct Summary: Sendable, Equatable {
        var mean: Double
        /// Population standard deviation.
        var standardDeviation: Double
    }

    /// Mean and population standard deviation of the vectors' magnitudes, or `nil` for no usable samples.
    /// Non-finite samples are ignored.
    static func magnitudeSummary(_ samples: [Vector3]) -> Summary? {
        let magnitudes = samples.map(\.magnitude).filter(\.isFinite)
        guard let shift = magnitudes.first else { return nil }
        // Shifted two-pass computation: numerically stable around gravity (~9.8 m/s²), and exact
        // for constant input.
        let count = Double(magnitudes.count)
        let deviations = magnitudes.map { $0 - shift }
        let meanDeviation = deviations.reduce(0, +) / count
        let mean = shift + meanDeviation
        let variance = deviations.reduce(0) { $0 + ($1 - meanDeviation) * ($1 - meanDeviation) } / count
        let stddev = max(0, variance).squareRoot()
        guard mean.isFinite, stddev.isFinite else { return nil }
        return Summary(mean: mean, standardDeviation: stddev)
    }
}
