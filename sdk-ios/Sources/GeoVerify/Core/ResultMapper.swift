import Foundation

/// Maps a backend decision (protocol §7) to the public `VerificationResult`.
///
/// - Reasons keep server order; the first is the primary reason. Unknown codes are preserved.
/// - An unknown decision, or a decision the public types cannot represent (`VERIFIED` without a
///   location), becomes `unableToVerify(INTERNAL_ERROR)` **with** the receipt, so the app's backend
///   can still look the verification up.
enum ResultMapper {
    static func map(_ response: VerificationResponseBody) -> VerificationResult {
        let receipt = VerificationReceipt(verificationId: response.verificationId, decisionToken: response.decisionToken)
        let reasons = response.reasons.map(VerificationReason.init(code:))
        let location = response.location.flatMap(reportedLocation)

        switch response.decision {
        case "VERIFIED":
            guard let location else { return internalError(receipt) }
            return .verified(VerifiedLocation(
                latitude: location.latitude,
                longitude: location.longitude,
                horizontalAccuracy: location.horizontalAccuracy,
                timestamp: location.timestamp,
                receipt: receipt
            ))
        case "SUSPICIOUS":
            return .suspicious(SuspiciousVerification(reasons: reasons, location: location, receipt: receipt))
        case "REJECTED":
            let primary = reasons.first ?? .internalError
            return .rejected(RejectedVerification(reason: primary, reasons: reasons.isEmpty ? [primary] : reasons, receipt: receipt))
        case "UNABLE_TO_VERIFY":
            let primary = reasons.first ?? .internalError
            return .unableToVerify(UnableToVerify(reason: primary, reasons: reasons.isEmpty ? [primary] : reasons, receipt: receipt))
        default:
            return internalError(receipt)
        }
    }

    private static func internalError(_ receipt: VerificationReceipt) -> VerificationResult {
        .unableToVerify(UnableToVerify(reason: .internalError, reasons: [.internalError], receipt: receipt))
    }

    private static func reportedLocation(_ wire: VerificationResponseBody.Location) -> ReportedLocation? {
        guard wire.latitude.isFinite, wire.longitude.isFinite, wire.horizontalAccuracyM.isFinite,
              wire.timestampMs.isFinite
        else { return nil }
        return ReportedLocation(
            latitude: wire.latitude,
            longitude: wire.longitude,
            horizontalAccuracy: wire.horizontalAccuracyM,
            timestamp: Date(timeIntervalSince1970: wire.timestampMs / 1000)
        )
    }
}
