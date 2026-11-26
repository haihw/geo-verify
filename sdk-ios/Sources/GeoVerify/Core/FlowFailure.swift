import Foundation

/// An expected failure that ends a verification with an SDK-local `unableToVerify` result.
struct FlowFailure: Error, Sendable, Equatable {
    let reason: VerificationReason

    init(_ reason: VerificationReason) {
        self.reason = reason
    }
}
