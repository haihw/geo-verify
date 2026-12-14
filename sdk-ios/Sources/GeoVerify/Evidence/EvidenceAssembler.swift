import Foundation

/// What the location collector returns before the document is assembled.
struct LocationCollection: Sendable, Equatable {
    var status: SectionStatus
    var reason: EvidenceReason?
    var permission: LocationPermission
    /// Accepted fixes in arrival order (oldest first). `ageMs` is not yet set.
    var fixes: [LocationFix]

    static func collected(_ fixes: [LocationFix], permission: LocationPermission) -> LocationCollection {
        LocationCollection(status: .collected, reason: nil, permission: permission, fixes: fixes)
    }

    static func unavailable(_ reason: EvidenceReason, permission: LocationPermission) -> LocationCollection {
        LocationCollection(status: .unavailable, reason: reason, permission: permission, fixes: [])
    }
}

enum EvidenceAssembler {
    static let maxAgeMagnitudeMs: Int64 = 86_400_000
    static let maxCollectionDurationMs: Int64 = 600_000

    static func makeDocument(
        challengeId: String,
        app: AppInfo,
        device: DeviceInfo,
        installId: String,
        utcOffsetMinutes: Int?,
        startedAt: Date,
        collectedAt: Date,
        location: LocationCollection,
        integrity: IntegrityEvidence,
        network: NetworkEvidence,
        motion: MotionEvidence,
        deviceCheck: DeviceCheckEvidence,
        radio: RadioEvidence
    ) -> EvidenceDocument {
        let collectedAtMs = collectedAt.epochMilliseconds
        let duration = max(0, collectedAtMs - startedAt.epochMilliseconds)
        return EvidenceDocument(
            challengeId: challengeId,
            app: AppDescriptor(appId: app.appId, appVersion: app.appVersion),
            device: DeviceDescriptor(
                installId: installId,
                osName: device.osName,
                osVersion: device.osVersion,
                model: device.model,
                utcOffsetMinutes: utcOffsetMinutes.map { min(max($0, -840), 840) }
            ),
            collectedAtMs: collectedAtMs,
            collectionDurationMs: min(duration, maxCollectionDurationMs),
            location: locationEvidence(location, collectedAtMs: collectedAtMs),
            integrity: integrity,
            network: network,
            motion: motion,
            deviceCheck: deviceCheck,
            radio: radio
        )
    }

    static func locationEvidence(_ collection: LocationCollection, collectedAtMs: Int64) -> LocationEvidence {
        let fixes = collection.fixes.prefix(20).map { fix -> LocationFix in
            var fix = fix
            let age = collectedAtMs - fix.timestampMs
            fix.ageMs = abs(age) <= maxAgeMagnitudeMs ? age : nil
            return fix
        }
        guard collection.status == .collected, !fixes.isEmpty else {
            let reason = collection.status == .collected ? .timeout : (collection.reason ?? .error)
            return LocationEvidence(
                status: collection.status == .notRequested ? .notRequested : .unavailable,
                reason: reason,
                permission: collection.permission,
                fixes: [],
                localAnomalies: []
            )
        }
        return LocationEvidence(
            status: .collected,
            reason: nil,
            permission: collection.permission,
            fixes: Array(fixes),
            localAnomalies: LocalAnomalyDetector.detect(fixes: Array(fixes), collectedAtMs: collectedAtMs)
        )
    }
}

enum EvidenceSerializer {
    /// Serialises the document once. These exact bytes are hashed (protocol §3) and sent base64url-encoded.
    static func serialize(_ document: EvidenceDocument) throws -> Data {
        try WireJSON.encoder().encode(document)
    }
}
