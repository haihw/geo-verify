import Foundation

/// Everything a verification needs, injected so the orchestrator is testable without hardware or network.
struct VerificationDependencies: Sendable {
    var transport: any HTTPTransport
    var location: any LocationCollecting
    var integrity: any IntegrityCollecting
    var network: any NetworkCollecting
    var motion: any MotionCollecting
    /// DeviceCheck device token (`device_check` section), collected only when the challenge policy asks for it.
    var deviceCheck: DeviceCheckCollector
    /// Nearby Wi-Fi access points (`radio` section), collected only when the challenge policy asks for it.
    var radio: RadioCollector
    var attestation: any AttestationProviding
    var device: any DeviceInfoProviding
    var clock: GeoClock
    var installId: String
}

/// Builds dependencies for a validated configuration. Called from `GeoVerify.initialize`.
struct DependencyFactory: Sendable {
    var make: @Sendable (ResolvedConfiguration) -> VerificationDependencies

    static let live = DependencyFactory { configuration in
        let clock = GeoClock.system
        return VerificationDependencies(
            transport: URLSessionTransport(),
            location: StreamingLocationCollector(
                authority: CoreLocationAuthority(),
                source: CoreLocationUpdateSource(),
                clock: clock
            ),
            integrity: IntegrityCollector.live,
            network: LiveNetworkCollector(),
            motion: SensorMotionCollector.live(clock: clock),
            deviceCheck: DeviceCheckCollector(provider: DeviceCheckDeviceTokenProvider()),
            radio: RadioCollector(provider: HotspotNetworkProvider()),
            attestation: AppAttestProvider(
                service: DeviceCheckAppAttestService(),
                keyStore: KeychainAttestationKeyStore(scope: configuration.storageScope)
            ),
            device: SystemDeviceInfoProvider(),
            clock: clock,
            installId: InstallIdentity.loadOrCreate(FileInstallIdStorage())
        )
    }
}
