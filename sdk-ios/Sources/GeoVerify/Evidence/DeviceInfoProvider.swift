import Foundation

struct AppInfo: Sendable, Equatable {
    var appId: String
    var appVersion: String?
}

struct DeviceInfo: Sendable, Equatable {
    var osName: String
    var osVersion: String
    var model: String?
}

/// App and device descriptors for the challenge request and the evidence document.
/// No hardware identifiers are collected.
protocol DeviceInfoProviding: Sendable {
    /// `nil` when the bundle has no identifier (the app cannot be registered → CONFIGURATION_INVALID).
    func appInfo() -> AppInfo?
    func deviceInfo() -> DeviceInfo
    func utcOffsetMinutes(at date: Date) -> Int?
}

struct SystemDeviceInfoProvider: DeviceInfoProviding {
    func appInfo() -> AppInfo? {
        let bundle = Bundle.main
        guard let identifier = bundle.bundleIdentifier, !identifier.isEmpty else { return nil }
        let short = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        let build = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        let version: String?
        switch (short, build) {
        case let (short?, build?): version = "\(short) (\(build))"
        case let (short?, nil): version = short
        case let (nil, build?): version = build
        case (nil, nil): version = nil
        }
        return AppInfo(appId: String(identifier.prefix(255)), appVersion: version.map { String($0.prefix(64)) })
    }

    func deviceInfo() -> DeviceInfo {
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let version = os.patchVersion == 0
            ? "\(os.majorVersion).\(os.minorVersion)"
            : "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)"
        #if os(iOS)
        let osName = "iOS"
        #elseif os(macOS)
        let osName = "macOS"
        #else
        let osName = "unknown"
        #endif
        return DeviceInfo(osName: osName, osVersion: version, model: Self.modelIdentifier().map { String($0.prefix(64)) })
    }

    func utcOffsetMinutes(at date: Date) -> Int? {
        TimeZone.current.secondsFromGMT(for: date) / 60
    }

    /// Hardware model identifier such as `iPhone15,2` (not a unique device identifier).
    static func modelIdentifier() -> String? {
        #if targetEnvironment(simulator)
        if let simulated = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"], !simulated.isEmpty {
            return simulated
        }
        #endif
        var info = utsname()
        guard uname(&info) == 0 else { return nil }
        let machine = withUnsafeBytes(of: &info.machine) { buffer in
            String(decoding: buffer.prefix(while: { $0 != 0 }), as: UTF8.self)
        }
        return machine.isEmpty ? nil : machine
    }
}
