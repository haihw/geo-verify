import Foundation

/// Constants identifying this SDK on the wire (protocol §4, §6, §10).
enum SDKInfo {
    static let name = "geoverify-ios"
    static let version = "0.1.0"
    static let platform = "ios"
    /// Evidence schema. 1.1 adds the optional `device_check` section and 1.2 the optional `radio` section; the
    /// backend accepts every 1.x (protocol §11).
    static let schemaVersion = "1.2"

    /// `X-GeoVerify-SDK` header value.
    static let sdkHeader = "ios/\(version)"
    /// `User-Agent` header value.
    static let userAgent = "GeoVerify-iOS/\(version)"
}
