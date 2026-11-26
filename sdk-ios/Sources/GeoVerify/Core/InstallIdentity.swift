import Foundation

/// Storage for the install identifier.
protocol InstallIdStorage: Sendable {
    func read() -> String?
    func write(_ installId: String)
}

/// `Application Support/com.geoverify.sdk/install_id`, excluded from iCloud/iTunes backup (protocol §4:
/// no-backup storage). A restore onto another device or a reinstall therefore gets a new install ID, as do the
/// App Attest keys (which never leave the device), so two devices never share one install's history.
struct FileInstallIdStorage: InstallIdStorage {
    let directory: URL

    init(directory: URL? = nil) {
        self.directory = directory ?? FileManager.default
            .urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("com.geoverify.sdk", isDirectory: true)
    }

    private var file: URL { directory.appendingPathComponent("install_id", isDirectory: false) }

    func read() -> String? {
        guard let data = try? Data(contentsOf: file) else { return nil }
        return String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func write(_ installId: String) {
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            var excluded = URLResourceValues()
            excluded.isExcludedFromBackup = true
            var directory = self.directory
            try directory.setResourceValues(excluded)
            #if os(iOS)
            let options: Data.WritingOptions = [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
            #else
            let options: Data.WritingOptions = [.atomic]
            #endif
            try Data(installId.utf8).write(to: file, options: options)
        } catch {
            // Not fatal: this verification still uses the generated ID; a new one is made next launch.
        }
    }
}

/// A random UUID generated once per install (protocol §4 `install_id`). Not a hardware identifier.
enum InstallIdentity {
    static func loadOrCreate(_ storage: any InstallIdStorage) -> String {
        if let stored = storage.read(), let uuid = UUID(uuidString: stored) {
            return uuid.uuidString.lowercased()
        }
        let created = UUID().uuidString.lowercased()
        storage.write(created)
        return created
    }
}
