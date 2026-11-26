import Foundation
import Security

/// Stores the registered App Attest key id in the Keychain.
///
/// - `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`: never migrates to another device through
///   backups (an App Attest key is bound to this device's Secure Enclave anyway).
/// - Scoped by backend base URL, because a key registered with one backend is unknown to another.
struct KeychainAttestationKeyStore: AttestationKeyStore {
    static let service = "com.geoverify.sdk.app-attest-key"
    let scope: String

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: scope,
        ]
    }

    func load() -> String? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let keyId = String(data: data, encoding: .utf8),
              !keyId.isEmpty
        else { return nil }
        return keyId
    }

    @discardableResult
    func save(_ keyId: String) -> Bool {
        delete()
        var attributes = baseQuery
        attributes[kSecValueData as String] = Data(keyId.utf8)
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess
    }

    func delete() {
        SecItemDelete(baseQuery as CFDictionary)
    }
}
