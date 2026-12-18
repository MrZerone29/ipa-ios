import Foundation
import IPAFetcherCore
import Security

/// Keychain storage for FairPlay credentials and App Store sessions.
///
/// Credentials are per-Apple-account secrets: they never go to the repo, a
/// log, or an iCloud backup (`...ThisDeviceOnly` accessibility).
public enum CredentialStore {
    static let service = "ipafetcher.credential"
    static let sessionService = "ipafetcher.session"

    public enum Error: Swift.Error, LocalizedError {
        case keychain(OSStatus)
        case badLength(Int)

        public var errorDescription: String? {
            switch self {
            case .keychain(let status): return "Keychain error \(status)"
            case .badLength(let n): return "Credential must be 16 bytes (got \(n))"
            }
        }
    }

    public static func save(_ data: Data, account: String) throws {
        guard data.count == 16 else { throw Error.badLength(data.count) }
        try save(data, account: account, service: service)
    }

    public static func load(account: String) -> Data? {
        load(account: account, service: service)
    }

    public static func delete(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }

    public static func accounts() -> [String] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let items = result as? [[String: Any]] else { return [] }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }.sorted()
    }

    // MARK: - App Store sessions

    public static func saveSession(_ session: StoreClient.Session) throws {
        try save(JSONEncoder().encode(session), account: session.email, service: sessionService)
    }

    public static func loadSession(email: String) -> StoreClient.Session? {
        guard let data = load(account: email, service: sessionService) else { return nil }
        return try? JSONDecoder().decode(StoreClient.Session.self, from: data)
    }

    public static func deleteSession(email: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: sessionService,
            kSecAttrAccount as String: email,
        ]
        SecItemDelete(query as CFDictionary)
    }

    /// Stable device GUID for App Store requests (iOS cannot read the MAC
    /// address ipatool uses). Generated once and kept on this device.
    public static func loadGUID() -> String? {
        load(account: "guid", service: sessionService).flatMap { String(data: $0, encoding: .utf8) }
    }

    public static func saveGUID(_ guid: String) {
        try? save(Data(guid.utf8), account: "guid", service: sessionService)
    }

    public static func firstSession() -> StoreClient.Session? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: sessionService,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let items = result as? [[String: Any]] else { return nil }
        let emails = items.compactMap { $0[kSecAttrAccount as String] as? String }
            .filter { $0 != "guid" }
            .sorted()
        return emails.first.flatMap(loadSession(email:))
    }

    // MARK: - Generic item

    static func save(_ data: Data, account: String, service: String) throws {
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw Error.keychain(status) }
    }

    static func load(account: String, service: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess else { return nil }
        return out as? Data
    }
}
