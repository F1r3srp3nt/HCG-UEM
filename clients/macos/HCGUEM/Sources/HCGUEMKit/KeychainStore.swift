// Minimal Keychain wrapper. Items are generic passwords, this-device-only,
// never synchronised. The data-protection keychain is used when the build is
// entitled for it; unsigned development builds fall back to the login
// keychain (where kSecAttrAccessible is not enforced) — see README.
import Foundation
import Security

public enum KeychainError: Error, LocalizedError {
    case status(OSStatus)
    case encoding

    public var errorDescription: String? {
        switch self {
        case .status(let s):
            let msg = SecCopyErrorMessageString(s, nil) as String? ?? "unknown"
            return "Keychain error \(s): \(msg)"
        case .encoding:
            return "Keychain item could not be encoded"
        }
    }
}

public final class KeychainStore {
    public static let defaultService = "com.hakmicapitalgroup.hcguem.client"
    public let service: String
    private var useDataProtection = true

    public init(service: String = KeychainStore.defaultService) {
        self.service = service
    }

    private func base(_ account: String) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        if useDataProtection {
            q[kSecUseDataProtectionKeychain as String] = true
        }
        return q
    }

    public func save(_ data: Data, account: String) throws {
        try perform {
            SecItemDelete(self.base(account) as CFDictionary)
            var q = self.base(account)
            q[kSecValueData as String] = data
            q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            return SecItemAdd(q as CFDictionary, nil)
        }
    }

    public func load(account: String) throws -> Data? {
        var out: CFTypeRef?
        let status = try perform { () -> OSStatus in
            var q = self.base(account)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            return SecItemCopyMatching(q as CFDictionary, &out)
        }
        if status == errSecItemNotFound { return nil }
        return out as? Data
    }

    public func delete(account: String) throws {
        _ = try perform { SecItemDelete(self.base(account) as CFDictionary) }
    }

    /// Runs op; on a missing-entitlement error switches to the login keychain once.
    @discardableResult
    private func perform(_ op: () -> OSStatus) throws -> OSStatus {
        var status = op()
        if status == errSecMissingEntitlement && useDataProtection {
            useDataProtection = false
            status = op()
        }
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError.status(status) }
        return status
    }

    // MARK: - Typed records

    public func saveCodable<T: Encodable>(_ value: T, account: String) throws {
        guard let d = try? UEMJSON.encoder().encode(value) else { throw KeychainError.encoding }
        try save(d, account: account)
    }

    public func loadCodable<T: Decodable>(_ type: T.Type, account: String) throws -> T? {
        guard let d = try load(account: account) else { return nil }
        return try UEMJSON.decoder().decode(T.self, from: d)
    }
}

/// The locally stored device identity. Contains no secret: the private key
/// is stored separately (and for Secure Enclave keys is only an encrypted
/// handle usable by this Mac's Secure Enclave).
public struct DeviceIdentityRecord: Codable, Equatable {
    public var deviceId: String
    public var credentialId: String
    public var fingerprint: String
    public var keyKind: String // "secure-enclave" | "software"
    public var environment: String
    public var serverURL: String
    public var enrolledAt: Date

    public static let account = "device.identity"

    public init(deviceId: String, credentialId: String, fingerprint: String, keyKind: String, environment: String,
                serverURL: String, enrolledAt: Date) {
        self.deviceId = deviceId; self.credentialId = credentialId; self.fingerprint = fingerprint; self.keyKind = keyKind
        self.environment = environment; self.serverURL = serverURL; self.enrolledAt = enrolledAt
    }
}

/// HCG Connect tokens (Keychain only).
public struct StoredTokens: Codable, Equatable {
    public var accessToken: String
    public var refreshToken: String?
    public var expiresAt: Date?
    public var development: Bool

    public static let account = "hcg-connect.tokens"

    public init(accessToken: String, refreshToken: String?, expiresAt: Date?, development: Bool) {
        self.accessToken = accessToken; self.refreshToken = refreshToken; self.expiresAt = expiresAt; self.development = development
    }
}
