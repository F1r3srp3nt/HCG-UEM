// Device keys. The private key never leaves the Mac: a Secure Enclave key is
// generated inside the Secure Enclave and is non-exportable; only an
// encrypted handle (dataRepresentation, usable solely by this Secure
// Enclave) is stored in the Keychain. A software key is reported honestly
// as "software" and is never described as hardware-backed.
import CryptoKit
import Foundation
import Security

public enum KeyProtection: String, Codable {
    case hardware
    case software
}

public protocol DeviceSigner {
    /// Base64 (standard) DER SubjectPublicKeyInfo of the P-256 public key.
    var publicKeySPKIBase64: String { get }
    /// What the client honestly claims about where the key lives.
    var protection: KeyProtection { get }
    /// "secure-enclave" or "software".
    var keyKind: String { get }
    /// base64url (no padding) DER ECDSA P-256/SHA-256 signature over canonical.
    func sign(_ canonical: String) throws -> String
}

public extension DeviceSigner {
    var fingerprint: String {
        Proof.fingerprint(publicKeyBase64: publicKeySPKIBase64) ?? ""
    }
}

public struct SecureEnclaveSigner: DeviceSigner {
    public let key: SecureEnclave.P256.Signing.PrivateKey
    public var protection: KeyProtection { .hardware }
    public var keyKind: String { "secure-enclave" }

    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    /// Generates a new non-exportable key in the Secure Enclave.
    public static func generate(requireUserPresence: Bool = false) throws -> SecureEnclaveSigner {
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if requireUserPresence { flags.insert(.userPresence) }
        var error: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: ac)
        return SecureEnclaveSigner(key: key)
    }

    /// Restores from the encrypted handle stored in the Keychain.
    public static func restore(_ handle: Data) throws -> SecureEnclaveSigner {
        SecureEnclaveSigner(key: try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle))
    }

    public var handle: Data { key.dataRepresentation }
    public var publicKeySPKIBase64: String { key.publicKey.derRepresentation.base64EncodedString() }

    public func sign(_ canonical: String) throws -> String {
        try key.signature(for: Data(canonical.utf8)).derRepresentation.base64URLEncodedString()
    }
}

public struct SoftwareSigner: DeviceSigner {
    public let key: P256.Signing.PrivateKey
    public var protection: KeyProtection { .software }
    public var keyKind: String { "software" }

    public init(key: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) { self.key = key }

    public static func restore(_ raw: Data) throws -> SoftwareSigner {
        SoftwareSigner(key: try P256.Signing.PrivateKey(rawRepresentation: raw))
    }

    public var rawRepresentation: Data { key.rawRepresentation }
    public var publicKeySPKIBase64: String { key.publicKey.derRepresentation.base64EncodedString() }

    public func sign(_ canonical: String) throws -> String {
        try key.signature(for: Data(canonical.utf8)).derRepresentation.base64URLEncodedString()
    }
}

/// Verifies a proof signature (tests and diagnostics).
public enum SignatureVerifier {
    public static func verify(publicKeySPKIBase64: String, canonical: String, signature: String) -> Bool {
        guard let der = Data(base64Encoded: publicKeySPKIBase64),
              let pub = try? P256.Signing.PublicKey(derRepresentation: der),
              let sigData = Data(base64URLEncoded: signature),
              let sig = try? P256.Signing.ECDSASignature(derRepresentation: sigData)
        else { return false }
        return pub.isValidSignature(sig, for: Data(canonical.utf8))
    }
}

/// Creates, stores and loads the device key.
public final class DeviceKeyStore {
    public static let seAccount = "device.key.se"
    public static let swAccount = "device.key.sw"
    public static let pendingSEAccount = "device.key.se.pending"
    public static let pendingSWAccount = "device.key.sw.pending"

    private let keychain: KeychainStore

    public init(keychain: KeychainStore) { self.keychain = keychain }

    /// Why the last key fell back to software, if it did.
    public private(set) var fallbackReason: String?

    /// Returns the existing key, or nil.
    public func load() throws -> DeviceSigner? {
        if let h = try keychain.load(account: Self.seAccount) { return try SecureEnclaveSigner.restore(h) }
        if let r = try keychain.load(account: Self.swAccount) { return try SoftwareSigner.restore(r) }
        return nil
    }

    /// Generates a key, preferring the Secure Enclave. pending=true stores it
    /// under a pending account (used during rotation until the server accepts it).
    public func generate(pending: Bool = false, requireUserPresence: Bool = false) throws -> DeviceSigner {
        fallbackReason = nil
        if SecureEnclaveSigner.isAvailable {
            do {
                let s = try SecureEnclaveSigner.generate(requireUserPresence: requireUserPresence)
                try keychain.save(s.handle, account: pending ? Self.pendingSEAccount : Self.seAccount)
                return s
            } catch {
                fallbackReason = "Secure Enclave key creation failed (\(error.localizedDescription)); using a software key."
            }
        } else {
            fallbackReason = "This Mac has no Secure Enclave; using a software key."
        }
        let s = SoftwareSigner()
        try keychain.save(s.rawRepresentation, account: pending ? Self.pendingSWAccount : Self.swAccount)
        return s
    }

    /// Promotes the pending key after a successful rotation and deletes the old one.
    public func promotePending() throws {
        if let h = try keychain.load(account: Self.pendingSEAccount) {
            try keychain.delete(account: Self.swAccount)
            try keychain.save(h, account: Self.seAccount)
            try keychain.delete(account: Self.pendingSEAccount)
        } else if let r = try keychain.load(account: Self.pendingSWAccount) {
            try keychain.delete(account: Self.seAccount)
            try keychain.save(r, account: Self.swAccount)
            try keychain.delete(account: Self.pendingSWAccount)
        }
    }

    public func discardPending() {
        try? keychain.delete(account: Self.pendingSEAccount)
        try? keychain.delete(account: Self.pendingSWAccount)
    }

    /// Removes the local key (e.g. after revocation). It can never be re-enrolled anyway.
    public func deleteAll() {
        for a in [Self.seAccount, Self.swAccount, Self.pendingSEAccount, Self.pendingSWAccount] {
            try? keychain.delete(account: a)
        }
    }
}
