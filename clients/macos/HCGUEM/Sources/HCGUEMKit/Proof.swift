// The hcg.uem.proof/1 canonical form and bindings. Must stay byte-for-byte
// identical to internal/devcrypto (Canonical) and internal/core
// (EnrollmentBinding, RotationBinding) in the Go service; the shared test
// vector testdata/vectors/proof-v1.json guards this.
import CryptoKit
import Foundation

public enum Hex {
    public static func encode(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}

public enum SHA {
    public static func hex(_ data: Data) -> String { Hex.encode(Data(SHA256.hash(data: data))) }
    public static func hex(_ string: String) -> String { hex(Data(string.utf8)) }
    /// SHA-256 of zero bytes.
    public static let emptyBody = hex(Data())
}

public extension Data {
    /// base64url without padding (RFC 4648 §5).
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    init?(base64URLEncoded s: String) {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b.append("=") }
        guard let d = Data(base64Encoded: b) else { return nil }
        self = d
    }
}

/// Everything a device proof binds together.
public struct ProofInput: Codable, Equatable {
    public var challengeId: String
    public var nonce: String
    public var deviceId: String
    public var credentialId: String
    public var audience: String
    public var operation: String
    public var environment: String
    public var accessToken: String
    public var sessionHash: String?
    public var bodySha256: String

    public init(challengeId: String, nonce: String, deviceId: String, credentialId: String, audience: String, operation: String,
                environment: String, accessToken: String = "", sessionHash: String? = nil, bodySha256: String = "") {
        self.challengeId = challengeId; self.nonce = nonce; self.deviceId = deviceId; self.credentialId = credentialId
        self.audience = audience; self.operation = operation; self.environment = environment
        self.accessToken = accessToken; self.sessionHash = sessionHash; self.bodySha256 = bodySha256
    }

    // The Go vector encodes absent strings as "" and omits sessionHash.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        challengeId = try c.decodeIfPresent(String.self, forKey: .challengeId) ?? ""
        nonce = try c.decodeIfPresent(String.self, forKey: .nonce) ?? ""
        deviceId = try c.decodeIfPresent(String.self, forKey: .deviceId) ?? ""
        credentialId = try c.decodeIfPresent(String.self, forKey: .credentialId) ?? ""
        audience = try c.decodeIfPresent(String.self, forKey: .audience) ?? ""
        operation = try c.decodeIfPresent(String.self, forKey: .operation) ?? ""
        environment = try c.decodeIfPresent(String.self, forKey: .environment) ?? ""
        accessToken = try c.decodeIfPresent(String.self, forKey: .accessToken) ?? ""
        sessionHash = try c.decodeIfPresent(String.self, forKey: .sessionHash)
        bodySha256 = try c.decodeIfPresent(String.self, forKey: .bodySha256) ?? ""
    }
}

public enum Proof {
    /// The exact string that is signed: ten lines joined by "\n", no trailing newline.
    public static func canonical(_ p: ProofInput) -> String {
        let session: String
        if let s = p.sessionHash, !s.isEmpty {
            session = s.lowercased()
        } else {
            session = SHA.hex(p.accessToken)
        }
        let body = p.bodySha256.isEmpty ? SHA.emptyBody : p.bodySha256.lowercased()
        return [HCGUEMContract.proofContext, p.challengeId, p.nonce, p.deviceId, p.credentialId, p.audience,
                p.operation, p.environment, session, body].joined(separator: "\n")
    }

    /// The enrollment binding (core.EnrollmentBinding); its SHA-256 is the proof body hash.
    public static func enrollmentBinding(method: String, code: String, requestedClassification: String, organization: String,
                                         category: String, platform: String, claimedProtection: String) -> String {
        [HCGUEMContract.enrollBindingContext, method, SHA.hex(code), requestedClassification, organization,
         category, platform, claimedProtection].joined(separator: "\n")
    }

    /// The rotation binding (core.RotationBinding); its SHA-256 is the body hash of both rotation proofs.
    public static func rotationBinding(newPublicKey: String, claimedProtection: String) -> String {
        HCGUEMContract.rotateBindingContext + "\n" + newPublicKey + "\n" + claimedProtection
    }

    /// Lowercase hex SHA-256 of the DER SubjectPublicKeyInfo (the HCG Server rule).
    public static func fingerprint(spkiDER: Data) -> String { SHA.hex(spkiDER) }

    /// Fingerprint of a base64 (standard) DER SPKI.
    public static func fingerprint(publicKeyBase64: String) -> String? {
        guard let der = Data(base64Encoded: publicKeyBase64) else { return nil }
        return fingerprint(spkiDER: der)
    }

    /// Display form: 16 groups of 4 hex characters.
    public static func grouped(_ fingerprint: String) -> String {
        var groups: [String] = []
        var i = fingerprint.startIndex
        while i < fingerprint.endIndex {
            let j = fingerprint.index(i, offsetBy: 4, limitedBy: fingerprint.endIndex) ?? fingerprint.endIndex
            groups.append(String(fingerprint[i..<j]))
            i = j
        }
        return groups.joined(separator: " ")
    }
}
