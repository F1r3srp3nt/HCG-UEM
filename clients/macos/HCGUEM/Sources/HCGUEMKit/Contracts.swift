// Codable mirrors of the HCG UEM v1 wire contracts used by the client.
// Source of truth: contracts/v1/contracts.go and internal/core (Go). JSON
// keys must match the Go `json:"…"` tags exactly.
import Foundation

public enum HCGUEMContract {
    public static let version = "0.1.0-dev"
    public static let proofContext = "hcg.uem.proof/1"
    public static let postureSchema = "hcg.uem.posture/1"
    public static let enrollBindingContext = "hcg.uem.enroll-binding/1"
    public static let rotateBindingContext = "hcg.uem.rotate-binding/1"
    public static let audience = "hcg.uem"
    public static let enrollmentCodePrefix = "hcgu1-"
}

/// HCG UEM operation names used by this client.
public enum UEMOperation {
    public static let enroll = "uem.enroll"
    public static let authenticate = "uem.device.authenticate"
    public static let status = "uem.device.status"
    public static let postureReport = "uem.posture.report"
    public static let credentialRotate = "uem.credential.rotate"
}

public struct Health: Codable, Equatable {
    public var service: String
    public var version: String
    public var environment: String
    public var proofContext: String?
    public var postureSchema: String?
}

public struct Reason: Codable, Equatable, Hashable {
    public var layer: String
    public var code: String
    public var message: String
}

public struct APIErrorBody: Codable {
    public struct Inner: Codable { public var code: String; public var message: String }
    public var error: Inner
    public var reasons: [Reason]?
}

public struct Challenge: Codable, Equatable {
    public var challengeId: String
    public var nonce: String
    public var deviceId: String?
    public var audience: String
    public var operation: String
    public var environment: String
    public var issuedAt: Date
    public var expiresAt: Date
    /// Hex SHA-256 of the requesting session's access token (the proof's session line).
    public var sessionBinding: String?
}

public struct ChallengeRequest: Codable {
    public var deviceId: String
    public var audience: String?
    public var operation: String
    public var environment: String?
}

public struct ProofSubmission: Codable, Equatable {
    public var challengeId: String
    public var credentialId: String
    public var bodySha256: String?
    public var signature: String
}

public struct Decision: Codable, Equatable {
    public var id: String
    public var allowed: Bool
    public var operation: String
    public var reasons: [Reason]?
    public var policyRevision: Int64
    public var contextId: String?
    public var expiresAt: Date?
    public var evaluatedAt: Date
}

public struct EnrollmentChallengeRequest: Codable {
    public var environment: String
    public var publicKey: String
}

public struct DeviceDescriptor: Codable, Equatable {
    public var displayName: String
    public var category: String
    public var platform: String
    public var manufacturer: String?
    public var model: String?
    public var hardwareRevision: String?
    public var os: String?
    public var osVersion: String?
    public var architecture: String?
    public var virtual: Bool?
    public var supportingMetadata: [String: String]?

    public init(displayName: String, category: String = "computer", platform: String = "macos", manufacturer: String? = "Apple",
                model: String? = nil, hardwareRevision: String? = nil, os: String? = "macOS", osVersion: String? = nil,
                architecture: String? = nil, virtual: Bool? = nil, supportingMetadata: [String: String]? = nil) {
        self.displayName = displayName; self.category = category; self.platform = platform; self.manufacturer = manufacturer
        self.model = model; self.hardwareRevision = hardwareRevision; self.os = os; self.osVersion = osVersion
        self.architecture = architecture; self.virtual = virtual; self.supportingMetadata = supportingMetadata
    }
}

public struct EnrollmentRequest: Codable {
    public var challengeId: String
    public var code: String?
    public var method: String
    public var environment: String
    public var publicKey: String
    public var claimedProtection: String
    public var attestationFormat: String?
    public var attestation: String?
    public var requestedClassification: String?
    public var organization: String?
    public var profile: DeviceDescriptor
    public var signature: String
}

public struct EnrollmentResult: Codable, Equatable {
    public var requestId: String
    public var deviceId: String
    public var credentialId: String
    public var state: String
    public var approvalId: String?
    public var fingerprint: String
}

public struct Collector: Codable, Equatable {
    public var product: String
    public var version: String
    public var platform: String
}

public struct Observation: Codable, Equatable, Hashable {
    public var key: String
    public var value: String?
    public var status: String // pass | warning | fail | info | unknown
    /// Assigned by the server (device reports are always self_reported). Never sent.
    public var source: String?
    public var observer: String?
    public var observedAt: Date
    public var detail: String?

    public init(key: String, value: String? = nil, status: String, observedAt: Date, detail: String? = nil) {
        self.key = key; self.value = value; self.status = status; self.observedAt = observedAt; self.detail = detail
    }
}

public struct PostureReport: Codable, Equatable {
    public var schema: String
    public var deviceId: String
    public var collectedAt: Date
    public var collector: Collector
    public var observations: [Observation]
}

public struct Credential: Codable, Equatable {
    public var id: String
    public var algorithm: String
    public var publicKey: String
    public var fingerprint: String
    public var claimedProtection: String
    public var assurance: String
    public var attestation: String
    public var attestationRef: String?
    public var status: String
    public var createdAt: Date
    public var expiresAt: Date
    public var lastUsedAt: Date?
    public var replacedBy: String?
    public var endedAt: Date?
    public var endedReason: String?
}

public struct Actor: Codable, Equatable {
    public var kind: String
    public var id: String
    public var display: String?
}

public struct Evidence: Codable, Equatable {
    public var decisionId: String?
    public var approvalId: String?
    public var contextId: String?
    public var challengeId: String?
    public var policyRevision: Int64?
    public var note: String?
}

public struct Transition: Codable, Equatable {
    public var from: String
    public var to: String
    public var actor: Actor
    public var reason: String
    public var at: Date
    public var evidence: Evidence?
}

public struct DeviceSummary: Codable, Equatable {
    public var deviceId: String
    public var displayName: String
    public var classification: String
    public var category: String
    public var platform: String?
    public var owner: String?
    public var organization: String?
    public var groups: [String]?
    public var state: String
    public var connectivity: String
    public var compliance: String
    public var keyAssurance: String?
    public var lastSeenAt: Date?
    public var virtual: Bool
    public var jailbroken: Bool
}

public struct DeviceStatus: Codable, Equatable {
    public var summary: DeviceSummary
    public var credentials: [Credential]
    public var history: [Transition]?
    public var posture: [Observation]?
    public var classificationUnmet: [Reason]?
}

public struct RotateRequest: Codable {
    public var proof: ProofSubmission
    public var newPublicKey: String
    public var claimedProtection: String
    public var newKeySignature: String
}

// MARK: - JSON coding

public enum UEMJSON {
    /// Go emits RFC 3339 with 0–9 fractional digits; Foundation's ISO8601
    /// formatter accepts only millisecond precision reliably, so the
    /// fraction is normalised to 3 digits before parsing.
    public static func parseDate(_ s: String) -> Date? {
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        if let d = plain.date(from: s) { return d }
        let frac = ISO8601DateFormatter()
        frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = frac.date(from: s) { return d }
        // Normalise "…:SS.fffffffff<zone>" to milliseconds.
        guard let dot = s.firstIndex(of: ".") else { return nil }
        var end = s.index(after: dot)
        while end < s.endIndex, s[end].isNumber { end = s.index(after: end) }
        let digits = String(s[s.index(after: dot)..<end])
        let ms = String((digits + "000").prefix(3))
        let normalised = String(s[..<dot]) + "." + ms + String(s[end...])
        return frac.date(from: normalised)
    }

    public static func decoder() -> JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { dec in
            let c = try dec.singleValueContainer()
            let s = try c.decode(String.self)
            guard let date = parseDate(s) else {
                throw DecodingError.dataCorruptedError(in: c, debugDescription: "invalid RFC 3339 date: \(s)")
            }
            return date
        }
        return d
    }

    public static func encoder() -> JSONEncoder {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return e
    }
}
