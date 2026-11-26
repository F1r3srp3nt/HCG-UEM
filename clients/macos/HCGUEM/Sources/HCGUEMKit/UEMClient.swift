// Async HCG UEM API client. Every request that changes or reveals device
// state is bound to a fresh, single-use, server-issued challenge signed by
// the device key; the client never sends or stores a private key.
import Foundation

public struct UEMAPIError: Error, LocalizedError, Equatable {
    public var status: Int
    public var code: String
    public var message: String
    public var reasons: [Reason]

    public var errorDescription: String? {
        var s = "\(code) (HTTP \(status)): \(message)"
        for r in reasons { s += "\n• \(r.layer)/\(r.code): \(r.message)" }
        return s
    }
}

public struct EnrollOptions {
    public var environment: String
    public var code: String?
    public var method: String
    public var requestedClassification: String?
    public var organization: String?
    public var profile: DeviceDescriptor

    public init(environment: String, code: String? = nil, method: String? = nil, requestedClassification: String? = nil,
                organization: String? = nil, profile: DeviceDescriptor) {
        self.environment = environment
        let trimmed = code?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.code = (trimmed?.isEmpty ?? true) ? nil : trimmed
        self.method = method ?? (self.code == nil ? "native_client" : "one_time_code")
        self.requestedClassification = requestedClassification
        self.organization = organization
        self.profile = profile
    }
}

/// An enrolled device identity usable for proofs.
public struct DeviceIdentity {
    public var deviceId: String
    public var credentialId: String
    public var signer: DeviceSigner

    public init(deviceId: String, credentialId: String, signer: DeviceSigner) {
        self.deviceId = deviceId; self.credentialId = credentialId; self.signer = signer
    }

    /// Signs a server challenge. The session line uses the challenge's
    /// sessionBinding when present (it is the hash of the requesting session).
    public func sign(_ ch: Challenge, accessToken: String, bodySha256: String = "") throws -> ProofSubmission {
        let canonical = Proof.canonical(ProofInput(challengeId: ch.challengeId, nonce: ch.nonce, deviceId: deviceId,
                                                   credentialId: credentialId, audience: ch.audience, operation: ch.operation,
                                                   environment: ch.environment, accessToken: accessToken,
                                                   sessionHash: ch.sessionBinding, bodySha256: bodySha256))
        return ProofSubmission(challengeId: ch.challengeId, credentialId: credentialId,
                               bodySha256: bodySha256.isEmpty ? nil : bodySha256, signature: try signer.sign(canonical))
    }
}

public final class UEMClient {
    public var baseURL: URL
    public var accessToken: String
    private let session: URLSession
    public private(set) var lastLatency: TimeInterval?

    public init(baseURL: URL, accessToken: String = "", session: URLSession = .shared) {
        self.baseURL = baseURL
        self.accessToken = accessToken
        self.session = session
    }

    // MARK: transport

    private func request(_ method: String, _ path: String, body: Data? = nil, context: String? = nil) async throws -> (Data, Int) {
        var req = URLRequest(url: baseURL.appendingPathComponent(path.hasPrefix("/") ? String(path.dropFirst()) : path))
        req.httpMethod = method
        req.timeoutInterval = 20
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if !accessToken.isEmpty { req.setValue("Bearer " + accessToken, forHTTPHeaderField: "Authorization") }
        if let context { req.setValue(context, forHTTPHeaderField: "HCG-UEM-Context") }
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let start = Date()
        let (data, resp) = try await session.data(for: req)
        lastLatency = Date().timeIntervalSince(start)
        return (data, (resp as? HTTPURLResponse)?.statusCode ?? 0)
    }

    private func call<T: Decodable>(_ method: String, _ path: String, json: Data? = nil, context: String? = nil,
                                    as type: T.Type, decisionOn403: Bool = false) async throws -> T {
        let (data, status) = try await request(method, path, body: json, context: context)
        let dec = UEMJSON.decoder()
        if (200..<300).contains(status) || (decisionOn403 && status == 403) {
            if let v = try? dec.decode(T.self, from: data) { return v }
            if (200..<300).contains(status) { return try dec.decode(T.self, from: data) }
        }
        if let e = try? dec.decode(APIErrorBody.self, from: data) {
            throw UEMAPIError(status: status, code: e.error.code, message: e.error.message, reasons: e.reasons ?? [])
        }
        throw UEMAPIError(status: status, code: "http_\(status)", message: String(data: data.prefix(300), encoding: .utf8) ?? "", reasons: [])
    }

    private func encode<T: Encodable>(_ v: T) throws -> Data { try UEMJSON.encoder().encode(v) }

    // MARK: public endpoints

    public func health() async throws -> Health { try await call("GET", "/v1/health", as: Health.self) }

    public func platformsJSON() async throws -> Data {
        let (d, s) = try await request("GET", "/v1/capabilities/platforms")
        guard s == 200 else { throw UEMAPIError(status: s, code: "http_\(s)", message: "platforms unavailable", reasons: []) }
        return d
    }

    public func myDevices() async throws -> [DeviceSummary] {
        struct R: Decodable { var devices: [DeviceSummary] }
        return try await call("GET", "/v1/me/devices", as: R.self).devices
    }

    // MARK: enrollment

    public func enrollmentChallenge(environment: String, publicKey: String) async throws -> Challenge {
        try await call("POST", "/v1/enrollment/challenges",
                       json: encode(EnrollmentChallengeRequest(environment: environment, publicKey: publicKey)), as: Challenge.self)
    }

    /// Challenge → proof of possession → enrollment request. The requested
    /// classification is only a request; the server (or the code) decides.
    public func enroll(signer: DeviceSigner, options o: EnrollOptions) async throws -> EnrollmentResult {
        let ch = try await enrollmentChallenge(environment: o.environment, publicKey: signer.publicKeySPKIBase64)
        let binding = Proof.enrollmentBinding(method: o.method, code: o.code ?? "", requestedClassification: o.requestedClassification ?? "",
                                              organization: o.organization ?? "", category: o.profile.category,
                                              platform: o.profile.platform, claimedProtection: signer.protection.rawValue)
        let canonical = Proof.canonical(ProofInput(challengeId: ch.challengeId, nonce: ch.nonce, deviceId: "",
                                                   credentialId: signer.fingerprint, audience: HCGUEMContract.audience,
                                                   operation: UEMOperation.enroll, environment: o.environment,
                                                   accessToken: accessToken, bodySha256: SHA.hex(binding)))
        let req = EnrollmentRequest(challengeId: ch.challengeId, code: o.code, method: o.method, environment: o.environment,
                                    publicKey: signer.publicKeySPKIBase64, claimedProtection: signer.protection.rawValue,
                                    attestationFormat: nil, attestation: nil, requestedClassification: o.requestedClassification,
                                    organization: o.organization, profile: o.profile, signature: try signer.sign(canonical))
        return try await call("POST", "/v1/enrollment/requests", json: encode(req), as: EnrollmentResult.self)
    }

    // MARK: device authentication

    public func requestChallenge(deviceId: String, operation: String, audience: String? = nil) async throws -> Challenge {
        try await call("POST", "/v1/device-auth/challenges",
                       json: encode(ChallengeRequest(deviceId: deviceId, audience: audience, operation: operation, environment: nil)),
                       as: Challenge.self)
    }

    /// Reads a pending challenge requested by another session of the same person.
    public func getChallenge(_ id: String) async throws -> Challenge {
        let allowed = Set("abcdefghijklmnopqrstuvwxyz234567_")
        guard id.hasPrefix("chl_"), id.count <= 40, id.allSatisfy({ allowed.contains($0) }) else {
            throw UEMAPIError(status: 0, code: "invalid_challenge_id", message: "not an HCG UEM challenge ID", reasons: [])
        }
        return try await call("GET", "/v1/device-auth/challenges/" + id, as: Challenge.self)
    }

    /// Submits a proof. A denial comes back as a Decision with allowed == false.
    public func verify(_ proof: ProofSubmission) async throws -> Decision {
        try await call("POST", "/v1/device-auth/verify", json: encode(proof), as: Decision.self, decisionOn403: true)
    }

    public func prove(_ device: DeviceIdentity, operation: String, audience: String? = nil) async throws -> Decision {
        let ch = try await requestChallenge(deviceId: device.deviceId, operation: operation, audience: audience)
        return try await verify(device.sign(ch, accessToken: accessToken))
    }

    /// Confirms an operation another session (e.g. the browser console) requested for this device.
    public func confirm(_ device: DeviceIdentity, challenge: Challenge) async throws -> Decision {
        try await verify(device.sign(challenge, accessToken: accessToken))
    }

    public func ownStatus(_ device: DeviceIdentity) async throws -> DeviceStatus {
        let ch = try await requestChallenge(deviceId: device.deviceId, operation: UEMOperation.status)
        return try await call("POST", "/v1/devices/self/status", json: encode(device.sign(ch, accessToken: accessToken)), as: DeviceStatus.self)
    }

    /// Encodes the report once; the proof binds the SHA-256 of exactly those bytes,
    /// and the outer body embeds them verbatim.
    public func reportPosture(_ device: DeviceIdentity, report: PostureReport) async throws -> String {
        let raw = try encode(report)
        let ch = try await requestChallenge(deviceId: device.deviceId, operation: UEMOperation.postureReport)
        let proof = try device.sign(ch, accessToken: accessToken, bodySha256: SHA.hex(raw))
        var body = Data("{\"proof\":".utf8)
        body.append(try encode(proof))
        body.append(Data(",\"report\":".utf8))
        body.append(raw)
        body.append(Data("}".utf8))
        struct R: Decodable { var compliance: String }
        return try await call("POST", "/v1/devices/self/posture", json: body, as: R.self).compliance
    }

    /// Rotates the credential: the current key proves the device and the new
    /// key proves possession over the same challenge with its fingerprint as
    /// credential ID. Returns the new credential.
    public func rotate(_ device: DeviceIdentity, newSigner: DeviceSigner) async throws -> Credential {
        let bindingHash = SHA.hex(Proof.rotationBinding(newPublicKey: newSigner.publicKeySPKIBase64,
                                                        claimedProtection: newSigner.protection.rawValue))
        let ch = try await requestChallenge(deviceId: device.deviceId, operation: UEMOperation.credentialRotate)
        let oldProof = try device.sign(ch, accessToken: accessToken, bodySha256: bindingHash)
        let pending = DeviceIdentity(deviceId: device.deviceId, credentialId: newSigner.fingerprint, signer: newSigner)
        let newProof = try pending.sign(ch, accessToken: accessToken, bodySha256: bindingHash)
        let req = RotateRequest(proof: oldProof, newPublicKey: newSigner.publicKeySPKIBase64,
                                claimedProtection: newSigner.protection.rawValue, newKeySignature: newProof.signature)
        return try await call("POST", "/v1/devices/self/credentials/rotate", json: encode(req), as: Credential.self)
    }
}

/// Parses a QR enrollment payload ({"v":1,"t":"hcg.uem.enroll","env":…,"code":…}) or a bare code.
public enum EnrollmentPayload {
    public struct Parsed: Equatable { public var code: String; public var environment: String? }

    public static func parse(_ text: String) -> Parsed? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.hasPrefix(HCGUEMContract.enrollmentCodePrefix) { return Parsed(code: t, environment: nil) }
        guard let d = t.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              obj["t"] as? String == "hcg.uem.enroll",
              let code = obj["code"] as? String, code.hasPrefix(HCGUEMContract.enrollmentCodePrefix)
        else { return nil }
        return Parsed(code: code, environment: obj["env"] as? String)
    }
}
