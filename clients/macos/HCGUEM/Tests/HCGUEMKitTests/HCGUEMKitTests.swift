import CryptoKit
import XCTest
@testable import HCGUEMKit

/// Mirrors the Go vector struct in internal/devcrypto/devcrypto_test.go.
private struct Vector: Decodable {
    var description: String
    var privateKeyPkcs8: String
    var publicKey: String
    var fingerprint: String
    var input: ProofInput
    var canonical: String
    var signature: String
}

final class ProofVectorTests: XCTestCase {
    private func vectorData() throws -> Data {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "proof-v1", withExtension: "json"), "proof-v1.json resource missing")
        return try Data(contentsOf: url)
    }

    private func vectors() throws -> [Vector] { try JSONDecoder().decode([Vector].self, from: vectorData()) }

    /// The bundled copy must equal the Go source of truth (testdata/vectors/proof-v1.json).
    func testBundledVectorMatchesGoSourceOfTruth() throws {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<6 { root.deleteLastPathComponent() }
        let source = root.appendingPathComponent("testdata/vectors/proof-v1.json")
        guard FileManager.default.fileExists(atPath: source.path) else {
            throw XCTSkip("Go source vector not found at \(source.path) (package built outside the HCG-UEM repository)")
        }
        XCTAssertEqual(try Data(contentsOf: source), try vectorData(),
                       "clients/macos/HCGUEM/Tests/HCGUEMKitTests/Resources/proof-v1.json has diverged from testdata/vectors/proof-v1.json; copy the Go vector over it.")
    }

    func testCanonicalMatchesVector() throws {
        for v in try vectors() {
            XCTAssertNil(v.input.sessionHash, "the vector binds an access token, not a session hash")
            XCTAssertEqual(Proof.canonical(v.input), v.canonical)
            XCTAssertEqual(v.canonical.split(separator: "\n", omittingEmptySubsequences: false).count, 10)
            XCTAssertFalse(v.canonical.hasSuffix("\n"))
        }
    }

    func testFingerprintMatchesVector() throws {
        for v in try vectors() {
            XCTAssertEqual(Proof.fingerprint(publicKeyBase64: v.publicKey), v.fingerprint)
        }
    }

    func testGoSignatureVerifiesWithCryptoKit() throws {
        for v in try vectors() {
            let der = try XCTUnwrap(Data(base64Encoded: v.publicKey))
            let pub = try P256.Signing.PublicKey(derRepresentation: der)
            let sig = try P256.Signing.ECDSASignature(derRepresentation: try XCTUnwrap(Data(base64URLEncoded: v.signature)))
            XCTAssertTrue(pub.isValidSignature(sig, for: Data(v.canonical.utf8)))
            XCTAssertTrue(SignatureVerifier.verify(publicKeySPKIBase64: v.publicKey, canonical: v.canonical, signature: v.signature))
            XCTAssertFalse(SignatureVerifier.verify(publicKeySPKIBase64: v.publicKey, canonical: v.canonical + "x", signature: v.signature))
        }
    }

    func testSessionHashReplacesTokenHash() {
        var p = ProofInput(challengeId: "c", nonce: "n", deviceId: "d", credentialId: "k", audience: "hcg.uem",
                           operation: "op", environment: "development", accessToken: "tok")
        let withToken = Proof.canonical(p)
        p.sessionHash = SHA.hex("tok").uppercased()
        XCTAssertEqual(Proof.canonical(p), withToken, "sessionHash is lowercased and equals sha256(token)")
        p.sessionHash = SHA.hex("other")
        XCTAssertNotEqual(Proof.canonical(p), withToken)
    }

    func testEmptyBodyHash() {
        let p = ProofInput(challengeId: "c", nonce: "n", deviceId: "", credentialId: "k", audience: "a", operation: "o", environment: "e")
        XCTAssertTrue(Proof.canonical(p).hasSuffix("\n" + "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
    }
}

final class BindingTests: XCTestCase {
    func testEnrollmentBinding() {
        let b = Proof.enrollmentBinding(method: "one_time_code", code: "hcgu1-abc", requestedClassification: "managed",
                                        organization: "org", category: "computer", platform: "macos", claimedProtection: "hardware")
        XCTAssertEqual(b, ["hcg.uem.enroll-binding/1", "one_time_code", SHA.hex("hcgu1-abc"), "managed", "org", "computer", "macos", "hardware"]
            .joined(separator: "\n"))
        let noCode = Proof.enrollmentBinding(method: "native_client", code: "", requestedClassification: "", organization: "",
                                             category: "computer", platform: "macos", claimedProtection: "software")
        XCTAssertTrue(noCode.contains(SHA.emptyBody), "an absent code is bound as sha256 of the empty string")
    }

    func testRotationBinding() {
        XCTAssertEqual(Proof.rotationBinding(newPublicKey: "PUB", claimedProtection: "software"), "hcg.uem.rotate-binding/1\nPUB\nsoftware")
    }

    func testBase64URL() {
        let d = Data([0xfb, 0xff, 0xfe, 0x00])
        XCTAssertEqual(d.base64URLEncodedString(), "-__-AA")
        XCTAssertEqual(Data(base64URLEncoded: "-__-AA"), d)
    }

    func testFingerprintGrouping() {
        XCTAssertEqual(Proof.grouped("0123456789abcdef"), "0123 4567 89ab cdef")
    }

    func testEnrollmentPayload() {
        XCTAssertEqual(EnrollmentPayload.parse(" hcgu1-x-y "), EnrollmentPayload.Parsed(code: "hcgu1-x-y", environment: nil))
        XCTAssertEqual(EnrollmentPayload.parse(#"{"v":1,"t":"hcg.uem.enroll","env":"production","code":"hcgu1-a-b"}"#),
                       EnrollmentPayload.Parsed(code: "hcgu1-a-b", environment: "production"))
        XCTAssertNil(EnrollmentPayload.parse(#"{"t":"other","code":"hcgu1-a-b"}"#))
        XCTAssertNil(EnrollmentPayload.parse("not a code"))
    }
}

final class SignerTests: XCTestCase {
    func testSoftwareSignerRoundTripAndHonestProtection() throws {
        let s = SoftwareSigner()
        XCTAssertEqual(s.protection, .software)
        XCTAssertEqual(s.keyKind, "software")
        let sig = try s.sign("hello")
        XCTAssertFalse(sig.contains("="))
        XCTAssertTrue(SignatureVerifier.verify(publicKeySPKIBase64: s.publicKeySPKIBase64, canonical: "hello", signature: sig))
        let restored = try SoftwareSigner.restore(s.rawRepresentation)
        XCTAssertEqual(restored.publicKeySPKIBase64, s.publicKeySPKIBase64)
        XCTAssertEqual(s.fingerprint.count, 64)
    }

    func testDeviceIdentitySignsWithChallengeSessionBinding() throws {
        let s = SoftwareSigner()
        let d = DeviceIdentity(deviceId: "hcgd_x", credentialId: "cred_x", signer: s)
        let ch = Challenge(challengeId: "chl_x", nonce: "n", deviceId: "hcgd_x", audience: "hcg.uem", operation: "uem.device.status",
                           environment: "development", issuedAt: Date(), expiresAt: Date(), sessionBinding: SHA.hex("console-token"))
        let p = try d.sign(ch, accessToken: "native-token")
        let canonical = Proof.canonical(ProofInput(challengeId: "chl_x", nonce: "n", deviceId: "hcgd_x", credentialId: "cred_x",
                                                   audience: "hcg.uem", operation: "uem.device.status", environment: "development",
                                                   accessToken: "console-token"))
        XCTAssertTrue(SignatureVerifier.verify(publicKeySPKIBase64: s.publicKeySPKIBase64, canonical: canonical, signature: p.signature))
        XCTAssertNil(p.bodySha256)
    }
}

final class ContractTests: XCTestCase {
    func testDecodesGoDates() throws {
        for s in ["2026-11-26T22:57:43Z", "2026-11-26T22:57:43.123Z", "2026-11-26T22:57:43.123456789Z", "2026-11-26T23:57:43.5+01:00"] {
            XCTAssertNotNil(UEMJSON.parseDate(s), s)
        }
        XCTAssertNil(UEMJSON.parseDate("yesterday"))
    }

    func testDecisionDecodes() throws {
        let json = #"{"id":"dec_x","allowed":false,"operation":"uem.device.authenticate","reasons":[{"layer":"device","code":"device_proof_invalid","message":"no"}],"policyRevision":3,"evaluatedAt":"2026-11-26T22:57:43.123456789Z"}"#
        let d = try UEMJSON.decoder().decode(Decision.self, from: Data(json.utf8))
        XCTAssertFalse(d.allowed)
        XCTAssertEqual(d.reasons?.first?.code, "device_proof_invalid")
    }

    func testPostureReportOmitsSource() throws {
        let r = PostureReport(schema: HCGUEMContract.postureSchema, deviceId: "hcgd_x", collectedAt: Date(timeIntervalSince1970: 0),
                              collector: Collector(product: "p", version: "v", platform: "macos"),
                              observations: [Observation(key: "disk.encryption", status: "pass", observedAt: Date(timeIntervalSince1970: 0))])
        let s = String(data: try UEMJSON.encoder().encode(r), encoding: .utf8)!
        XCTAssertFalse(s.contains("source"), "provenance is assigned by the server, never claimed by the client")
        XCTAssertTrue(s.contains(#""collectedAt":"1970-01-01T00:00:00Z""#))
    }
}

final class PostureParserTests: XCTestCase {
    func testFileVault() {
        XCTAssertEqual(PostureParsers.fileVault("FileVault is On.\n").0, "pass")
        XCTAssertEqual(PostureParsers.fileVault("FileVault is Off.\n").0, "fail")
        XCTAssertEqual(PostureParsers.fileVault("FileVault is On.\nEncryption in progress: Percent completed = 12\n").0, "warning")
        XCTAssertEqual(PostureParsers.fileVault("garbage").0, "unknown")
        XCTAssertEqual(PostureParsers.fileVault(nil).0, "unknown")
    }

    func testSIP() {
        XCTAssertEqual(PostureParsers.sip("System Integrity Protection status: enabled.").0, "pass")
        XCTAssertEqual(PostureParsers.sip("System Integrity Protection status: disabled.").0, "fail")
        XCTAssertEqual(PostureParsers.sip("System Integrity Protection status: unknown (Custom Configuration).").0, "warning")
        XCTAssertEqual(PostureParsers.sip("command not found").0, "unknown")
    }

    func testGatekeeper() {
        XCTAssertEqual(PostureParsers.gatekeeper("assessments enabled").0, "pass")
        XCTAssertEqual(PostureParsers.gatekeeper("assessments disabled").0, "fail")
        XCTAssertEqual(PostureParsers.gatekeeper("").0, "unknown")
    }

    func testFirewall() {
        XCTAssertEqual(PostureParsers.firewall("Firewall is enabled. (State = 1)").0, "pass")
        XCTAssertEqual(PostureParsers.firewall("Firewall is disabled. (State = 0)").0, "warning")
        XCTAssertEqual(PostureParsers.firewall(nil).0, "unknown")
    }

    func testCollectorUsesOnlyAllowedKeys() {
        let allowed: Set<String> = ["os.name", "os.version", "os.patch_level", "disk.encryption", "system.integrity_protection",
                                    "gatekeeper.enabled", "firewall.enabled", "keystore.hardware", PostureCollector.appVersionKey]
        let r = PostureCollector(run: { _, _ in nil }).collect(deviceId: "hcgd_x")
        XCTAssertEqual(r.schema, "hcg.uem.posture/1")
        for o in r.observations {
            XCTAssertTrue(allowed.contains(o.key), o.key)
            XCTAssertNil(o.source)
        }
        // Unreadable commands become "unknown", never "pass".
        XCTAssertEqual(r.observations.first { $0.key == "disk.encryption" }?.status, "unknown")
        // Server key pattern allows at most five dotted segments.
        XCTAssertLessThanOrEqual(PostureCollector.appVersionKey.split(separator: ".").count, 5)
    }
}
