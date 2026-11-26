import AppKit
import Foundation
import HCGUEMKit

/// Application state. The client can request enrollment, prove identity,
/// report posture and rotate its key. It can NEVER set its own
/// classification or permissions: those are decided centrally.
@MainActor
final class AppModel: ObservableObject {
    // Connection
    @Published var serverURL: String = UserDefaults.standard.string(forKey: "serverURL") ?? "http://127.0.0.1:7700"
    @Published var health: Health?
    @Published var lastLatencyMs: Int?
    @Published var errorLog: [String] = []

    // Account
    @Published var signedIn = false
    @Published var developmentSession = false
    @Published var devToken = ""

    // Device
    @Published var identity: DeviceIdentityRecord?
    @Published var keyKind: String?
    @Published var keyFallbackReason: String?
    @Published var status: DeviceStatus?
    @Published var lastEnrollment: EnrollmentResult?

    // Enrollment form
    @Published var displayName: String = Host.current().localizedName ?? "Mac"
    @Published var enrollmentCodeOrPayload = ""

    // Posture
    @Published var posturePreview: PostureReport?
    @Published var posturePreviewJSON = ""
    @Published var lastCompliance: String?

    // Confirm operation
    @Published var confirmChallengeID = ""
    @Published var pendingChallenge: Challenge?
    @Published var confirmedDecision: Decision?

    @Published var busy = false
    @Published var notice: String?

    private let keychain = KeychainStore()
    private lazy var keys = DeviceKeyStore(keychain: keychain)
    private var tokens: StoredTokens?
    private var signer: DeviceSigner?

    init() {
        tokens = try? keychain.loadCodable(StoredTokens.self, account: StoredTokens.account)
        signedIn = tokens != nil
        developmentSession = tokens?.development ?? false
        identity = try? keychain.loadCodable(DeviceIdentityRecord.self, account: DeviceIdentityRecord.account)
        signer = try? keys.load()
        keyKind = signer?.keyKind
    }

    private var client: UEMClient? {
        guard let url = URL(string: serverURL), url.scheme == "https" || url.host == "127.0.0.1" || url.host == "localhost" else { return nil }
        return UEMClient(baseURL: url, accessToken: tokens?.accessToken ?? "")
    }

    private var device: DeviceIdentity? {
        guard let id = identity, let s = signer else { return nil }
        return DeviceIdentity(deviceId: id.deviceId, credentialId: id.credentialId, signer: s)
    }

    var fingerprint: String? { identity?.fingerprint ?? signer?.fingerprint }

    var keyDescription: String {
        switch keyKind {
        case "secure-enclave": return "Secure Enclave (hardware-backed, unverified by attestation)"
        case "software": return "Software key"
        default: return "No key yet"
        }
    }

    private func record(_ error: Error) {
        let text = (error as? LocalizedError)?.errorDescription ?? String(describing: error)
        errorLog.insert("\(Date().formatted(date: .omitted, time: .standard))  \(text)", at: 0)
        if errorLog.count > 50 { errorLog.removeLast() }
        notice = text
    }

    private func run(_ work: @escaping () async throws -> Void) {
        busy = true
        notice = nil
        Task {
            defer { busy = false }
            do { try await work() } catch { record(error) }
        }
    }

    // MARK: connection

    func refreshHealth() {
        UserDefaults.standard.set(serverURL, forKey: "serverURL")
        guard let c = client else { notice = "Use an https:// server URL (http is accepted for localhost development only)."; return }
        run {
            self.health = try await c.health()
            self.lastLatencyMs = c.lastLatency.map { Int($0 * 1000) }
        }
    }

    // MARK: account

    func signIn() {
        run {
            let t = try await HCGConnectSignIn().signIn()
            try self.storeTokens(t)
        }
    }

    func useDevelopmentToken() {
        run {
            guard let c = self.client else { return }
            let h = try await c.health()
            self.health = h
            try self.storeTokens(try HCGConnectSignIn.developmentTokens(self.devToken.trimmingCharacters(in: .whitespaces), serverEnvironment: h.environment))
            self.devToken = ""
        }
    }

    private func storeTokens(_ t: StoredTokens) throws {
        try keychain.saveCodable(t, account: StoredTokens.account)
        tokens = t
        signedIn = true
        developmentSession = t.development
    }

    func signOut() {
        try? keychain.delete(account: StoredTokens.account)
        tokens = nil
        signedIn = false
        developmentSession = false
    }

    // MARK: enrollment

    func enroll() {
        run {
            guard let c = self.client else { return }
            let h = try await c.health()
            self.health = h
            var code: String?
            if !self.enrollmentCodeOrPayload.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                guard let p = EnrollmentPayload.parse(self.enrollmentCodeOrPayload) else {
                    self.notice = "That is not an HCG UEM enrollment code or QR payload."
                    return
                }
                if let env = p.environment, env != h.environment {
                    self.notice = "This code is for the \(env) environment; the server is \(h.environment)."
                    return
                }
                code = p.code
            }
            let s: DeviceSigner
            if let existing = self.signer, self.identity == nil {
                s = existing // a key generated earlier but never enrolled
            } else {
                s = try self.keys.generate()
            }
            self.signer = s
            self.keyKind = s.keyKind
            self.keyFallbackReason = self.keys.fallbackReason
            let v = ProcessInfo.processInfo.operatingSystemVersion
            var sys = utsname()
            uname(&sys)
            let arch = withUnsafePointer(to: &sys.machine) { $0.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) } }
            let profile = DeviceDescriptor(displayName: self.displayName, osVersion: "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)", architecture: arch)
            let res = try await c.enroll(signer: s, options: EnrollOptions(environment: h.environment, code: code, profile: profile))
            self.lastEnrollment = res
            let rec = DeviceIdentityRecord(deviceId: res.deviceId, credentialId: res.credentialId, fingerprint: res.fingerprint,
                                           keyKind: s.keyKind, environment: h.environment, serverURL: self.serverURL, enrolledAt: Date())
            try self.keychain.saveCodable(rec, account: DeviceIdentityRecord.account)
            self.identity = rec
            self.enrollmentCodeOrPayload = ""
        }
    }

    // MARK: status / trust

    func refreshStatus() {
        run {
            guard let c = self.client, let d = self.device else { self.notice = "This Mac is not enrolled."; return }
            self.status = try await c.ownStatus(d)
        }
    }

    func authenticate() {
        run {
            guard let c = self.client, let d = self.device else { return }
            let dec = try await c.prove(d, operation: UEMOperation.authenticate)
            self.notice = dec.allowed ? "Device identity proven (context \(dec.contextId ?? "—"))."
                : "Denied: " + (dec.reasons ?? []).map { "\($0.layer)/\($0.code)" }.joined(separator: ", ")
        }
    }

    func rotate() {
        run {
            guard let c = self.client, let d = self.device, var rec = self.identity else { return }
            let newSigner = try self.keys.generate(pending: true)
            do {
                let cred = try await c.rotate(d, newSigner: newSigner)
                try self.keys.promotePending()
                rec.credentialId = cred.id
                rec.fingerprint = cred.fingerprint
                rec.keyKind = newSigner.keyKind
                try self.keychain.saveCodable(rec, account: DeviceIdentityRecord.account)
                self.identity = rec
                self.signer = newSigner
                self.keyKind = newSigner.keyKind
                self.notice = "Credential rotated. The HCG Device ID is unchanged; the previous key can never authenticate again."
            } catch {
                self.keys.discardPending()
                throw error
            }
        }
    }

    // MARK: posture

    func collectPosture() {
        guard let id = identity else { notice = "Enroll first."; return }
        let report = PostureCollector().collect(deviceId: id.deviceId)
        posturePreview = report
        let enc = UEMJSON.encoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        posturePreviewJSON = (try? String(data: enc.encode(report), encoding: .utf8)) ?? ""
    }

    func sendPosture() {
        run {
            guard let c = self.client, let d = self.device, let r = self.posturePreview else { return }
            self.lastCompliance = try await c.reportPosture(d, report: r)
            self.posturePreview = nil
        }
    }

    // MARK: confirm

    func loadChallenge() {
        run {
            guard let c = self.client else { return }
            self.confirmedDecision = nil
            self.pendingChallenge = try await c.getChallenge(self.confirmChallengeID.trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }

    func confirmChallenge() {
        run {
            guard let c = self.client, let d = self.device, let ch = self.pendingChallenge else { return }
            self.confirmedDecision = try await c.confirm(d, challenge: ch)
            self.pendingChallenge = nil
        }
    }

    func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }

    /// Forget the local identity (the server record and audit history remain).
    func forgetLocalIdentity() {
        keys.deleteAll()
        try? keychain.delete(account: DeviceIdentityRecord.account)
        identity = nil
        signer = nil
        keyKind = nil
        status = nil
    }
}
