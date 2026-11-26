import HCGUEMKit
import SwiftUI

struct Heading: View {
    let title: String
    let subtitle: String
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.title2).bold()
            Text(subtitle).foregroundStyle(.secondary)
        }
    }
}

struct Row: View {
    let label: String
    let value: String
    var mono = false
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label).foregroundStyle(.secondary).frame(width: 190, alignment: .leading)
            Text(value).font(mono ? .system(.body, design: .monospaced) : .body).textSelection(.enabled)
            Spacer()
        }
    }
}

private func date(_ d: Date?) -> String { d.map { $0.formatted(date: .abbreviated, time: .shortened) } ?? "—" }

struct AccountView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Heading(title: "Account", subtitle: "HCG Connect is the only source of human identity. HCG UEM never creates accounts.")
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                Row(label: "Status", value: model.signedIn ? (model.developmentSession ? "Signed in (development token)" : "Signed in with HCG Connect") : "Signed out")
                HStack {
                    Button("Sign in with HCG Connect") { model.signIn() }
                    if model.signedIn { Button("Sign out") { model.signOut() } }
                }
                Text("Sign-in uses HCG UEM's own HCG Connect client registration in the system browser (PKCE). It has not been issued yet, so sign-in reports that clearly instead of borrowing another app's client.")
                    .font(.caption).foregroundStyle(.secondary)
            }.padding(6)
        }
        GroupBox("Development token") {
            VStack(alignment: .leading, spacing: 8) {
                SecureField("development token (e.g. dev-admin-a)", text: $model.devToken)
                Button("Use development token") { model.useDevelopmentToken() }.disabled(model.devToken.isEmpty)
                Text("Accepted only when the server reports the development environment.").font(.caption).foregroundStyle(.secondary)
            }.padding(6)
        }
    }
}

struct IdentityView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Heading(title: "Device Identity", subtitle: "The HCG Device ID is a public identifier, not a secret. Possessing it proves nothing.")
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                Row(label: "HCG Device ID", value: model.identity?.deviceId ?? "not enrolled", mono: true)
                Row(label: "Credential", value: model.identity?.credentialId ?? "—", mono: true)
                Row(label: "Key fingerprint", value: model.fingerprint.map(Proof.grouped) ?? "—", mono: true)
                Row(label: "Key protection", value: model.keyDescription)
                if let r = model.keyFallbackReason { Text(r).font(.caption).foregroundStyle(.orange) }
                Row(label: "Environment", value: model.identity?.environment ?? "—")
                Row(label: "Enrolled", value: date(model.identity?.enrolledAt))
            }.padding(6)
        }
        Text("The private key never leaves this Mac. A Secure Enclave key cannot be exported at all; HCG UEM stores only the public key. Hardware protection is a claim until an administrator confirms it or attestation verifies it.")
            .font(.caption).foregroundStyle(.secondary)
        HStack {
            Button("Prove identity now") { model.authenticate() }.disabled(model.identity == nil)
            Button("Forget local identity", role: .destructive) { model.forgetLocalIdentity() }.disabled(model.identity == nil)
        }
    }
}

struct EnrollmentView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Heading(title: "Enrollment", subtitle: "Enrollment proves possession of a new device key. The server — never this app — decides the classification.")
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    TextField("HCG UEM server URL", text: $model.serverURL)
                    Button("Check") { model.refreshHealth() }
                }
                Row(label: "Server environment", value: model.health?.environment ?? "unknown")
                TextField("Display name", text: $model.displayName)
                TextField("One-time enrollment code or QR payload (optional)", text: $model.enrollmentCodeOrPayload, axis: .vertical)
                    .lineLimit(1...4).font(.system(.body, design: .monospaced))
                Button("Request enrollment") { model.enroll() }
                    .disabled(model.identity != nil || model.displayName.isEmpty || model.busy)
                if model.identity != nil { Text("This Mac is already enrolled.").foregroundStyle(.secondary) }
            }.padding(6)
        }
        if let r = model.lastEnrollment {
            GroupBox("Result") {
                VStack(alignment: .leading, spacing: 6) {
                    Row(label: "State", value: r.state)
                    Row(label: "Device ID", value: r.deviceId, mono: true)
                    if let a = r.approvalId {
                        Row(label: "Approval", value: a, mono: true)
                        Text("An independent administrator must approve this enrollment before the device can be used.").foregroundStyle(.orange)
                    }
                }.padding(6)
            }
        }
    }
}

struct TrustView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Heading(title: "Trust & Credentials", subtitle: "Classification is an eligibility attribute set centrally. This app cannot change it.")
        Button("Refresh status") { model.refreshStatus() }.disabled(model.identity == nil)
        if let s = model.status {
            GroupBox {
                VStack(alignment: .leading, spacing: 6) {
                    Row(label: "Lifecycle state", value: s.summary.state)
                    Row(label: "Classification", value: s.summary.classification)
                    Row(label: "Compliance", value: s.summary.compliance)
                    Row(label: "Key assurance", value: s.summary.keyAssurance ?? "—")
                    Row(label: "Connectivity", value: s.summary.connectivity + " (not trust)")
                }.padding(6)
            }
            if let unmet = s.classificationUnmet, !unmet.isEmpty {
                GroupBox("Classification requirements not met") {
                    VStack(alignment: .leading) { ForEach(unmet, id: \.self) { Text("• \($0.message)") } }.padding(6)
                }
            }
            GroupBox("Credentials") {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(s.credentials, id: \.id) { c in
                        Row(label: "\(c.status) · \(c.assurance)", value: "\(c.id)  expires \(date(c.expiresAt))", mono: true)
                    }
                }.padding(6)
            }
        }
        Button("Rotate credential") { model.rotate() }.disabled(model.identity == nil || model.busy)
        Text("Rotation keeps the HCG Device ID. The old key is retired and can never authenticate again; an administrator's hardware confirmation does not carry over to the new key.")
            .font(.caption).foregroundStyle(.secondary)
    }
}

struct PostureView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Heading(title: "Security Posture", subtitle: "Read-only, unprivileged checks. HCG UEM records them as self-reported, never as verified evidence.")
        HStack {
            Button("Collect") { model.collectPosture() }.disabled(model.identity == nil)
            Button("Send to HCG UEM") { model.sendPosture() }.disabled(model.posturePreview == nil || model.busy)
        }
        if let c = model.lastCompliance { Row(label: "Compliance after last report", value: c) }
        if !model.posturePreviewJSON.isEmpty, model.posturePreview != nil {
            GroupBox("Exactly what will be sent") {
                Text(model.posturePreviewJSON).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(6)
            }
        }
        Text("Not collected: files, browsing data, messages, locations, other apps or any personal information. Screen-lock settings cannot be read reliably without privileges and are left unknown.")
            .font(.caption).foregroundStyle(.secondary)
    }
}

struct ProductsView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Heading(title: "Authorized Products", subtitle: "Authorization is decided centrally, per operation, every time.")
        Text("Each HCG product asks HCG UEM to evaluate a specific operation: your HCG Connect identity and ERP App Access permissions, this device's verified proof, lifecycle state, classification, posture and any emergency restriction must all pass. There is no standing list of products this device unlocks, and device trust never adds permissions you do not already have.")
        if let s = model.status {
            Row(label: "Current classification", value: s.summary.classification)
            Row(label: "Lifecycle state", value: s.summary.state)
        }
    }
}

struct ConfirmView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Heading(title: "Confirm Operation", subtitle: "Approve an action you started in another HCG session (e.g. the administrative console) with this device's key.")
        HStack {
            TextField("Challenge ID (chl_…)", text: $model.confirmChallengeID).font(.system(.body, design: .monospaced))
            Button("Look up") { model.loadChallenge() }.disabled(model.confirmChallengeID.isEmpty || !model.signedIn)
        }
        if let ch = model.pendingChallenge {
            GroupBox("Requested by your other session") {
                VStack(alignment: .leading, spacing: 6) {
                    Row(label: "Operation", value: ch.operation, mono: true)
                    Row(label: "Audience", value: ch.audience)
                    Row(label: "Device", value: ch.deviceId ?? "—", mono: true)
                    Row(label: "Expires", value: date(ch.expiresAt))
                    Text("Only confirm if you started this action yourself just now.").foregroundStyle(.orange)
                    Button("Confirm with this device") { model.confirmChallenge() }.disabled(ch.deviceId != model.identity?.deviceId)
                }.padding(6)
            }
        }
        if let d = model.confirmedDecision {
            GroupBox(d.allowed ? "Confirmed" : "Denied") {
                VStack(alignment: .leading, spacing: 6) {
                    if let c = d.contextId {
                        HStack {
                            Row(label: "Context ID", value: c, mono: true)
                            Button("Copy") { model.copy(c) }
                        }
                        Row(label: "Expires", value: date(d.expiresAt))
                    }
                    ForEach(d.reasons ?? [], id: \.self) { Text("• \($0.layer)/\($0.code): \($0.message)") }
                }.padding(6)
            }
        }
    }
}

struct DiagnosticsView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Heading(title: "Connection Diagnostics", subtitle: "Reachability only — an online device is not thereby trusted.")
        Button("Check connection") { model.refreshHealth() }
        Row(label: "Server", value: model.serverURL, mono: true)
        Row(label: "Service", value: model.health.map { "\($0.service) \($0.version)" } ?? "unreachable")
        Row(label: "Environment", value: model.health?.environment ?? "—")
        Row(label: "Proof contract", value: model.health?.proofContext ?? "—")
        Row(label: "Latency", value: model.lastLatencyMs.map { "\($0) ms" } ?? "—")
        GroupBox("Recent errors") {
            VStack(alignment: .leading) {
                if model.errorLog.isEmpty { Text("None").foregroundStyle(.secondary) }
                ForEach(model.errorLog, id: \.self) { Text($0).font(.caption).textSelection(.enabled) }
            }.frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
    }
}

struct RevocationView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Heading(title: "Revocation Status", subtitle: "Revoked credentials never become valid again; recovery needs an approved replacement.")
        Button("Refresh status") { model.refreshStatus() }.disabled(model.identity == nil)
        if let s = model.status {
            Row(label: "Lifecycle state", value: s.summary.state)
            ForEach(s.credentials.filter { $0.status == "revoked" || $0.status == "retired" }, id: \.id) { c in
                Row(label: c.status, value: "\(c.id) — \(c.endedReason ?? "") \(date(c.endedAt))", mono: true)
            }
        } else {
            Text("If this device has been revoked, status requests are refused and the reason is shown under Connection Diagnostics.").foregroundStyle(.secondary)
        }
    }
}

struct AuditView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Heading(title: "Audit History", subtitle: "Lifecycle and trust history recorded by HCG UEM for this device.")
        Button("Refresh") { model.refreshStatus() }.disabled(model.identity == nil)
        ForEach(Array((model.status?.history ?? []).reversed().enumerated()), id: \.offset) { _, t in
            VStack(alignment: .leading, spacing: 2) {
                Text("\(t.from) → \(t.to)").bold()
                Text("\(date(t.at)) · \(t.actor.kind) · \(t.reason)").font(.caption).foregroundStyle(.secondary)
            }
            Divider()
        }
    }
}

struct EcosystemView: View {
    var body: some View {
        Heading(title: "Ecosystem", subtitle: "How this client relates to other HCG products (0.1.0-dev).")
        GroupBox("HCG Sentinel") {
            Text("Not wired yet. Posture keys follow Sentinel's check vocabulary (pass / warning / fail / info / unknown). Sentinel reports from this device would still be self-reported evidence.")
                .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
        GroupBox("HCG Nexus") {
            Text("Not wired yet. Nexus runs on jailbroken iOS, which HCG UEM registers for development only and never for production administration.")
                .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
        GroupBox("HCG Server Device Link") {
            Text("Separate pairing (hcg.devicelink/1). HCG UEM uses the same P-256 keys and SPKI SHA-256 fingerprint rule but does not replace Device Link pairing.")
                .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
        Text("This app installs no background agent or privileged helper.").font(.caption).foregroundStyle(.secondary)
    }
}
