import HCGUEMKit
import SwiftUI

@main
struct HCGUEMClientApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup("HCG UEM") {
            ContentView()
                .environmentObject(model)
                .frame(minWidth: 860, minHeight: 560)
                .onAppear { model.refreshHealth() }
        }
    }
}

enum AppSection: String, CaseIterable, Identifiable {
    case account = "Account"
    case identity = "Device Identity"
    case enrollment = "Enrollment"
    case trust = "Trust & Credentials"
    case posture = "Security Posture"
    case products = "Authorized Products"
    case confirm = "Confirm Operation"
    case diagnostics = "Connection Diagnostics"
    case revocation = "Revocation Status"
    case audit = "Audit History"
    case ecosystem = "Ecosystem"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .account: return "person.crop.circle"
        case .identity: return "cpu"
        case .enrollment: return "plus.app"
        case .trust: return "checkmark.shield"
        case .posture: return "heart.text.square"
        case .products: return "square.grid.2x2"
        case .confirm: return "hand.raised"
        case .diagnostics: return "stethoscope"
        case .revocation: return "xmark.octagon"
        case .audit: return "list.bullet.rectangle"
        case .ecosystem: return "point.3.connected.trianglepath.dotted"
        }
    }
}

struct ContentView: View {
    @EnvironmentObject var model: AppModel
    @State private var section: AppSection? = .account

    var body: some View {
        NavigationSplitView {
            List(AppSection.allCases, selection: $section) { s in
                Label(s.rawValue, systemImage: s.symbol).tag(s)
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 220)
        } detail: {
            VStack(alignment: .leading, spacing: 0) {
                if let n = model.notice {
                    HStack {
                        Text(n).textSelection(.enabled)
                        Spacer()
                        Button("Dismiss") { model.notice = nil }
                    }
                    .padding(10)
                    .background(Color.yellow.opacity(0.15))
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        detail(section ?? .account)
                    }
                    .padding(20)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .toolbar {
                if model.busy { ProgressView().controlSize(.small) }
                Text(model.health.map { "\($0.environment) · \($0.version)" } ?? "not connected").foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    func detail(_ s: AppSection) -> some View {
        switch s {
        case .account: AccountView()
        case .identity: IdentityView()
        case .enrollment: EnrollmentView()
        case .trust: TrustView()
        case .posture: PostureView()
        case .products: ProductsView()
        case .confirm: ConfirmView()
        case .diagnostics: DiagnosticsView()
        case .revocation: RevocationView()
        case .audit: AuditView()
        case .ecosystem: EcosystemView()
        }
    }
}
