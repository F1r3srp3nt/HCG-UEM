// HCG Connect sign-in: OAuth 2.1 authorization code + PKCE (S256), public
// client, system browser (ASWebAuthenticationSession). HCG UEM uses its OWN
// centrally issued client registration; it never reuses another HCG app's
// client ID. None has been issued yet, so sign-in refuses until the founder
// registers one and HCGConnectClientID / HCGConnectRedirectURI are set.
import AppKit
import AuthenticationServices
import CryptoKit
import Foundation

public struct HCGConnectConfig: Equatable {
    public static let defaultIssuer = "https://qggdyzoydveafkmjgkpq.supabase.co/auth/v1"
    public var issuer: String
    public var clientID: String
    public var redirectURI: String
    public var scopes: [String] = ["openid", "email", "profile"]

    public init(issuer: String = HCGConnectConfig.defaultIssuer, clientID: String, redirectURI: String) {
        self.issuer = issuer; self.clientID = clientID; self.redirectURI = redirectURI
    }

    /// Reads HCGConnectClientID / HCGConnectRedirectURI (and optional HCGConnectIssuer) from Info.plist.
    public static func fromBundle(_ bundle: Bundle = .main) -> HCGConnectConfig {
        let info = bundle.infoDictionary ?? [:]
        return HCGConnectConfig(issuer: (info["HCGConnectIssuer"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? defaultIssuer,
                                clientID: (info["HCGConnectClientID"] as? String) ?? "",
                                redirectURI: (info["HCGConnectRedirectURI"] as? String) ?? "")
    }

    public var isIssued: Bool { !clientID.isEmpty && !redirectURI.isEmpty }
}

public enum HCGConnectError: Error, LocalizedError, Equatable {
    case clientNotIssued
    case developmentTokensNotAllowed(environment: String)
    case invalidRedirect
    case cancelled
    case stateMismatch
    case authorizationFailed(String)
    case tokenEndpoint(Int, String)
    case noRefreshToken

    public var errorDescription: String? {
        switch self {
        case .clientNotIssued:
            return "HCG UEM client registration not issued yet. HCG UEM will not reuse another HCG application's client ID; sign-in becomes available once the founder issues a dedicated HCG Connect client for HCG UEM."
        case .developmentTokensNotAllowed(let env):
            return "Development tokens are only accepted by a development HCG UEM server (this server is \(env))."
        case .invalidRedirect: return "The configured redirect URI is invalid."
        case .cancelled: return "Sign-in was cancelled."
        case .stateMismatch: return "Sign-in response did not match the request (state mismatch); nothing was accepted."
        case .authorizationFailed(let m): return "HCG Connect refused sign-in: \(m)"
        case .tokenEndpoint(let s, let m): return "HCG Connect token endpoint returned \(s): \(m)"
        case .noRefreshToken: return "No refresh token is available; sign in again."
        }
    }
}

public struct TokenResponse: Codable {
    public var access_token: String
    public var refresh_token: String?
    public var expires_in: Double?
    public var id_token: String?
    public var token_type: String?
}

public enum PKCE {
    public static func verifier() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return Data(bytes).base64URLEncodedString()
    }

    public static func challenge(for verifier: String) -> String {
        Data(SHA256.hash(data: Data(verifier.utf8))).base64URLEncodedString()
    }
}

private final class PresentationAnchor: NSObject, ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        NSApplication.shared.keyWindow ?? ASPresentationAnchor()
    }
}

@MainActor
public final class HCGConnectSignIn {
    public let config: HCGConnectConfig
    private let urlSession: URLSession
    private var session: ASWebAuthenticationSession?
    private let anchor = PresentationAnchor()

    public init(config: HCGConnectConfig = .fromBundle(), urlSession: URLSession = .shared) {
        self.config = config
        self.urlSession = urlSession
    }

    /// Accepts a development token only for a server whose /v1/health reports "development".
    public static func developmentTokens(_ token: String, serverEnvironment: String) throws -> StoredTokens {
        guard serverEnvironment == "development" else {
            throw HCGConnectError.developmentTokensNotAllowed(environment: serverEnvironment)
        }
        return StoredTokens(accessToken: token, refreshToken: nil, expiresAt: nil, development: true)
    }

    /// Interactive sign-in in the system browser.
    public func signIn() async throws -> StoredTokens {
        guard config.isIssued else { throw HCGConnectError.clientNotIssued }
        guard let redirect = URL(string: config.redirectURI), let scheme = redirect.scheme, redirect.host != nil else {
            throw HCGConnectError.invalidRedirect
        }
        let verifier = PKCE.verifier()
        let state = PKCE.verifier()
        var comps = URLComponents(string: config.issuer + "/oauth/authorize")!
        comps.queryItems = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: config.clientID),
            URLQueryItem(name: "redirect_uri", value: config.redirectURI),
            URLQueryItem(name: "scope", value: config.scopes.joined(separator: " ")),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "code_challenge", value: PKCE.challenge(for: verifier)),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
        ]
        let callback: URL = try await withCheckedThrowingContinuation { cont in
            let s = ASWebAuthenticationSession(url: comps.url!, callbackURLScheme: scheme) { url, error in
                if let url { cont.resume(returning: url); return }
                if let e = error as? ASWebAuthenticationSessionError, e.code == .canceledLogin {
                    cont.resume(throwing: HCGConnectError.cancelled)
                } else {
                    cont.resume(throwing: error ?? HCGConnectError.cancelled)
                }
            }
            s.presentationContextProvider = anchor
            s.prefersEphemeralWebBrowserSession = false
            self.session = s
            if !s.start() { cont.resume(throwing: HCGConnectError.cancelled) }
        }
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func item(_ n: String) -> String? { items.first(where: { $0.name == n })?.value }
        if let err = item("error") { throw HCGConnectError.authorizationFailed(item("error_description") ?? err) }
        guard item("state") == state else { throw HCGConnectError.stateMismatch }
        guard let code = item("code") else { throw HCGConnectError.authorizationFailed("no authorization code") }
        return try await token(form: ["grant_type": "authorization_code", "code": code, "redirect_uri": config.redirectURI,
                                      "client_id": config.clientID, "code_verifier": verifier])
    }

    /// Refreshes the session. Refresh tokens rotate: the returned tokens replace the stored ones.
    public func refresh(_ tokens: StoredTokens) async throws -> StoredTokens {
        guard config.isIssued else { throw HCGConnectError.clientNotIssued }
        guard let rt = tokens.refreshToken else { throw HCGConnectError.noRefreshToken }
        var t = try await token(form: ["grant_type": "refresh_token", "refresh_token": rt, "client_id": config.clientID])
        if t.refreshToken == nil { t.refreshToken = rt }
        return t
    }

    private func token(form: [String: String]) async throws -> StoredTokens {
        var req = URLRequest(url: URL(string: config.issuer + "/oauth/token")!)
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        req.httpBody = form.map { k, v in
            "\(k)=\(v.addingPercentEncoding(withAllowedCharacters: allowed) ?? "")"
        }.joined(separator: "&").data(using: .utf8)
        let (data, resp) = try await urlSession.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else {
            throw HCGConnectError.tokenEndpoint(status, String(data: data.prefix(300), encoding: .utf8) ?? "")
        }
        let t = try JSONDecoder().decode(TokenResponse.self, from: data)
        return StoredTokens(accessToken: t.access_token, refreshToken: t.refresh_token,
                            expiresAt: t.expires_in.map { Date().addingTimeInterval($0) }, development: false)
    }
}
