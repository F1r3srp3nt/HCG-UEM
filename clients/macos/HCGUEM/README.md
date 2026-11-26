# HCG UEM — native macOS client (0.1.0-dev)

The first native HCG UEM endpoint client: a SwiftUI app (`HCGUEMClient`) on top of a reusable library (`HCGUEMKit`), for
macOS 14+ on Apple silicon or Intel Macs with a T2 chip.

> **Status: not yet compiled.** This package was written in a Linux environment without a Swift toolchain. It has
> **not** been built or tested there. The first compile is `swift build` / `swift test` on a Mac (or the macOS CI job).
> Expect small fixes on that first build.

## What it does

| Section | Behaviour |
|---|---|
| Account | HCG Connect sign-in (OAuth 2.1 authorization code + PKCE S256, system browser via `ASWebAuthenticationSession`, public client, scopes `openid email profile`). In development, a development token is accepted **only** when the server's `/v1/health` reports `development`. |
| Device Identity | HCG Device ID, credential ID, key fingerprint (16 groups of 4), and honest key wording: *"Secure Enclave (hardware-backed, unverified by attestation)"* or *"Software key"*. |
| Enrollment | Server URL, environment from `/v1/health`, optional one-time code or QR payload (`{"v":1,"t":"hcg.uem.enroll",…}`), display name. Shows the resulting state, including *pending approval*. |
| Trust & Credentials | Classification, lifecycle state, compliance, credentials and expiry, unmet classification requirements (from a `uem.device.status` proof), credential rotation. |
| Security Posture | Collects read-only checks, shows **exactly** the JSON that will be sent, and sends only when the user clicks. |
| Authorized Products | Explains that authorization is decided centrally per operation; there is no standing product list. |
| Confirm Operation | Paste a challenge ID from the administrative console; the app shows the operation, audience and expiry, and on confirmation signs it with the device key and shows the returned context ID (copy button). |
| Connection Diagnostics | Health, latency, recent error codes. Reachability is not trust. |
| Revocation Status / Audit History | Revoked/retired credentials and the device's lifecycle history. |
| Ecosystem | Notes on HCG Sentinel, HCG Nexus and HCG Server Device Link (not wired yet). |

## Security properties

- **The private key never leaves the Mac.** A Secure Enclave key (`SecureEnclave.P256.Signing.PrivateKey`, access
  control `privateKeyUsage`, optional `userPresence`) is generated inside the Secure Enclave and is non-exportable. Only
  its `dataRepresentation` — an encrypted handle that only this Mac's Secure Enclave can use — is stored in the Keychain.
  HCG UEM receives the public key (DER SPKI) only.
- **Honest key claims.** If the Secure Enclave is unavailable or key creation fails, the client falls back to a software
  key, says so, and enrolls it as `software`. HCG UEM records any hardware claim as `hardware_claimed` (unverified)
  until an administrator confirms it in person or an attestation provider verifies it.
- **Keychain items** are generic passwords under service `com.hakmicapitalgroup.hcguem.client`,
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, never synchronised. Signed builds use the data-protection keychain;
  unsigned development builds that lack the entitlement fall back to the login keychain (where the accessibility class
  is not enforced). Release builds must be signed.
- **The client cannot classify itself or grant itself permissions.** A classification in the enrollment request is a
  request only; one-time codes fix it server-side, and approvals are made by independent administrators.
- **No background agent and no privileged helper** are installed. Posture checks are unprivileged, read-only commands
  (`fdesetup status`, `csrutil status`, `spctl --status`, `socketfilterfw --getglobalstate`) with a timeout. All of it
  is self-reported evidence. No files, browsing data, messages or other personal information are read.
- **Every state-changing request is bound** to a fresh, single-use server challenge (`hcg.uem.proof/1`) that also binds
  the audience, operation, environment, HCG Connect session and request body.

## HCG Connect client registration (pending founder approval)

`Sources/HCGUEMClient/Resources/Info.plist` has **empty** `HCGConnectClientID` and `HCGConnectRedirectURI`, because no
HCG UEM client has been issued. Sign-in therefore fails with *"HCG UEM client registration not issued yet"*. The client
must never reuse another HCG application's client ID. Once the founder issues a dedicated public client (with an exact
redirect URI that has a scheme **and** a host, e.g. `com.hakmicapitalgroup.hcguem.client://oauth2/callback`), set both
keys.

`Info.plist` is excluded from the SwiftPM target: a plain `swift build` produces a bare executable with no bundle
`Info.plist` (fine for development with development tokens). To ship an `.app` with the bundle ID
`com.hakmicapitalgroup.hcguem.client`, `LSMinimumSystemVersion` 14.0 and the HCG Connect keys, wrap the package in an
Xcode app target (or an xcodegen spec) that uses this `Info.plist`, and sign it with the HCG team.

## Build and test

```sh
cd clients/macos/HCGUEM
swift build
swift test          # XCTest
swift run HCGUEMClient
```

Requires Xcode 15+ (Swift 5.9) on macOS 14+.

The tests check the proof canonical string, fingerprint and signature against the shared Go test vector. The bundled
copy at `Tests/HCGUEMKitTests/Resources/proof-v1.json` must stay identical to the Go source of truth
`testdata/vectors/proof-v1.json`; a test fails with a clear message if they diverge. The tests also cover the
enrollment and rotation bindings, base64url, QR payload parsing, date decoding, and the posture parsers.

## Wire-format notes

- The posture key for the app version is `app.version.hcg-uem-macos`: the server's key pattern allows at most five
  dotted segments, so `app.version.hcg.uem.client.macos` would be refused.
- `source` is never sent with observations. The server assigns provenance (`self_reported`).
- A posture submission embeds the exact report bytes whose SHA-256 the proof binds (`{"proof":…,"report":<bytes>}`).
