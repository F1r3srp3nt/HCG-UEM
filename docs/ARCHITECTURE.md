# HCG UEM Architecture

> **HCG MUST RECOGNIZE BOTH THE HUMAN AND THE MACHINE. EVERYTHING IS INTERCHANGEABLE.**

HCG UEM is the shared **machine identity foundation** for the HCG ecosystem. It answers one question for other HCG
products: *is this request coming from a known, trusted machine, and does that machine qualify for this operation?*

It is not a governance authority. People are authenticated by HCG Connect. Their permissions come from ERP App Access.
Ultimate authority stays with the Executive Control Center.

## Who decides what

| Question | Decided by | HCG UEM's role |
|---|---|---|
| Who is this person? | **HCG Connect**: an ES256 access token from the managed OAuth issuer | Verifies the token. Never issues one. |
| May this person do this? | **ERP App Access** through `eco_check_access` (`POST /api/public/ecosystem/v1/check`, the caller's own token) | Calls it, fails closed, never overrides it |
| Is this machine the enrolled machine? | **HCG UEM**: proof of possession of the registered private key | Owns this |
| Is the machine eligible for this operation? | **HCG UEM Policy Engine**, using an approved trust catalog and policy set | Owns this. Changes require independent approval. |
| Who may change trust and policy? | **Executive Control Center** administrators holding central permissions, with independent approval | Enforces approvals and audits them |
| Who owns the machine organisationally? | **HCG ERP** (organisations); device ownership is recorded by subject UUID and organisation UUID | Records references. Never invents organisations. |
| May a product feature be used? | **App Access** (product-specific) | Supplies device evidence only |
| Endpoint security observations | **HCG Sentinel** / **HCG System Tester** (future evidence channels) | Records them with their provenance |
| Machine-to-machine pairing with a server | **HCG Server** Device Link | Same key and fingerprint rules. Not duplicated. |

## The twelve components

They are internal parts of one governed product. Each is a Go package with its own tests.

| # | Component | Implementation | Notes |
|---|---|---|---|
| 1 | **HCG UEM Core** | `internal/core` | Orchestrates everything. Every public method authorizes itself. |
| 2 | **HCG UEM Service** | `cmd/hcg-uem`, `internal/config` | Single binary, stdlib only, config `hcg.uem.config/1` |
| 3 | **Device Registry** | `internal/registry`, `contracts/v1.Device` | Atomic JSON store today; `registry.Store` is the seam for PostgreSQL |
| 4 | **Policy Engine** | `internal/policy`, `internal/trust`, `internal/posture` | A pure function: default deny, explicit deny precedence |
| 5 | **Enrollment Service** | `internal/core/enroll.go` | Pluggable methods, proof of possession, one-time codes |
| 6 | **Credential Authority Interface** | `internal/devcrypto`, credential lifecycle in core | Public keys only. Algorithm, expiration and rotation policy. Attestation providers plug in here. |
| 7 | **Administrative Control Center** | `console/` (development) + `docs/ADMIN-CONTROL-CENTER.md` (ECC extension) | The production surface is an ECC extension, pending approval |
| 8 | **HCG UEM API** | `internal/api` | `/v1/...`, see `docs/API.md` |
| 9 | **HCG UEM SDK** | `sdk/go/uem` (Go); Swift `HCGUEMKit` in the macOS client | Endpoints and relying services |
| 10 | **Endpoint Client** | `clients/macos/HCGUEM` (macOS ARM64 first), `cmd/hcg-uem-devkey` (development) | No privileged agent |
| 11 | **Audit and Recovery System** | `internal/audit` (hash-chained vault), recovery approvals in core | `docs/AUDIT-AND-RECOVERY.md` |
| 12 | **Platform Capability Registry** | `internal/capabilities`, `GET /v1/capabilities/platforms` | `docs/PLATFORMS.md` |

## Interchangeability

Every external dependency sits behind a narrow interface, so any of them can be replaced without touching decisions.

| Seam | Interface | Implementations today | Future |
|---|---|---|---|
| Human identity | `connect.Verifier` | `JWKSVerifier` (HCG Connect), `DevVerifier` (development only) | Another HCG Connect issuer configuration |
| Human authorization | `connect.Authority` | `EcosystemAuthority` (`/check`), `DevAuthority` | A batched or cached central evaluator |
| Persistence | `registry.Store` | `FileStore`, `MemStore` | PostgreSQL (schema in the roadmap) |
| Device keys (client side) | `uem.Signer` (Go), `DeviceSigner` (Swift) | Software, Secure Enclave | TPM 2.0, Android Keystore/StrongBox, HSM, secure elements |
| Enrollment method | `EnrollmentMethod` + codes | manual admin, HCG Connect, one-time code, QR, native client, server, VM | certificate-based, embedded provisioning |
| Attestation | `Credential.Attestation` / `KeyAssurance` | none (claims are recorded as claims) | Apple MDA, Android key attestation, TPM quotes |
| Posture evidence | provenance-tagged `Observation` | device self-report, admin confirmation | Sentinel / System Tester / MDM channels |
| Endpoint management | Capability registry + provider interfaces (`docs/PLATFORMS.md`) | — | Apple MDM, Windows management, Android Enterprise |

## Technology evaluation

| Option | Decision | Reason |
|---|---|---|
| Go, standard library only | **Chosen** for the service and SDK | Same language, layout (`cmd/`, `internal/`, `contracts/v1`) and conventions as HCG Server. Small supply-chain surface. All cryptography from `crypto/*`. |
| TypeScript inside `hakmicapitalgroup` | Rejected as the service host | That would modify production auth infrastructure, and it couples machine identity to the website deploy. The ECC *extension* is still planned there, after approval. |
| PostgreSQL (Supabase) for storage | Deferred | Needs founder-approved SQL in the central project. The JSON store meets 0.1.0-dev scale. The `Store` interface keeps the swap mechanical. |
| ECDSA P-256 (ES256) | **Chosen** | It is the only curve the Secure Enclave generates. It is also supported by TPM 2.0, Android StrongBox, common secure elements, HCG Connect JWKS and HCG Server. |
| Ed25519 | Not enabled | Not supported by the Secure Enclave or most TPMs. The algorithm policy can add it for software-only device classes later. |
| SwiftUI + CryptoKit for macOS | **Chosen** | Matches HCG Server's macOS app and System Tester (SwiftUI, SPM, XCTest) |

## Request flow (device-aware native operation)

```
 Person ── HCG Connect PKCE ──▶ access token (aud=authenticated, client_id)
   │
   ├─▶ POST /v1/device-auth/challenges {deviceId, operation, audience}      (bound to sha256(token))
   │       ◀── {challengeId, nonce, sessionBinding, expiresAt (60 s)}
   ├─▶ device signs hcg.uem.proof/1 with its non-exportable key
   ├─▶ POST /v1/device-auth/verify {challengeId, credentialId, signature}
   │       HCG UEM: consume challenge → verify signature → lifecycle + credential
   │                → posture/eligibility → emergency restrictions
   │                → eco_check_access (caller's token; fresh for privileged rules)
   │                → Policy Engine (intersection, explicit deny)
   │       ◀── Decision {allowed, reasons, contextId (≤ 15 min, often single-use)}
   └─▶ Product backend: POST /v1/contexts/introspect {contextId, operation}  (same token)
           HCG UEM re-evaluates everything live ──▶ allowed | denied
           Product then authorizes its own operation server-side (App Access)
```

## Data model summary

The `Device` record (`contracts/v1/contracts.go`) holds:

- the immutable HCG Device ID (`hcgd_` plus 128 random bits);
- descriptive metadata;
- the classification and lifecycle state, with a transition history (actor, reason, time, evidence);
- credentials (public key, fingerprint, claimed protection, key assurance, attestation status, expiry, end reason);
- provenance-tagged posture and compliance;
- device permissions (allow/deny, expiring);
- supporting metadata (serials, MACs), which is *never proof*;
- a per-device revision.

Records are never deleted. Retirement and revocation preserve history, and key fingerprints are remembered forever so a
key can never be enrolled twice.
