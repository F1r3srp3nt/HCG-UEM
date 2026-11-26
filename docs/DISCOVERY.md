# HCG UEM — Architecture Discovery (26 November 2026)

This is the mandatory discovery that came before any HCG UEM integration code was written. Every statement below
comes from a repository checked out read-only at the commit shown. Nothing in those repositories was modified.
When something was looked for and not found, this document says **NOT FOUND**. HCG UEM does not invent a substitute.

## Repositories inspected

| Repository | Commit | Access | Role for HCG UEM |
|---|---|---|---|
| `F1r3srp3nt/hakmicapitalgroup` | `57d05ac` | private, attached read-only | **Central platform**: HCG Connect identity registry, ERP (`/erp` = Executive Control Center), App Access, HCG Ecosystem, AI Centre, audit |
| `F1r3srp3nt/HCG--Connect` | `9d53906` | private, read-only | Near-empty: one `README.md` ("A basic messaging plattform... for now."). The identity layer is **not** here. |
| `F1r3srp3nt/HCG-Server` | `ff08b00` | private, read-only | Device Link `hcg.devicelink/1`, pairing, HCG Connect verifier, M2M mTLS |
| `F1r3srp3nt/HCG-Sentinel` | `55f764f` | public | iOS security diagnostics. Vendored `HCGDeviceLink` |
| `F1r3srp3nt/HCG-Nexus` | `8a328d5` | public | Jailbroken-iOS tweak and app. `HCGConnectVerify`, vendored `HCGDeviceLink` |
| `F1r3srp3nt/HCG-System-Tester` | `3e03d8b` | public | macOS hardware discovery. `hcg.systemtester.inventory/1` |

### Not inspected or not available

| Item | Status |
|---|---|
| A separate repository for HCG ERP, the Executive Control Center, App Access or AI Centre | **NOT FOUND** as separate repositories. All four live inside `hakmicapitalgroup`. |
| A "Native Application Provisioning Studio" | **NOT FOUND** under that name. The real flow is "Dedicated app login registration" (see §3). |
| Live database state: applied grants, real organisation IDs, real feature rows | **Not inspected.** Only migrations and docs were read. HCG UEM assumes nothing about live data. |
| Live managed-auth provider settings: signing algorithm, token lifetimes, MFA | **Not inspected.** HCG Server and Nexus verify ES256 tokens in practice; hakmicapitalgroup docs say "RS256/ES256". |
| Other repositories visible to the account (HCG-One, HCG-Mail, HCG-Terminal, HCG-Payments, etc.) | Not inspected. They are not named in the HCG UEM brief. |

## 1. Human identity: HCG Connect

- **What it is.** "HCG Connect" is the name of the identity and registration layer inside `hakmicapitalgroup`. It is
  built on a managed Supabase GoTrue OAuth 2.1 server ("Managed Cloud OAuth owns native token issuance", `AGENTS.md`).
  There is one identity store and one role store, `public.user_roles` (`docs/hcg-auth-contract.md:7`).
- **Issuer:** `https://qggdyzoydveafkmjgkpq.supabase.co/auth/v1` (`docs/hcg-connect/ai-native-public-config.json:7`).
  - Endpoints: `{issuer}/oauth/authorize`, `/oauth/token`, `/oauth/userinfo` and `/.well-known/jwks.json` (same file, lines 15–18).
  - Public discovery: `GET https://beta.hakmicapitalgroup.com/api/public/lifeos/v1/discovery`.
- **PKCE.**
  - Public clients, `token_endpoint_auth_method: none`, S256 only.
  - Fixed scopes `openid email profile` (`src/lib/app-registration.ts:3`). There are no product scopes.
  - Redirect URIs must match exactly; schemes need a host (`app-registration.ts:8-17`).
  - Use the system browser.
- **Access tokens:** `aud = authenticated`, `role = authenticated`, `sub` = account UUID, plus signed `client_id` and
  `scope` claims (`hcg-auth-contract.md:15`).
- **`amr`, `aal`, MFA, WebAuthn/passkeys:** **NOT FOUND** in docs, source or migrations. Consequences for HCG UEM:
  - Step-up authentication cannot be satisfied today. Rules that require it fail closed.
  - Passkeys are not available as a device signal.
- **Revocation.**
  - Discovery has **no** `revocation_endpoint` and **no** `end_session_endpoint` (`hcg-auth-contract.md:17`).
  - Access tokens stay valid until they expire. Revocation is enforced at the entitlement layer on the next central
    check (`docs/hcg-authorization-contract.md:30-36`).
  - `getUser` rejects tokens whose session has ended.
  - Refresh tokens rotate.
- **Token validation by new resource servers:** verify issuer, JWKS signature, expiry and audience
  (`hcg-auth-contract.md:26`). HCG Server already does this: `internal/hcgconnect/verifier.go:160-238` checks ES256
  only, JWKS cached 10 minutes, `aud`/`role`, UUID `sub`, 60 s leeway, and a trusted `client_id`.
  **HCG UEM reuses these exact rules** (`internal/connect/verifier.go`).
- **DPoP, mTLS-bound tokens, `private_key_jwt`, device-authorization grant:** **NOT FOUND**.

## 2. Human authorization: ERP App Access and HCG Ecosystem

- **Permission registry.**
  - Tables: `app_applications` (`product_id`) and `app_features` (`feature_key`, pattern `^[a-z0-9][a-z0-9._-]{1,80}$`), in `drizzle/migrations/0011_app_allowed_subscriptions.sql`.
  - Evaluator: `app_effective_entitlements(_user, _product)`.
- **Central evaluator:** `eco_check_access(_org uuid, _product text, _feature text)`. The current definition is
  `0083_founder_product_access_and_app_registration.sql:48`. Its layers, in order:
  - product and feature availability;
  - founder access row;
  - org membership;
  - org active;
  - per-member grant for `operational` features;
  - licence (`revoked`, `expired`, `not_licensed`);
  - for internal orgs, App Access entitlements.
- **External services call** `POST /api/public/ecosystem/v1/check {org_id, product_id, feature_key}` with the **end
  user's own token**.
  - `org_id` must be a UUID, otherwise 400.
  - There is no service or machine identity.
  - Only `allowed === true` authorizes; every other result, error or timeout fails closed (`shared-product-access-handoff.md:163,193`).
  - HCG Server's `Authority.Check` (`internal/hcgconnect/erp.go:148`) is the working precedent. **HCG UEM follows it** (`internal/connect/authority.go`).
- **Roles.** Enum `app_role` = admin, staff, system_admin, owner, superuser, client. "Executive" is the function
  `is_executive` (owner OR system_admin). The owner check is `eco_is_owner` / `eco_require_owner`.
- **Separation of duties.** `erp_decide_request` raises "You cannot decide your own request"
  (`0009_erp_core.sql:97`). NQ applies "Independent approver required" (`0061:79`). **HCG UEM applies the same rule**
  to every approval, and also refuses approval by the device's owner.
- **Executive Control Center.** This is `/erp` (`src/routes/_authenticated/erp.tsx`), titled "HCG Executive Control
  Center" for executives. Modules are added as `VIEWS` entries, server functions and SQL RPCs.
- **Audit.**
  - Append-only via triggers: `nq_audit` (`nq_audit_immutable`, 0061:31) and `leg_audit`.
  - `eco_audit` is written only via `eco_log` / `eco_submit_audit`.
  - Hash chaining: **NOT FOUND**. HCG UEM adds it in its own Audit Vault.
- **Device, asset, hardware or equipment tables in ERP:** **NOT FOUND**. Device ownership therefore references HCG
  Connect subjects and `eco_organizations` IDs only. ERP inventory integration is a proposal.
- **AI Centre.**
  - Owner-only and non-executing; `execution_authorized` is always false.
  - "AI models must not call ERP administrative interfaces" (`docs/hcg-ai-central-governance-integration.md:151`).
  - **HCG UEM gives AI no access.**

## 3. Application registration ("Native Application Provisioning Studio")

- **The real flow.** It is called "Dedicated app login registration":
  - UI: `src/components/AppRegistrationSetup.tsx`, mounted at `/erp/integrations/$product`.
  - Server: `registerAppClient` in `src/lib/app-registration.ts:60-90`, which calls the provider's admin OAuth API.
  - Binding: Owner-only `eco_app_oauth_review` (`0083:95`), which allows platforms `web|ios|android|macos|desktop`. It
    calls `eco_set_integration_auth`.
- **Statuses.** Integrations go through `not_configured → pending_approval → configured_untested → verified_*`.
  A `verified_*` status requires evidence (`0068_integration_auth_config.sql`).
- **Issued clients observed.** Examples include Sentinel `f25ff9ee-…`, HCG AI iOS `f883ee38-…`, Store, Executable
  Maker and LifeOS.
- **HCG UEM client:** **NOT ISSUED.** **`hcg.uem` product:** **NOT REGISTERED.** `shared-product-access-handoff.md:225`
  says product IDs must be requested from the registry first. Consequences:
  - HCG UEM ships with an empty `trustedClients` list and an empty `features` map for production. It therefore fails closed.
  - The required registrations are proposed in `docs/proposals/` and `docs/FOUNDER-DECISIONS.md`.

## 4. Machine identity already in the ecosystem: HCG Server Device Link

- **`hcg.devicelink/1`** (`HCG-Server/docs/DEVICE-LINK.md`, `internal/devicelink/*`):
  - ECDSA P-256 installation keys. The fingerprint is the lowercase hex SHA-256 of the DER SPKI.
  - Ten-line signed canonical requests with timestamp and nonce, `sha256(accessToken)` and `sha256(body)`, sent with the
    HCG Connect token. Then an ERP `/check`.
  - Owner approval of each pairing.
  - Irreversible revocation.
- **Pairing codes:**
  - 256-bit secret, stored as SHA-256 with a context prefix.
  - Single use; 10 minutes default, 1 hour max.
  - 5 bad attempts cancel the code (`internal/pairing/pairing.go`).
- **Gaps HCG UEM fills:**
  - The nonce cache is in memory. HCG UEM uses server-issued single-use challenges instead.
  - No posture contract.
  - No trust tiers.
  - The Swift `HCGDeviceLink` compiles Secure Enclave **out on macOS**. HCG UEM's macOS client uses it.
  - `keyKind` is never sent to the server. HCG UEM records the claim, and never treats it as verified.
- **Reused by HCG UEM:**
  - P-256 only.
  - The same fingerprint rule.
  - The same canonical-string style.
  - The same verifier rules and fail-closed `/check`.
  - Hashed single-use codes with strike limits.
  - Atomic JSON persistence.
- **Not duplicated.** Device Link pairing (installation ↔ server) stays in HCG Server. HCG UEM is the central device
  identity that such pairings can later reference.

## 5. Sentinel, Nexus and System Tester

- **HCG Sentinel is an iOS app**, not a macOS agent.
  - It collects: passcode set, biometry, OS version, data protection class, App Transport Security exceptions,
    rootless-jailbreak visibility (`/var/jb`), and package integrity.
  - Outcomes: Pass / Warning / Needs attention / Information / Not readable.
  - There is **no** privileged helper ("There is no helper here", `Helper/README.md`).
  - HCG UEM's posture vocabulary (`pass|warning|fail|info|unknown`) and keys (`passcode.set`, `biometry.enrolled`,
    `jailbreak.indicators`, …) map onto these.
- **HCG Nexus** is a rootless jailbreak tweak (`/var/jb`) plus an app. It reads hardware model and OS only, never the
  serial or UDID, and receives reports through Device Link. HCG UEM's capability registry therefore lists `ios_jailbroken` as
  *development/research only, never production-administrative*.
- **HCG System Tester** (macOS 14):
  - Produces `hcg.systemtester.inventory/1` with `DataProvenance hardware|synthetic|imported`.
  - Its inventory is "not sent anywhere until Device Link pairing exists".
  - HCG UEM treats inventory as **supporting metadata only**. It is never identity proof.
- **App Attest, DeviceCheck, SMJobBless, MDM:** **NOT FOUND** in any of the three.

## 6. Conflicts and stale evidence found

| Finding | Detail |
|---|---|
| Sentinel callback URI | `HCG-Server/docs` and the 16 Nov handoff say Sentinel is absent and propose `com.hcg.sentinel://auth/callback`. `sentinel-registration.md` (21 Nov) records it registered with `com.hcg.sentinel://oauth2/callback`. The later document is treated as current. |
| Device Link registry proposal | `docs/hcg-server/registry-review.sql` is unapplied. Its "Part B" per-member grants already exist as `eco_member_feature_grants`. |
| JWT algorithm | Docs say "RS256/ES256"; HCG Server and Nexus verify ES256 only. HCG UEM accepts ES256 only, matching the working verifiers. If the provider ever issues RS256, HCG UEM refuses it. That is safe, but needs a follow-up decision. |

## 7. What HCG UEM therefore does NOT do

- It does not authenticate people, issue user tokens, or run a parallel login.
- It does not create roles or decide human permissions.
- It does not modify `hakmicapitalgroup`, HCG Server, Sentinel, Nexus or System Tester.
- It does not apply SQL, register OAuth clients, or create App Access features. All of these are proposals awaiting
  founder approval (`docs/FOUNDER-DECISIONS.md`).
- It does not invent client IDs, permission identifiers, endpoints or schemas. Names under `hcg.uem` / `uem.*` are
  marked **PROPOSED** wherever they appear.
