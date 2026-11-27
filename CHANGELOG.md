# Changelog

## 0.1.0-dev — 2026-11-26

First development version of HCG UEM.

- Architecture discovery of `hakmicapitalgroup`, HCG Connect, HCG Server, HCG Sentinel, HCG Nexus and HCG System Tester
  (`docs/DISCOVERY.md`).
- HCG UEM Service (Go, standard library only), with the following components.

  **Device registry and lifecycle**
  - Device registry with immutable random HCG Device IDs, multiple credentials per device, and preserved history.
  - Explicit lifecycle state machine. Every transition records actor, reason, time and evidence. Lifecycle is kept
    separate from connectivity.

  **Trust and policy**
  - Configurable trust classification catalog (tiers 0–5 proposed), changed only through independent approval.
  - Policy engine: default deny, explicit deny precedence, human ∩ device intersection, exact classifications, live
    eligibility checks, emergency restrictions.

  **Enrollment and device authentication**
  - Enrollment with proof of possession, bound to method, code, classification, organisation, category, platform and
    key-protection claim.
  - One-time codes: hashed, single-use, purpose-, environment-, person- and category-bound, rate-limited, revocable.
  - QR payloads.
  - `hcg.uem.proof/1` challenge-response device authentication, with cross-language vectors.
  - Short-lived, single-use authorization contexts with live introspection.
  - Cross-session device confirmation for browser consoles.

  **Credentials, posture and approvals**
  - Credential rotation (Device ID preserved), approved recovery, credential revocation, in-person hardware confirmation.
  - Provenance-aware posture (`hcg.uem.posture/1`), with a data-minimisation allow-list, freshness rules and computed
    compliance.
  - Independent approvals: self-approval and owner-approval are refused.

  **Audit and platforms**
  - Hash-chained Audit Vault, verified at startup and on demand.
  - Platform Capability Registry (macOS, Windows, Linux, iOS, iPadOS, supervised and jailbroken iOS, Android, servers,
    VMs, Raspberry Pi, embedded, microcontrollers).

  **Integrations and tooling**
  - HCG Connect ES256/JWKS verifier and ERP App Access `/check` adapter, both fail-closed.
  - Go SDK, development CLI (`hcg-uem-devkey`), and a development administrative console with all 21 sections.
- Native macOS client source: SwiftUI, CryptoKit Secure Enclave, Keychain, PKCE sign-in, posture collector.
- Founder proposals: registry SQL (unapplied) and decisions F1–F13.
- Draft read-only device-status interface `hcg.uem.device-status/1`, coordinated with HCG Nexus's proposal:
  - UEM computes `standing` and `trustInEffect`; suspension, quarantine and revocation override everything.
  - Classification is resolved only from the trust catalog; unknown keys stay unknown.
  - Reports credential validity and evidence freshness with provenance.
  - Jailbreak and other risk flags only remove eligibility.
  - Owner-only, read-only, with short-lived documents.
  - Refused in production pending founder review (F14).
  - Example documents in `testdata/device-status/`.
- Security hardening from an independent review (10 findings fixed, with regression tests):
  - Revoked pending credentials can no longer be activated.
  - Quarantine hold, with episode-bound reactivation approvals.
  - Separation of duties now covers past owners, and ownership is frozen while an approval is pending.
  - Administrative operations are pinned to the admin organisation.
  - Administrative mutations require Administrative or Sovereign devices, with a one-time host bootstrap ceremony and a
    data-directory lock.
  - Restrictions can always be lifted.
  - Challenge limits are keyed per requester.
  - JWKS refetches are rate-limited.
  - Recovery respects the classification's key assurance.
