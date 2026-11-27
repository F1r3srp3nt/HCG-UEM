# HCG UEM Security Model

## Assets

1. Device private keys. These are never held by HCG UEM.
2. The registry's binding of public keys to HCG Device IDs, classifications and owners.
3. The trust catalog and policy set.
4. Authorization contexts.
5. The Audit Vault.

## Threats and controls

| Threat | Control | Test |
|---|---|---|
| Attacker knows a Device ID | IDs are public. Every decision needs a signature from the registered key. | `TestEndToEndFounderSovereignScenario` (unregistered computer) |
| Replay of a captured proof | Server-issued single-use 60 s challenges, deleted on first use; proofs bound to session, operation, audience and environment | `TestReplayAndBindingProtection` |
| Proof relayed to another person's session | Challenge bound to the token hash. Cross-session only for the same subject, and the context binds to the requesting session. | `TestReplayAndBindingProtection`, `TestCrossSessionConfirmation` |
| Stolen enrollment code | Short-lived, single-use, person-, category- and environment-bound; 5 strikes revoke it; rate-limited per IP | `TestEnrollmentCodeSafeguards` |
| Enrollment without the key | Proof of possession over the enrollment binding | `TestEnrollmentCodeSafeguards` |
| Device self-classification | The classification comes from the administrator's code; approval needed for higher classes | founder scenario |
| Administrator approving their own request | `self_approval` refusal (same rule as `erp_decide_request`) | founder scenario, `addRule` |
| Owner elevating their own device | `owner_approval` and `owner_confirmation` refusals | founder scenario |
| Founder or owner bypass | No code path skips evaluation; central denial always refuses | `TestFounderScenario` |
| VM or jailbroken device gaining admin rights | Catalog eligibility, checked at enrollment, approval and every decision | `TestVMAndJailbrokenNeverAdministrative`, `TestExplicitDenyPrecedence` |
| Revoked credential reused | Terminal credential states; fingerprint registry forever | `TestRevocationIsImmediateForOnlineChecks`, `TestRotationAndRecovery` |
| Stale authorization after revocation | Live re-evaluation; revision checks; contexts dropped | revocation test |
| Central authority outage | Fail closed; outages are never cached | `TestFailClosedAndEmergency`, `TestEcosystemAuthorityFailsClosed` |
| Forged HCG Connect token | ES256 over JWKS; issuer, audience, role, subject and expiry checks; trusted `client_id` | `TestJWKSVerifier` |
| Dev tokens in production | The config loader refuses development identity mode outside development | `TestUnsafeCombinationsRejected` |
| Spoofed posture | Server-assigned provenance; strict allow-list; body-hash-bound proofs | `internal/posture` tests |
| Audit tampering | Hash chain; verified at startup and on demand | `TestChainDetectsTampering` |
| Revoked pending credential reactivated by a later approval | Only `pending` credentials can complete enrollment. Revoking a pending credential revokes the enrollment. | `TestRegressionRevokedPendingCredentialNeverActivates` |
| Quarantine released via suspended → active | `quarantineHold` plus an episode-bound reactivation approval | `TestRegressionQuarantineReleaseAlwaysNeedsApproval`, `TestRegressionStaleReactivationApproval` |
| Owner un-assigns a device to approve it | Ownership frozen during pending approvals; past owners count as owners | `TestRegressionOwnerCannotApproveAfterUnassigning`, `TestRegressionPastOwnerCannotApprove` |
| Admin of another organisation | Admin operations pinned to `adminOrganization` | `TestRegressionAdminOperationsPinnedToAdminOrganization` |
| Stolen token self-enrolls an "admin device" | Admin mutations require approval-gated classifications | `TestRegressionTokenAloneCannotMakeAdminDevice` |
| Restriction that blocks its own lift | Inspect and lift operations are exempt | `TestRegressionRestrictionCanAlwaysBeLifted` |
| Challenge flood locks out a device | Limits keyed by device and requester; sessions required for human operations | `TestRegressionChallengeFloodCannotLockOutOwner` |
| Random `kid` values amplify JWKS fetches | Unknown-key refetch at most once per 30 s | — |
| Recovery restores a class without its key assurance | Recovery waits for approval when the new key does not meet the class | — |
| Bootstrap misuse | One-time, administrative-only, host-only, data-directory lock, audited | `TestBootstrapIsOneTimeAndAdministrativeOnly` |
| Consumer (e.g. HCG Nexus) treats a status document as trust | `consumerMayAuthorize: false`; UEM-computed `standing`; documents expire (≤ 5 min); owner-only, read-only; draft refused in production | `internal/core/devicestatus_test.go` |
| Malformed or oversized input, unknown fields | `DisallowUnknownFields`, 512 KiB limit, strict ID and key regexes | `TestAPIHardening` |
| Console XSS | DOM building with `textContent` only; strict CSP (`script-src 'self'`); no inline code | — |

## Cryptography

- ECDSA P-256 / SHA-256 throughout, with ASN.1 DER signatures, using Go `crypto/ecdsa`, Apple CryptoKit and the
  platform keystores.
- SHA-256 for fingerprints, code hashes, the audit chain and body binding. Randomness comes from `crypto/rand`.
- **No custom cryptographic algorithms.** The canonical strings are formats, not cryptography.

## Known limitations (0.1.0-dev)

- No attestation verifier, so nothing reaches `hardware_attested`. Sovereign relies on administrator-confirmed hardware
  keys. This needs founder decision F2.
- HCG Connect issues no `aal`, so step-up requirements always deny.
- JSON-file persistence on a single node. Challenges and contexts are in memory, so the service cannot run as multiple
  instances without a shared store. This is on the roadmap: PostgreSQL.
- The audit tail can be truncated by someone with host access. Ship the file off-host (see `AUDIT-AND-RECOVERY.md`).
- Rate limiting is in-memory and per instance.
- The macOS client has not yet been compiled in CI on macOS (see `clients/macos/HCGUEM/README.md`).

## Independent review

An independent review of 0.1.0-dev reported ten findings: five high, three medium and two low. Eight were reproduced
with failing tests. All ten are fixed, and the reproductions are kept as regression tests in
`internal/core/regression_test.go`.

## Reporting

Report vulnerabilities privately to the HCG founder. Do not open public issues for security problems.
