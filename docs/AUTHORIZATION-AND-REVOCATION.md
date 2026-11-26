# Central Authorization, Device Permissions, Session Binding and Revocation

## Authorization model

Every privileged decision is made server-side by `policy.Set.Evaluate`, a pure function, called from `core.decide`.
Client-side buttons, hidden fields and client claims authorize nothing.

The inputs to each decision are:

| Input | Source |
|---|---|
| Authenticated human identity | HCG Connect access token, ES256/JWKS-verified |
| Human roles and permissions, organisation membership | ERP App Access via `eco_check_access` (`/check`), using the caller's own token |
| Verified device identity | `hcg.uem.proof/1` proof against a registered credential |
| Device lifecycle and credential validity | Live registry record |
| Trust classification and eligibility | The trust catalog, re-checked live (VM, jailbreak, experimental, key assurance, posture age, compliance) |
| Device-specific permissions | `Device.Permissions` (allow or deny, optionally expiring) |
| Product-specific policies | `policy.Rule` for the operation |
| Environment | The deployment environment, compared with the rule's allowed environments |
| Security posture | Provenance-aware requirements (`posture.Requirement`) |
| Step-up authentication | `aal` claim. HCG Connect issues none today, so rules that need step-up **always deny** |
| Required approvals | `RequireApproval` |
| Emergency restrictions | Active restrictions (scope: all, product, operation, classification, device, group, organisation) |

### Rules of evaluation

1. **Default deny.** An operation with no rule is refused.
2. **Explicit deny precedence.** Every failed condition adds a `Reason`. Any reason refuses. Nothing overrides a deny,
   and there is **no founder, owner or role bypass** anywhere in the code.
3. **Intersection.** When a rule needs a human and a device, both must pass independently. A device permission never
   expands the human's permissions; the central check is still required. A central permission never substitutes for a
   device proof.
4. **Exact classifications.** There is no "tier ≥ N" logic.
5. **Own device.** `requireOwnDevice` means the device's `owner` must equal the person's HCG Connect subject.
6. **Organisation boundary.**
   - Administrative operations are authorized centrally **only** in the configured `adminOrganization`. A
     caller-supplied `HCG-UEM-Organization` header never moves administrative authority to another organisation.
     Tenant-scoped administration is a roadmap item.
   - Other operations are authorized in the device's organisation. A device from a different organisation than the
     caller's is refused (`organization_mismatch`).
7. **Emergency restrictions** deny everything they match, except inspecting and lifting restrictions
   (`policy.RestrictionExempt`). A restriction can therefore never lock administrators out of undoing it. Lifting still
   needs central permission and an administrative device proof.

### Founder scenario

This is implemented as tests (`internal/policy` `TestFounderScenario`, `internal/core`
`TestEndToEndFounderSovereignScenario`). Example rule:
`example.erp.governance.critical → allowedClassifications [sovereign], requireCentral, onlineCheck, requireCompliance`.

| Situation | Result |
|---|---|
| Founder signs into HCG ERP from an **unregistered** computer | Ordinary functionality is unaffected (HCG UEM is not consulted). The critical operation is **denied** (`device_proof_required`). Knowing the Sovereign Device's ID does not help: the proof fails. |
| Founder on the **registered Sovereign Device**, no central permission | **Denied**: no founder bypass |
| …with permission, but posture stale or not compliant | **Denied** (`posture_stale` / `not_compliant`) |
| …with permission, fresh compliant posture, valid proof | **Eligible.** A single-use 1-minute context is issued. The product introspects (fresh central check) and then authorizes its own operation. |
| …with a rule that requires step-up | **Denied** (`step_up_required`) until HCG Connect issues `aal2` |
| Founder on an **Administrative** device for a Sovereign-only rule | **Denied**: classifications are not implied |

## Device-specific permissions

`Device.Permissions` entries are `{capability, product?, effect: allow|deny, expiresAt?, reason}`.

- A rule with `deviceCapability` needs a live `allow` for that capability.
- Any matching `deny` refuses. `*` denies everything on the device, and a wildcard can **only** deny.
- Group-level restrictions use emergency restrictions with scope `group`.

### Capability categories (PROPOSED, not central permissions)

These are HCG UEM **capability categories**: `admin.interfaces`, `infrastructure.manage`, `release.prepare`,
`release.publish`, `security.policy`, `ai.admin`, `build.execute`, `diagnostics.remote`, `evidence.access`,
`finance.admin`, `environment.development`, `environment.production`, `hardware.experimental`, `m2m.communicate`.

They are free-form device capability labels. They are **not** central App Access permission identifiers, and they
grant nothing by themselves. Mapping them to authoritative central permissions waits for the founder to register
features (`docs/FOUNDER-DECISIONS.md`, decision F3).

### Central feature mapping

Every HCG UEM operation that needs a central permission is mapped in configuration (`features`):
operation → `{productId, featureKey}`.

- Production ships with **no mappings**. Every administrative operation therefore returns `permission_not_configured`.
- The development configuration uses **PROPOSED** names: product `hcg.uem`, features `uem.*`.

## Session binding

| Binding | Mechanism |
|---|---|
| Session ↔ device | Each challenge and context records `sha256(access token)` and the subject. Proofs sign that hash. Contexts only introspect with the same token. |
| Credential ↔ device | A credential belongs to exactly one Device ID. Its fingerprint is registered forever. |
| Context ↔ operation | A context is valid only for the operation it was issued for |
| Context ↔ state | A context records the global policy revision and the device's revision. Any change to trust, assignment, credentials, permissions, lifecycle, catalog, policy or restrictions invalidates it. |

### What expires or revokes what

| Event | Effect |
|---|---|
| User session expires | The token fails verification. Contexts can no longer be introspected (the token is required). |
| Device credential expires | Next proof → `credential_rotation_required` |
| Device suspended / quarantined / revoked | Device revision bumped, live contexts dropped, pending challenges deleted. Next check refused. |
| User permission revoked (App Access) | The next fresh central check refuses. Online-check rules see it at once; cached checks within ≤ 60 s. |
| Device permission revoked | Device revision bumped, contexts dropped |
| Emergency restriction | Policy revision bumped, **all** contexts dropped, every matching decision denied |

## Revocation latency

The design avoids long-lived JWT claims. HCG UEM issues **no tokens at all**: a context is an opaque server-side
reference that is re-evaluated on every introspection.

| Path | Latency bound | How it is achieved |
|---|---|---|
| Privileged rules (`onlineCheck: true`; all admin rules) | **0 after the revocation commits.** The next introspection or decision sees it. | Live registry read and **uncached** central check on every use |
| Non-privileged contexts | **0 for HCG UEM state** (device revision check). Central App Access changes take ≤ 60 s (allow cache) and ≤ 10 s (deny cache). | |
| Measured | Revoke → denial in **~0.25 ms** in-process (`TestRevocationIsImmediateForOnlineChecks` logs it). Over HTTP this is one round trip. | |
| HCG Connect session ended | Depends on the access-token lifetime (the provider has no revocation endpoint). HCG UEM cannot shorten it, but the **central check** (`getUser`) rejects ended sessions on its next call. | |

### Network partitions and outages

- **HCG UEM unreachable from a product:** the product cannot introspect. It **must refuse** privileged operations. The
  SDK returns `Allowed: false` with the error.
- **Central App Access unreachable from HCG UEM:** `hcg_unavailable`. Every rule that maps a feature is **denied**.
  Outages are never cached.
- **HCG Connect JWKS unreachable:** cached keys are used for up to 10 minutes. After that, verification fails
  (`hcg_connect_unavailable`).
- **Offline devices:** they cannot receive revocation, and HCG UEM never claims they do. Revocation is enforced at the
  service: an offline device's next proof is refused. Products that work offline must not grant privileged operations
  without a fresh introspection. Offline grace periods would need an explicit founder decision (the same position as
  `hcg-authorization-contract.md:36`).
- **HCG UEM restart:** challenges and contexts are lost. Clients re-authenticate. This fails safe.

**Privileged operations fail closed whenever current trust cannot be established.**
