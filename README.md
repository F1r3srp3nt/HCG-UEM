# HCG UEM — Unified Endpoint Management

**Human Identity. Machine Identity. Central Authority.**

Hakmi Capital Group · version `0.1.0-dev` · proposed service domain `uem.hakmicapitalgroup.com`

> HCG MUST RECOGNIZE BOTH THE HUMAN AND THE MACHINE. EVERYTHING IS INTERCHANGEABLE.

HCG UEM is the shared device identity, device trust, enrollment, posture and endpoint lifecycle layer for the HCG
ecosystem. It gives every enrolled machine a cryptographic identity, and lets every HCG product ask a single question:
*is this request coming from a known, trusted machine that qualifies for this operation?*

HCG UEM is **not** an independent governance authority.

| Concern | Owner |
|---|---|
| People and sessions | HCG Connect |
| Permissions | ERP App Access |
| Ultimate authority | Executive Control Center |

HCG UEM consumes all three, and fails closed whenever it cannot reach them.

## Status

| Area | State |
|---|---|
| Architecture discovery of the real HCG repositories | Done: [`docs/DISCOVERY.md`](docs/DISCOVERY.md) |
| HCG UEM Service (Go, stdlib only) with registry, lifecycle, trust catalog, policy engine, enrollment, device proofs, contexts, posture, approvals, emergency controls, recovery and Audit Vault | Implemented and tested |
| HCG Connect verifier (ES256/JWKS) and App Access `/check` adapter | Implemented; same rules as HCG Server |
| Go SDK, development CLI, development console | Implemented |
| macOS (ARM64) native client: SwiftUI + Secure Enclave | Source in `clients/macos/HCGUEM`; first compile happens in macOS CI |
| Production use | **Blocked by design** until founder decisions F1–F4 ([`docs/FOUNDER-DECISIONS.md`](docs/FOUNDER-DECISIONS.md)): no HCG UEM client has been issued and no `hcg.uem` features are registered |

## Quick start (development)

```bash
./scripts/test.sh                                   # gofmt, vet, race tests, console syntax
go build -o bin/ ./cmd/...
./bin/hcg-uem -config config/development.example.json   # http://127.0.0.1:7700/console/

# 1. The first administrator requests an Administrative Device (approval-gated).
#    -dev-claim-hardware is a DEVELOPMENT-ONLY stand-in for a Secure Enclave key.
./bin/hcg-uem-devkey enroll -token dev-admin-a -name "Admin A workstation" -class administrative -dev-claim-hardware -out a.dev.json

# 2. One-time host bootstrap ceremony: stop the service, approve the FIRST administrative device, restart.
./bin/hcg-uem -config config/development.example.json -bootstrap-approve list
./bin/hcg-uem -config config/development.example.json -bootstrap-approve <apr_…> -operator "Your Name" -reason "first administrator"
./bin/hcg-uem -config config/development.example.json &

# 3. Administrative devices need fresh compliant posture; then any enrolled device can prove itself.
./bin/hcg-uem-devkey posture -device a.dev.json -token dev-admin-a -dev-baseline
./bin/hcg-uem-devkey enroll  -token dev-employee -name "Employee laptop" -out e.dev.json
./bin/hcg-uem-devkey prove   -device e.dev.json -token dev-employee -op uem.device.authenticate
```

Every later administrative device, including admin B's, is approved through the API by an existing administrator.
The bootstrap is refused as soon as any administrative device exists, refused for Sovereign devices, and refused
while the service holds the data directory.

In the console, paste the development token `dev-admin-a`. Some actions require a device proof. For those, the console
shows a challenge ID; confirm it with:

```bash
./bin/hcg-uem-devkey confirm -device a.dev.json -token dev-admin-a -challenge <challengeId>
```

Paste the returned `contextId` back into the console. Development identities are listed in
[`config/README.md`](config/README.md).

## Repository layout

```
cmd/hcg-uem/            HCG UEM Service
cmd/hcg-uem-devkey/     development endpoint CLI (software key; refuses production)
contracts/v1/           wire contracts (hcg.uem.proof/1, hcg.uem.posture/1, …)
internal/core/          HCG UEM Core: enrollment, device auth, approvals, administration
internal/policy/        Policy Engine (default deny, explicit deny precedence, intersection)
internal/trust/         configurable trust classification catalog
internal/lifecycle/     device lifecycle state machine
internal/posture/       posture provenance, freshness, compliance, data-minimisation allow-list
internal/devcrypto/     ES256 credentials, fingerprints, canonical proof format
internal/connect/       HCG Connect verifier + ERP App Access authority (+ development stand-ins)
internal/audit/         hash-chained Audit Vault
internal/capabilities/  Platform Capability Registry
internal/registry/      persistence (atomic JSON; PostgreSQL seam)
internal/api/           HTTP API v1
sdk/go/uem/             Go SDK (endpoints and relying services)
console/                development administrative console (embedded)
clients/macos/HCGUEM/   native macOS client (SwiftUI, Secure Enclave)
testdata/vectors/       cross-language proof test vectors
docs/                   architecture, security and governance documentation
```

## Documentation

| Topic | Document |
|---|---|
| What exists in HCG today, and what does not | [DISCOVERY](docs/DISCOVERY.md) |
| Components, governance split, technology choices | [ARCHITECTURE](docs/ARCHITECTURE.md) |
| Trust classifications and lifecycle | [TRUST-AND-LIFECYCLE](docs/TRUST-AND-LIFECYCLE.md) |
| Keys, enrollment, `hcg.uem.proof/1`, DPoP/mTLS/WebAuthn evaluation | [DEVICE-IDENTITY-AND-ENROLLMENT](docs/DEVICE-IDENTITY-AND-ENROLLMENT.md) |
| Authorization, device permissions, sessions, revocation latency, outages | [AUTHORIZATION-AND-REVOCATION](docs/AUTHORIZATION-AND-REVOCATION.md) |
| Posture and compliance | [POSTURE](docs/POSTURE.md) |
| Platform capability matrix and MDM providers | [PLATFORMS-AND-MDM](docs/PLATFORMS-AND-MDM.md) |
| Executive Control Center extension | [ADMIN-CONTROL-CENTER](docs/ADMIN-CONTROL-CENTER.md) |
| Audit Vault and recovery | [AUDIT-AND-RECOVERY](docs/AUDIT-AND-RECOVERY.md) |
| HTTP API | [API](docs/API.md) |
| Threat model | [SECURITY](docs/SECURITY.md) |
| Read-only device status for HCG Nexus (draft, not in production) | [integrations/DEVICE-STATUS](docs/integrations/DEVICE-STATUS.md) |
| Approvals needed | [FOUNDER-DECISIONS](docs/FOUNDER-DECISIONS.md) |
| Roadmap | [ROADMAP](docs/ROADMAP.md) |

## Non-negotiables enforced in code

- Possessing an HCG Device ID proves nothing. Every decision needs a signature from the registered, non-exported key.
- Private keys never reach HCG UEM. Only public keys, fingerprints and evidence are stored.
- A device cannot classify itself or grant itself permissions.
- A classification is eligibility, never a grant. There is no "higher tier implies lower tier".
- Human and device checks are intersected. There is explicit deny precedence, and no founder or owner bypass.
- Trust expansion needs an independent approver, who can be neither the requester nor a current or past device owner.
- Administrative mutations need a device whose own classification was independently approved (Administrative or
  Sovereign), so a stolen HCG Connect token alone is never enough.
- Revoked credentials never become valid again. Recovery enrolls a new key after approval.
- Privileged decisions are re-evaluated live. HCG UEM issues no long-lived tokens, and fails closed.
- Self-reported posture is never treated as verified evidence.
