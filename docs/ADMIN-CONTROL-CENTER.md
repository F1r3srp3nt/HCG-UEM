# HCG UEM Administrative Control Center

## Where it lives

The production administrative surface is an **extension of the HCG Executive Control Center**. That is `/erp` in the
`hakmicapitalgroup` platform: `src/routes/_authenticated/erp.tsx`, whose `VIEWS` registry carries `ownerOnly` /
`execOnly` / `section` flags.

The extension is **proposed, not applied**. Adding it changes a production administrative surface, so it waits for
founder approval (`docs/FOUNDER-DECISIONS.md`, decision F4).

Until then, `console/` provides a development console served by the HCG UEM Service at `/console/`. It talks only to
the HCG UEM API with the operator's own HCG Connect token, and it grants nothing itself.

## Proposed ECC integration (prepared, not applied)

| Piece | Proposal |
|---|---|
| ERP view | `VIEWS` entry `{ key: 'uem', label: 'Endpoint Management', section: 'Security', execOnly: true }`, rendering `src/components/erp/UemPanel.tsx` |
| Server functions | `src/lib/uem.functions.ts`, built with `createServerFn().middleware([requireSupabaseAuth])`. They forward the **caller's own** access token to the HCG UEM API (`https://uem.hakmicapitalgroup.com/v1/admin/*`). No service key and no token relay to other parties. |
| Device proofs from the browser | The cross-session confirmation flow (`docs/DEVICE-IDENTITY-AND-ENROLLMENT.md` §4): the panel shows a challenge ID; the administrator confirms it on their enrolled device with the HCG UEM client |
| Permissions | App Access features under the proposed product `hcg.uem` (`docs/proposals/registry-proposal.sql`), all created **disabled** |

## Sections

| Section | 0.1.0-dev development console | API |
|---|---|---|
| Command Center | Live overview and pending approvals | `GET /v1/admin/overview` |
| Device Registry | Live | `GET /v1/admin/devices` |
| Enrollment Requests | Enrollment approvals, issuing and revoking codes | `/v1/admin/approvals`, `/v1/admin/enrollment-codes` |
| Trust Classifications | Catalog view; propose changes (independent approval) | `/v1/admin/governance`, `/proposals` |
| Device Profiles | Full profile, history, actions | `GET /v1/admin/devices/{id}` |
| Device Groups | Derived from assignments | `POST …/assignment` |
| Product Access | Policy rules and central feature mappings | `/v1/admin/governance` |
| Security Posture | Compliance overview; per-observation provenance | |
| Compliance Policies | Read-only (changes are a roadmap item) | |
| Credential Management | All credentials; confirm hardware; revoke | `POST …/credentials/{cred}` |
| Certificate Management | **Planned**: no certificate authority exists | — |
| Session Management | Live contexts; revoke by subject or device | `/v1/admin/sessions` |
| Quarantine Center | Suspended, quarantined and rotation-required devices; release needs approval | `POST …/transition` |
| Revocation Center | Revoked and retired devices | |
| Remote Diagnostics | **Planned**: needs a separately approved privileged component | — |
| Emergency Controls | Activate (no device proof), lift (device proof) | `/v1/admin/restrictions` |
| Audit Vault | Records and hash-chain verification | `/v1/admin/audit`, `/verify` |
| Recovery Center | Recovery and reactivation approvals | `POST …/recovery` |
| Platform Capability Registry | Live | `GET /v1/capabilities/platforms` |
| Ecosystem Integrations | Status of each integration | static |
| Development Roadmap | Static | static |

## Safeguards

- **Reads** need a central permission and an online check.
- **Mutations that can expand or restore access** need a central permission, an online check, and a device proof from
  the administrator's own **Administrative or Sovereign** device. Both classifications require independent approval.
  The proof yields a single-use, 2-minute context for exactly that operation. The first administrative device is
  approved by the one-time host bootstrap ceremony (decision F13).
- **Lock-down actions** need a central permission only, so that an incident can be contained even if the
  administrator's device is unavailable. These are emergency activation and session revocation. They can only remove
  access.
- **Irreversible actions** need a typed confirmation: retire, revoke, and credential revocation.
- **Trust expansion needs an independent approval:**
  - Administrative and Sovereign enrollment;
  - classification changes;
  - release from quarantine;
  - recovery;
  - catalog and policy changes.

  The approver can be neither the requester nor the device owner.
- Everything is written to the hash-chained Audit Vault.
