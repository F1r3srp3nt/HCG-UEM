# HCG UEM: Decisions Awaiting Founder Approval

Everything below is **prepared but not applied**. HCG UEM 0.1.0-dev changes no production authentication,
authorization or security infrastructure. Until these decisions are made, a production deployment refuses every
signed-in request (`hcg_connect_not_configured`) and every administrative operation (`permission_not_configured`).
That is deliberate.

| # | Decision | Affects | Prepared artefact | Rollback |
|---|---|---|---|---|
| F1 | **Register `hcg.uem` as a planned product, with its administrative features disabled** | ERP App Access (hakmicapitalgroup) | `docs/proposals/registry-proposal.sql` | The DELETE statements in that file |
| F2 | **Issue a dedicated HCG Connect public OAuth client for the HCG UEM macOS client** (platform `macos`, environment `development` first). Redirect proposal: `com.hakmicapitalgroup.hcguem.client://oauth2/callback`; the provider needs a scheme *with host*. Do **not** reuse another app's client. | HCG Connect, `eco_app_integrations` via "Dedicated app login registration" | `clients/macos/HCGUEM/README.md` | Delete the client registration |
| F3 | **Map HCG UEM operations to central features.** Choose the feature keys (F1 proposes `uem.*`) and grant them to named administrators through `eco_member_feature_grants`. Decide which device capability categories (`AUTHORIZATION-AND-REVOCATION.md`) should become central permissions. | App Access grants; HCG UEM `features` configuration | `config/development.example.json` shows the shape | Remove grants and mappings |
| F4 | **Add the HCG UEM panel to the Executive Control Center** (`/erp`, `execOnly`, section Security) | hakmicapitalgroup ERP UI | `docs/ADMIN-CONTROL-CENTER.md` | Remove the view entry |
| F5 | **Deploy at `uem.hakmicapitalgroup.com`.** Decide hosting, TLS termination (`trustProxyHeaders`), backups and off-host audit shipping. | Infrastructure | `config/production.example.json`, `AUDIT-AND-RECOVERY.md` | Stop the service |
| F6 | **Separation of duties for Sovereign devices.** The approver must be neither the requester nor the device owner. A founder-owned Sovereign Device therefore needs a second authorized administrator to approve it and to confirm its hardware key. If HCG has only one executive, choose: (a) appoint a second approver; (b) a documented ceremony with an external witness; or (c) accept a weaker rule. **(c) is not recommended and would be an explicit, audited policy change.** | Trust catalog / approvals | `TRUST-AND-LIFECYCLE.md` | — |
| F7 | **Anchor the Audit Vault head in `eco_audit`** periodically, for independent tamper evidence | ERP audit | `AUDIT-AND-RECOVERY.md` | Stop anchoring |
| F8 | **Sovereign key assurance.** It is `hardware_admin_confirmed` today, because no attestation provider exists. Decide whether to require `hardware_attested` once Apple Managed Device Attestation (MDM) or another provider is available, and whether Sovereign devices must be MDM-supervised. | Trust catalog | `DEVICE-IDENTITY-AND-ENROLLMENT.md` | Catalog change via approval |
| F9 | **Step-up authentication.** HCG Connect issues no `aal`/`amr`. Rules that need step-up therefore always deny. Decide whether to enable MFA in HCG Connect. | HCG Connect | — | — |
| F10 | **Offline grace.** No offline authorization is granted. Decide if any product may work offline, for which operations, and for how long. | Policies | `AUTHORIZATION-AND-REVOCATION.md` | — |
| F11 | **JWT algorithm.** HCG UEM, like HCG Server and Nexus, accepts ES256 only. hakmicapitalgroup docs mention "RS256/ES256". Confirm the issuer's algorithm. | HCG Connect | `DISCOVERY.md` §6 | — |
| F12 | **ERP device inventory linkage.** ERP has no device or asset tables. Decide whether ERP should own inventory records that reference HCG Device IDs. | HCG ERP | — | — |
| F13 | **First-administrator bootstrap ceremony.** `hcg-uem -bootstrap-approve` lets the host operator approve the first Administrative Device. Decide who may perform it (proposed: the founder, on the production host, with a witness), and record it in the founder's own records as well as the Audit Vault. | HCG UEM host | `docs/TRUST-AND-LIFECYCLE.md` | Revoke the device; re-run the ceremony |
| F14 | **Read-only device status for HCG Nexus** (`hcg.uem.device-status/1`, draft). It is refused in production until you have reviewed HCG UEM's security architecture, recovery procedures and central governance. It also needs an HCG Connect client for HCG Nexus (not issued; none is invented). Decide whether reading it needs a central App Access feature, or only the owner's sign-in. | HCG UEM, HCG Nexus, HCG Connect | `docs/integrations/DEVICE-STATUS.md` | Disable `integrations.deviceStatus` |

## How to approve

Reply with the decision IDs (for example, "approve F1 and F2"). Each item is applied separately, recorded in the
relevant audit trail, and verified before the next one proceeds. This follows the same process as
`hakmicapitalgroup/docs/hcg-connect/approvals.md`.
