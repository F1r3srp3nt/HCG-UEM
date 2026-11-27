# HCG UEM API v1

Base URL (proposed): `https://uem.hakmicapitalgroup.com`. Development: `http://127.0.0.1:7700`.

## Conventions

| Item | Convention |
|---|---|
| Format | JSON in and out. Unknown fields are rejected. Bodies are limited to 512 KiB. |
| `Authorization: Bearer <token>` | An HCG Connect access token. An invalid token is refused (401); it never downgrades to anonymous. |
| `HCG-UEM-Context: ctx_…` | The authorization context from a device proof, for administrative mutations |
| `HCG-UEM-Organization: <uuid>` | Optional. The organisation the caller acts in. It is validated by the central check and never trusted alone. |
| Errors | `{"error":{"code","message"},"reasons":[{"layer","code","message"}]}` |
| Decisions | `{"id","allowed","operation","reasons","policyRevision","contextId","expiresAt","evaluatedAt"}`. `/verify` returns 403 when denied; `/introspect` always returns 200, so read `allowed`. |

## Public and device endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/v1/health` | — | Service, version, environment, contract IDs |
| GET | `/v1/capabilities/platforms` | — | Platform Capability Registry |
| POST | `/v1/enrollment/challenges` | optional bearer | `{environment, publicKey}` → enrollment challenge (5 min, bound to key and session) |
| POST | `/v1/enrollment/requests` | bearer, unless the code allows person-less machines | `EnrollmentRequest` → `{requestId, deviceId, credentialId, state, approvalId?, fingerprint}` |
| POST | `/v1/device-auth/challenges` | bearer (or none for person-less machines) | `{deviceId, operation, audience?, environment?}` → `{challengeId, nonce, …, sessionBinding}` |
| GET | `/v1/device-auth/challenges/{id}` | bearer (same person) | Read a pending challenge to confirm it from another session |
| POST | `/v1/device-auth/verify` | the same session as the challenge, or the same person | `ProofSubmission` → Decision (+ context) |
| POST | `/v1/contexts/introspect` | bearer (the context's session) | `{contextId, operation?, consume?}` → Decision, re-evaluated live |
| POST | `/v1/devices/self/status` | proof (`uem.device.status`) | The device's own state, credentials, history, posture, unmet requirements |
| POST | `/v1/devices/self/posture` | proof (`uem.posture.report`, body = report bytes) | `{proof, report}` → `{compliance}` |
| POST | `/v1/devices/self/credentials/rotate` | proof (`uem.credential.rotate`) + new-key proof | `{proof, newPublicKey, claimedProtection, newKeySignature}` → new credential |
| GET | `/v1/me/devices` | bearer | Devices assigned to the caller |
| GET | `/v1/me/devices/{id}/device-status` | bearer (current owner) | **DRAFT** read-only `hcg.uem.device-status/1` document. Disabled unless configured; never in production. See `docs/integrations/DEVICE-STATUS.md`. |
| POST | `/v1/devices/self/device-status` | bearer + proof (`uem.device.status`) | **DRAFT** the same document, for the device itself |

## Administrative endpoints

Every endpoint needs the central permission mapped for its operation. Rows marked **ctx** also need a device-proof
context for exactly that operation.

| Method | Path | Operation | ctx |
|---|---|---|---|
| GET | `/v1/admin/overview` | `uem.admin.devices.read` | |
| GET | `/v1/admin/devices`, `/v1/admin/devices/{id}` | `uem.admin.devices.read` | |
| POST | `/v1/admin/devices/{id}/transition` `{to, reason, confirm?}` | `uem.admin.devices.lifecycle` | ctx |
| POST | `/v1/admin/devices/{id}/assignment` `{owner?, organization?, groups?, displayName?, experimental?, reason}` | `uem.admin.devices.assign` | ctx |
| POST | `/v1/admin/devices/{id}/classification` `{classification, reason}` | `uem.admin.classification.propose` | ctx |
| POST | `/v1/admin/devices/{id}/permissions` `{capability, product?, effect, expiresAt?, reason}` | `uem.admin.permissions.manage` | ctx |
| POST | `/v1/admin/devices/{id}/credentials/{cred}` `{action: revoke\|confirm_hardware\|require_rotation, reason, confirm?}` | `uem.admin.credentials.manage` | ctx |
| POST | `/v1/admin/devices/{id}/posture` `{key, value, status, note}` | `uem.admin.posture.confirm` | ctx |
| POST | `/v1/admin/devices/{id}/recovery` `{reason}` | `uem.admin.recovery.manage` | ctx |
| GET / POST | `/v1/admin/enrollment-codes` | read / `uem.admin.enrollment.manage` | POST: ctx |
| DELETE | `/v1/admin/enrollment-codes/{id}` | `uem.admin.enrollment.manage` | ctx |
| GET | `/v1/admin/approvals?status=` | `uem.admin.devices.read` | |
| POST | `/v1/admin/approvals/{id}/decision` `{decision: approve\|reject, note}` | `uem.admin.approvals.decide` | ctx |
| GET | `/v1/admin/governance` | `uem.admin.devices.read` | |
| POST | `/v1/admin/governance/proposals` `{kind: trust_catalog_change\|policy_change, document, reason}` | `uem.admin.policy.manage` | ctx |
| GET / POST | `/v1/admin/restrictions` | read / `uem.admin.emergency.activate` | |
| POST | `/v1/admin/restrictions/{id}/lift` `{reason}` | `uem.admin.emergency.lift` | ctx |
| GET | `/v1/admin/sessions` | `uem.admin.devices.read` | |
| POST | `/v1/admin/sessions/revoke` `{subject?, deviceId?}` | `uem.admin.emergency.activate` | |
| GET | `/v1/admin/audit?target=&limit=`, `/v1/admin/audit/verify` | `uem.admin.audit.read` | |

## SDKs

- **Go:** `sdk/go/uem`. Provides `Enroll`, `Prove`, `Confirm`, `Introspect`, `ReportPosture`, `Rotate` and `Do`.
- **Swift:** `clients/macos/HCGUEM` `HCGUEMKit`.

### Relying-service pattern

```go
cl := uem.New("https://uem.hakmicapitalgroup.com", userAccessToken)
d, err := cl.Introspect(ctx, contextIDFromClient, "example.erp.governance.critical", true)
if err != nil || !d.Allowed { /* refuse — fail closed */ }
// then perform the product's own server-side authorization (App Access) and the operation
```
