# Device Trust Classifications and Lifecycle

## Trust classifications

Classifications live in a **versioned trust catalog** (`internal/trust`). Nothing about them is hardcoded into
decisions. The catalog can only be changed by:

- an administrator holding the central `uem.admin.policy.manage` permission,
- who proposes the change with a device proof, and
- an **independent** approver who accepts it (`trust_catalog_change` approval).

A proposal is refused if:

- its revision is not exactly `current + 1`;
- it would orphan a classification still assigned to a device;
- current policies reference a classification it removes.

### Initial proposed catalog

| Tier | Key | Approval | Min key assurance | Categories / environment | VM / jailbroken / experimental | Posture freshness | Compliance |
|---|---|---|---|---|---|---|---|
| 5 | `sovereign` | 1 independent | `hardware_admin_confirmed` | computer, mobile, tablet / production | no / no / no | 24 h | required |
| 4 | `administrative` | 1 independent | `hardware_claimed` | computer, mobile, tablet, server / any (the deployment's environment) | no / no / no | 72 h | required |
| 3 | `development` | 1 independent | `software` | any | yes / yes / yes | — | — |
| 2 | `managed` | 1 independent | `software` | any | yes / no / no | 7 days | — |
| 1 | `personal` | none | `software` | any | yes / no / no | — | — |
| 0 | `unregistered` | not assignable | — | — | — | — | — |

### Rules

- **Eligibility is not authorization.** A classification only makes a device *eligible*. The operation also needs:
  - the policy rule for that operation;
  - the human's central permission;
  - a valid device proof;
  - a current lifecycle state and credential;
  - posture and compliance where required;
  - no emergency restriction;
  - step-up or approval where required.
- **No implication.** Policy rules list the exact classifications they accept (`allowedClassifications`). A rule
  written for `development` is **not** satisfied by `sovereign`, and vice versa. The `tier` number is for display only.
- **Re-checked at decision time.**
  - Eligibility (VM, jailbreak, experimental, key assurance, posture age, compliance) is evaluated live on every decision.
  - A Sovereign Device whose posture goes stale loses eligibility immediately, without any record change.
  - A device that reports a jailbreak is flagged `jailbroken`, and that flag is never cleared by a later self-report.
- **Devices cannot classify themselves.**
  - With a code: the classification comes from the code, issued by an administrator.
  - Without a code: the person may request one, but classifications that need approval wait for an independent approver.
- **Administrative and Sovereign always require approval.** The approver must not be:
  - the requester (`self_approval`; the same rule as `erp_decide_request`), or
  - a **current or past** owner of the device (`owner_approval`).

  Ownership cannot change while an approval for the device is pending. Previous owners are remembered, so
  un-assigning a device never lets its owner approve or confirm it.
- **Administrative mutations need an Administrative or Sovereign device.** Those are the approval-gated classifications
  in `policy.AdminDeviceClassifications`. A stolen HCG Connect token alone can self-enroll only a `personal` device,
  and that is never enough. The very first administrative device is approved by a one-time **host bootstrap ceremony**
  (`hcg-uem -bootstrap-approve`). The ceremony:
  - runs only with the service stopped (the data directory is locked);
  - applies only to an `administrative` enrollment, never `sovereign`;
  - is refused once any administrative device exists;
  - is recorded in the Audit Vault with the operator's name.

  There is no founder bypass. See `docs/FOUNDER-DECISIONS.md` (decision F6) for what this means for a one-person
  organisation.
- **Key assurance** (`contracts.KeyAssurance`) is what HCG UEM is prepared to believe about where a key lives. A higher
  level is stronger evidence, but it is still not a grant.

| Level | Meaning |
|---|---|
| `software` | Software key, or unknown protection |
| `hardware_claimed` | The client says the key is hardware-backed (Secure Enclave, TPM, StrongBox). **Unverified.** |
| `hardware_admin_confirmed` | An administrator other than the owner confirmed the enrollment in person. **Not cryptographic.** |
| `hardware_attested` | A supported attestation provider verified it. **No provider exists in 0.1.0-dev**, so nothing reaches this level today. |

  Supplying an attestation blob records it as `unverified_claim`, by hash. It is never treated as verified. Credential
  rotation resets assurance to the new key's claim, so a confirmation does not carry over.

## Lifecycle

States: `unregistered → enrollment_requested → pending_verification → pending_approval → enrolled → active`, plus
`suspended`, `quarantined`, `credential_rotation_required`, `retired` and `revoked`. The complete table is
`internal/lifecycle.Rules`. **Any transition not listed is refused.**

| From | To | Actor | Safeguards |
|---|---|---|---|
| unregistered | enrollment_requested → pending_verification | system | Verified proof of possession (challenge in evidence) |
| pending_verification | enrolled \| pending_approval | system | Classification approval rule |
| pending_approval | enrolled | system | **Approved** approval ID |
| pending_approval / enrollment_requested / pending_verification | revoked | human or system | Rejection or expiry |
| enrolled | active | system | First successful device proof |
| enrolled / active | suspended, quarantined | human (decision evidence) or system | |
| active | credential_rotation_required | human or system | Credential expiry triggers it automatically |
| suspended | active | human | Decision evidence |
| quarantined | active | human | Decision evidence **and an independent approval** |
| quarantined → suspended → active | — | — | Entering quarantine sets `quarantineHold`. **Any** later return to active needs the reactivation approval. The approval is bound to that quarantine episode; an approval from an earlier episode is refused as `approval_stale`. |
| any operational state | retired, revoked | human | Decision evidence **and explicit confirmation** (the device ID is typed back) |
| revoked / retired / suspended / quarantined / rotation_required | pending_verification | system | **Approved recovery**: every old credential becomes `revoked` forever |
| credential_rotation_required | active | system | Successful rotation |

Every recorded transition carries the actor (kind and ID), the reason (required), a UTC timestamp, and evidence:
decision ID, approval ID, context ID, challenge ID and policy revision.

### Lifecycle is not connectivity

`DeviceSummary.connectivity` (`online` within 5 minutes of the last proof, `offline`, `never_seen`) is display
information only. **An offline device is not revoked, and an online device is not trusted.** The policy engine never
reads connectivity.

### Revoked credentials never come back

- Credential status `revoked` and `retired` are terminal.
- Key fingerprints are remembered in `State.Fingerprints` forever, so the same key can never be enrolled again.
- Recovery enrolls a **new** key under the same HCG Device ID. It needs an approved recovery approval and a single-use
  `recover` code.
