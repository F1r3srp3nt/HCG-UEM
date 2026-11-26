# Audit Vault and Recovery

## Audit Vault (`hcg.uem.audit/1`)

`internal/audit` writes one JSON record per line to `<dataDir>/audit.jsonl`. The file is opened `O_APPEND` and fsynced
on every record. Each record contains:

`seq, at, actor{kind,id}, action, target, outcome (success|denied|failed), reason, evidence{decisionId, approvalId, contextId, challengeId, policyRevision}, details, prev, hash`

### Hash chain

- Each record's `hash` is SHA-256 over the record with `hash` left empty.
- `prev` links to the previous record's hash; the genesis record links to 64 zeros.
- Editing, deleting or reordering any record breaks verification.

### When the chain is checked

- On startup: the service refuses to start on a broken chain.
- On demand: `GET /v1/admin/audit/verify`.

### What is recorded

- every authorization decision (allowed and denied, with reason codes);
- every failed proof;
- every enrollment attempt and code operation;
- every approval vote and application;
- every lifecycle transition, assignment, permission, credential and posture change;
- emergency restrictions;
- session revocations;
- governance proposals (with the SHA-256 of the proposed document).

### What it does NOT protect against

Someone with write access to the host can truncate the **tail** of the file. Hash chaining detects alteration within
the chain, not removal of the latest records.

**Mitigation (deployment):** ship `audit.jsonl` continuously to separate, append-only storage, and periodically record
the head `(seq, hash)` somewhere independent. `GET /v1/admin/audit/verify` returns the head. Anchoring the head into
the central `eco_audit` is proposed in `docs/FOUNDER-DECISIONS.md` (decision F7).

## Recovery

### Lost, stolen or compromised device credential

1. **Contain.** Suspend or revoke the device, or revoke the credential. Revoking the last active credential suspends
   the device automatically.
2. **Request recovery.** `POST /v1/admin/devices/{id}/recovery {reason}`, with an administrator device proof.
3. **Independent approval.** A different administrator, who must not own the device, approves it. On approval:
   - the device moves to `pending_verification`;
   - **every remaining old credential is revoked forever**.
4. **Recovery code.** An administrator issues a `purpose: "recover"` code bound to that Device ID and person. The code
   is single-use and short-lived.
5. **Re-enroll.** The device enrolls a **new** key with that code, using normal proof of possession. It keeps the same
   HCG Device ID and its full history, and becomes `enrolled`, then `active` on its first proof.

`TestRotationAndRecovery` covers this end to end.

### Service data recovery

- `registry.json` is written atomically: temp file, fsync, rename, mode 0600. A crash leaves either the old or the new
  state, never a partial file.
- Back up `registry.json` and `audit.jsonl` together.
- After restoring, start the service: it verifies the audit chain and validates the catalog and policies before serving.
- Challenges and contexts are intentionally not persisted. After any restore, clients simply authenticate again.

**Restore isolation.** Following the platform's Site Vault rule ("isolated restore refusing production"), restored data
should first be started with `environment: development` on an isolated host and inspected before it replaces
production. Every record carries its environment, and enrollment codes and challenges are environment-bound, so
production codes cannot be used against the isolated copy.
