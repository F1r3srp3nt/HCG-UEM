# Cryptographic Device Identity, Enrollment and Device Authentication

## 1. Identifiers

| Identifier | Format | Secret? | Proves anything? |
|---|---|---|---|
| HCG Device ID | `hcgd_` + 26 base32 chars (128 random bits) | No (public) | **No.** Possessing it proves nothing. |
| Credential ID | `cred_` + 128 random bits | No | No |
| Key fingerprint | lowercase hex SHA-256 of DER SPKI (the HCG Server rule) | No | Identifies the key only |
| Serial, MAC, IP, UDID, `identifierForVendor`, browser fingerprint, user agent, device name, hardware inventory | `supportingMetadata` | No | **Never.** These are stored as metadata only. |

The Device ID is random, not derived from the key. A credential can therefore be replaced without changing the ID, and
the ID reveals nothing about the hardware.

## 2. Cryptographic identity

### Algorithm, expiration and rotation policy

This policy is defined in `devcrypto.Policy`:

| Parameter | 0.1.0-dev value |
|---|---|
| Algorithms | `ES256` only: ECDSA P-256, SHA-256, ASN.1 DER signatures, base64url without padding |
| Credential lifetime: software keys | 90 days |
| Credential lifetime: hardware-claimed or stronger | 365 days |
| Rotation window (recommended) | 14 days before expiry |
| Expired-credential grace (rotation only) | 30 days; revoked or retired credentials get no grace |
| Key reuse | Forbidden, forever (fingerprint registry) |

When a credential expires, the device moves to `credential_rotation_required` on its next proof. Every operation
except status, posture and rotation is then refused until it rotates.

### Platform key storage evaluated

| Mechanism | Assessment | Use in HCG UEM |
|---|---|---|
| Apple Secure Enclave (CryptoKit `SecureEnclave.P256`) | Non-exportable P-256 keys on Apple silicon and T2 Macs and on iOS. The key "blob" can only be used by that Enclave. | **macOS client default.** Recorded as `hardware_claimed`. |
| macOS Keychain | Stores the Secure Enclave blob or a software key, `WhenUnlockedThisDeviceOnly`, never synchronised | Storage only |
| Windows TPM-backed keys (Platform Crypto Provider) | Non-exportable P-256 keys on TPM 2.0 | Planned Windows provider |
| Windows software CNG providers | Exportability depends on policy | `software` |
| Linux TPM 2.0 (tpm2-tss / PKCS#11) | Possible where the TPM is accessible | Planned. A Linux CLI can implement `uem.Signer`. |
| Android Keystore / StrongBox | Non-exportable keys; **verifiable key attestation** | Planned provider. The first realistic path to `hardware_attested`. |
| HSMs | Server and service keys | `uem.Signer` implementation per deployment |
| Device certificates / mutual TLS | See §5 | Not used in 0.1.0-dev |
| Secure elements (ATECC608, SE050) | P-256, factory-provisioned identities | Future embedded provisioning |

**The server only ever receives public keys.** Private keys stay on the device or inside its hardware boundary. No
endpoint accepts a private key, and no field could carry one.

### Distinguishing evidence

| Situation | What HCG UEM records |
|---|---|
| Client generated a Secure Enclave / TPM / StrongBox key | `claimedProtection=hardware`, `assurance=hardware_claimed`, `attestation=none` |
| Client sent an attestation blob | `attestation=unverified_claim`, `attestationRef=sha256:…`. It is **not** verified and gives no extra assurance. |
| Administrator confirmed in person | `assurance=hardware_admin_confirmed` (not cryptographic) |
| Verified hardware attestation | `attestation=verified`, `assurance=hardware_attested`. **No verifier implemented yet.** |
| Platform cannot attest | `attestation=unsupported` (reserved for providers) |
| Attestation evidence too old | `attestation=expired` (reserved for providers) |
| Software key | `assurance=software` |

HCG UEM never claims hardware backing because an operating system *supports* it.

## 3. Enrollment

Every enrollment, whatever its method, does the following.

1. **Proof of possession.**
   - `POST /v1/enrollment/challenges {environment, publicKey}` returns a single-use challenge, valid 5 minutes, bound to
     the key fingerprint and the caller's session.
   - The client signs the `hcg.uem.proof/1` canonical string with:
     - `deviceId` = "" (no ID has been assigned yet),
     - `credentialId` = the key fingerprint,
     - `operation` = `uem.enroll`,
     - `audience` = `hcg.uem`,
     - the body hash = SHA-256 of the **enrollment binding**:

     ```
     hcg.uem.enroll-binding/1
     <method>
     <sha256(code) — sha256("") when no code>
     <requested classification>
     <organization>
     <category>
     <platform>
     <claimed protection>
     ```

     This binds the signature to the intended code, classification, organisation, platform and claim. Changing any of
     them invalidates the proof.
2. **Binding.** The transaction is bound to:
   - the user (the HCG Connect session and the code's `intendedUser`),
   - the device public key,
   - the organisation (taken from the code or a central check, never from the device),
   - the environment (the code's environment must equal the deployment's).
3. **Classification.**
   - With a code, the classification comes **from the code**. Without one, from the request.
   - Static eligibility (category, environment, VM, jailbreak, key assurance) is checked first.
   - Classifications that require approval go to `pending_approval`. The device cannot authenticate until then.

### Enrollment methods

| Method | How |
|---|---|
| `manual_admin` | An administrator issues a code with `method=manual_admin` for a specific person and device category |
| `hcg_connect` / `native_client` | A signed-in person enrolls their own device without a code. Policy `uem.enroll.self` applies (central feature checked if mapped). Approval follows the requested classification. |
| `one_time_code` / `qr_code` | The administrator issues a code. The QR payload is `{"v":1,"t":"hcg.uem.enroll","env":…,"code":"hcgu1-…"}`: only the single-use code, **never an administrative credential** |
| `server` / `virtual_machine` | Code with `allowWithoutHumanToken=true`, **only** for server, VM and embedded categories. VMs are always flagged `virtual`. |
| `certificate` | Reserved. It needs a certificate profile (§5). |
| `embedded_provisioning` | Reserved for factory-provisioned secure elements |

### Enrollment codes

| Property | Implementation |
|---|---|
| Short-lived | Default 10 minutes, maximum 1 hour |
| Single-use | `usedAt` is set atomically. Reuse is refused. |
| Purpose-bound | `enroll` or `recover`. A `recover` code needs an applied recovery approval for that exact device. |
| Environment-bound | The code's environment must equal the deployment's |
| Person- and category-bound | `intendedUser` and `category` must match |
| Rate-limited | 30 enrollment attempts per minute per IP. 5 wrong secrets revoke the code. |
| Revocable | `DELETE /v1/admin/enrollment-codes/{id}` |
| Stored securely | Format `hcgu1-<id>-<secret>`, where the secret is 160 random bits. Only `SHA-256("hcg.uem.enrollment-code/1:" + secret)` is stored, and comparison is constant-time. |

## 4. Device authentication protocol (`hcg.uem.proof/1`)

The proof covers this canonical string: ten lines joined by `\n`, with no trailing newline. It is the same style as
HCG Server's `hcg.devicelink/1`.

```
hcg.uem.proof/1
<challengeId>
<nonce>               (32 random bytes, base64url)
<deviceId>            ("" during enrollment)
<credentialId>        (key fingerprint during enrollment)
<audience>            ("hcg.uem" or the operation's product)
<operation>
<environment>
<session>             hex SHA-256 of the HCG Connect access token (the challenge's sessionBinding)
<bodySha256>          hex SHA-256 of the bound body ("" → SHA-256 of empty)
```

Cross-language test vectors are in `testdata/vectors/proof-v1.json`. They are verified by Go and by the Swift client.

### Flow

1. The person authenticates through HCG Connect: PKCE, the product's own client.
2. The product requests a challenge: `POST /v1/device-auth/challenges {deviceId, operation, audience}`.
3. HCG UEM issues a 60-second, single-use challenge bound to the device, operation, audience, environment and session.
   - It is issued even for unknown device IDs, so registry membership is not revealed.
   - Operations that need a person require an HCG Connect session.
   - Rate limits are keyed by device **and** requester, plus a per-IP limit and a global cap, so nobody can lock a
     device out by flooding its public ID.
4. The device signs the canonical string with its registered key.
5. HCG UEM consumes the challenge (single use even on failure) and verifies the signature against the stored public key.
6. It checks lifecycle and credential status.
7. It evaluates posture, attestation and classification eligibility live.
8. Central authorization evaluates the person (`eco_check_access` with the caller's token, fresh for privileged rules),
   the device and the operation together. Explicit denies take precedence.
9. If allowed and the rule defines one, it issues a narrow, short-lived **authorization context**: at most 15 minutes,
   often single-use, bound to subject, session, device and operation.
10. The product calls `POST /v1/contexts/introspect` before the operation. HCG UEM re-evaluates everything live. **The
    product still authorizes its own operation server-side.**

### Replay protection

- Challenges are random, single-use and expire after 60 seconds.
- Challenges are deleted on first use, including failed use.
- Proofs are bound to the audience, operation, environment and session.
- Contexts are bound to the subject and session, and are optionally single-use.
- Challenges and contexts live only in memory, so a restart invalidates all of them. That fails safe.
- Unlike timestamp-and-nonce schemes, there is no clock-skew window to attack. The server chose the nonce.

### Cross-session confirmation (browser console ↔ native device)

A browser session cannot prove machine identity. Instead, the same person's **enrolled device** confirms the
operation:

1. The browser session requests a challenge. The challenge records the browser session's token hash.
2. The person's native client, using its own HCG Connect session, reads the pending challenge. This is
   `GET /v1/device-auth/challenges/{id}`, and only works for the **same subject**.
3. The native client signs it with the browser session hash as the `session` line.
4. The resulting context is bound to the **browser** session. The native client cannot use it.

The challenge never reveals another person's challenges. The device must also be assigned to that person.

## 5. DPoP, mutual TLS and browser identity

### DPoP (RFC 9449)

**Not adopted for now.**

- HCG Connect's managed GoTrue issuer does not support DPoP-bound tokens (NOT FOUND in discovery), so tokens cannot be
  sender-constrained at issuance.
- A DPoP-like header proof without issuer support gives no extra binding beyond what `hcg.uem.proof/1` already provides.
  Like DPoP, it signs the session (the hash of the access token), the operation and a server nonce.
- If HCG Connect adds DPoP later, the device key can sign DPoP proofs directly. The algorithm and key are already
  compatible (ES256).

### Mutual TLS (RFC 8705)

**Evaluated, deferred.**

- HCG Server uses mTLS for machine-to-machine traffic with pinned self-signed certificates. Its Device Link chose signed
  requests for phones, because Secure Enclave keys cannot always back a `SecIdentity`.
- For HCG UEM:
  - mTLS requires certificate issuance (an HCG UEM CA). That is a new trust anchor and needs a founder decision.
  - TLS termination at a proxy breaks end-to-end binding unless the proxy forwards verified client certificates.
- Planned as a `certificate` enrollment method for servers and VMs (see `docs/ROADMAP.md`).

### Browser applications

There is no reliable machine identity for a plain web page.

- **WebAuthn platform authenticators prove a credential, not a machine.**
  - **Synchronised passkeys** (iCloud Keychain, Google Password Manager) move between devices. A passkey assertion
    therefore does **not** prove one specific physical machine, and HCG UEM never treats it as such.
  - Device-bound (non-synchronised) WebAuthn credentials with **verified attestation** could identify a device class
    (enterprise attestation). HCG Connect has no WebAuthn today (NOT FOUND), so this is a future option only.
- **Browser fingerprints, cookies, `localStorage` UUIDs and user agents are copyable.** They are never identity.
- **Supported approach in 0.1.0-dev:** cross-session confirmation by an enrolled native client (§4), or device
  certificates managed by an MDM (future).
