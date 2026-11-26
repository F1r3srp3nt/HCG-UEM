# Security Posture and Compliance (`hcg.uem.posture/1`)

## Report format

```json
{
  "schema": "hcg.uem.posture/1",
  "deviceId": "hcgd_…",
  "collectedAt": "2026-11-26T12:00:00Z",
  "collector": { "product": "hcg.uem.client.macos", "version": "0.1.0-dev", "platform": "macos" },
  "observations": [
    { "key": "disk.encryption", "value": "FileVault is On.", "status": "pass", "observedAt": "…" }
  ]
}
```

**Submission.** A report is sent to `POST /v1/devices/self/posture` as `{"proof": ProofSubmission, "report": <report>}`.

- The proof's operation is `uem.posture.report`.
- Its `bodySha256` is the SHA-256 of the **exact report bytes** sent.
- A report cannot be moved to another device or altered without breaking the proof.

**Limits.**

- 1–128 observations, each key at most once.
- Values ≤ 256 characters; details ≤ 512 characters.
- Collected no more than 24 hours ago and no more than 5 minutes in the future.

## Provenance

The server assigns provenance. It never accepts it from the client.

| Provenance | How it enters | Example |
|---|---|---|
| `self_reported` | **Any** device-submitted report, whatever the observation claims | macOS client: FileVault status |
| `independently_observed` | A separate authenticated observer channel (planned: HCG Sentinel or HCG System Tester submitting with their own identity, or an MDM provider) | — |
| `attested` | A verified attestation provider (planned) | — |
| `admin_confirmed` | `POST /v1/admin/devices/{id}/posture` by an administrator who is **not** the device's owner, with a device proof and a note | "Verified FileVault in person" |
| `unknown` | Missing information | — |

### Stale information

Freshness is evaluated at decision time.

- Requirements may set `maxAge`.
- Classifications may set `maxPostureAge`. The default catalog uses Sovereign 24 h, Administrative 72 h and Managed 7 days.
- The compliance policy has `staleAfter`, 7 days by default.

### Rules

- A self-reported posture is **never** treated as independently verified. Sensitive policies list the sources they
  accept, e.g. `sources: ["attested", "admin_confirmed"]`. Self-reports then fail with `posture_evidence_insufficient`.
- Missing information is `unknown`, and `unknown` never satisfies a requirement.
- A weaker source can never *upgrade* stronger evidence. If a self-report says "pass" against an admin-confirmed value,
  the confirmed value is kept and the conflict is noted.
- A weaker source *can* downgrade. A device reporting a worse status (warning, unknown or fail) is believed, because
  that is the conservative choice.
- A device that reports `jailbreak.indicators: fail` is flagged `jailbroken`. A later "pass" self-report does not clear
  the flag; an administrator must review it.

## Compliance

`posture.CompliancePolicy` computes one of the following from the merged observations:

- `compliant`
- `noncompliant` (a requirement failed)
- `unknown` (missing or insufficient evidence)
- `stale`

The initial proposed baseline is scoped by platform, so a platform is never held to a check it cannot perform:

| Requirement (`pass`) | Platforms |
|---|---|
| `disk.encryption` | macos, windows, linux, server, virtual_machine, raspberry_pi |
| `passcode.set` | ios, ipados, ios_supervised, ios_jailbroken, android |
| `jailbreak.indicators` | ios, ipados, ios_supervised, ios_jailbroken, android |
| `system.integrity_protection` | macos |
| `gatekeeper.enabled` | macos |

A device whose platform is unknown must meet **every** requirement.

Rules with `requireCompliance` and classifications with `requiredCompliance` use the computed value.

## Data minimisation: the allow-list

`posture.AllowedKeys` is the complete list of keys HCG UEM accepts:

`os.name`, `os.version`, `os.build`, `os.patch_level`, `disk.encryption`, `boot.secure`,
`system.integrity_protection`, `gatekeeper.enabled`, `firewall.enabled`, `screenlock.enabled`, `screenlock.timeout`,
`passcode.set`, `biometry.enrolled`, `keystore.hardware`, `jailbreak.indicators`, `integrity.warnings`,
`endpoint_protection.present`, `developer_mode.enabled`, `mdm.enrolled`, `certificate.validity`,
`attestation.status`, `software.inventory_digest`, `app.version.<product>`.

Any other key is refused. There is deliberately **no** key for any of the following:

- personal files, browsing history or communications;
- location, contacts or photos;
- full software inventories (only a digest, and HCG application versions).

## Mapping to existing HCG products

| Source | Its check | HCG UEM key |
|---|---|---|
| HCG Sentinel (iOS) `passcode` | Pass / Warning / Needs attention / Information / Not readable | `passcode.set` → `pass/warning/fail/info/unknown` |
| Sentinel `biometry` | | `biometry.enrolled` |
| Sentinel `system` | OS name, version, model | `os.name`, `os.version` |
| Sentinel `jailbreak` (`/var/jb` visible) | | `jailbreak.indicators` |
| Sentinel `package`, `package-files` | Package integrity | `integrity.warnings` |
| HCG System Tester `hcg.systemtester.inventory/1` | Peripheral inventory with `DataProvenance` | **Not posture.** Supporting metadata only (planned import). |
| macOS client | `fdesetup`, `csrutil`, `spctl`, `socketfilterfw`, Secure Enclave availability | `disk.encryption`, `system.integrity_protection`, `gatekeeper.enabled`, `firewall.enabled`, `keystore.hardware` |

**Planned integration.** HCG Sentinel and HCG System Tester will submit their findings through their own enrolled
identities, as HCG UEM devices or services. Their observations can then be recorded as `independently_observed`
*only* when the observer is a different machine or a protected component. A report produced by an app on the same
device is still self-reported device evidence.
