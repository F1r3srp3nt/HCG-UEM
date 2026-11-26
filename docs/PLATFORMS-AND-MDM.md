# Cross-Platform Endpoints and Future Endpoint Management

The authoritative and machine-readable registry is `internal/capabilities` (`GET /v1/capabilities/platforms`). This
page summarises it. A platform *supporting* something is never evidence about a particular device.

## Capability matrix (0.1.0-dev)

Legend: **S** supported · **L** limited · **MDM** requires MDM · **SUP** requires supervision · **PA** requires a
privileged agent · **HW** requires additional hardware · **U** unreliable · **—** unsupported.

| Platform | Identity | HW keys | Attestation | Posture | SW inventory | Config | Updates | Remote diag | MDM | Lock/wipe | HCG UEM 0.1.0-dev |
|---|---|---|---|---|---|---|---|---|---|---|---|
| macOS (Apple silicon/T2) | S | S (Secure Enclave) | MDM (Managed Device Attestation) | L (self-reported) | L (HCG apps only) | MDM | MDM | L (user-initiated) | MDM | MDM | Native client (in development) |
| Windows 10/11 | S | S (TPM 2.0) | L | L | PA | MDM | MDM | PA | MDM | MDM | Interface only |
| Linux | S | L (TPM 2.0) | L | L | PA | PA | PA | PA | — | — | API/SDK enrollment |
| iOS (standard) | S | S | L (App Attest = app, not device) | L | — | MDM | SUP | L | MDM | MDM | API enrollment |
| iPadOS (standard) | S | S | L | L | — | MDM | SUP | L | MDM | MDM | as iOS |
| iOS/iPadOS supervised | S | S | MDM | MDM | MDM | SUP | SUP | MDM | MDM | MDM | Interface only |
| Jailbroken iOS | L | U | U | U | L | — | — | L | — | — | Development or research only |
| Android | S | S (Keystore/StrongBox) | S (key attestation; verifier planned) | L | MDM | MDM | MDM | L | MDM (Android Enterprise) | MDM | Interface only |
| Server | S | L (TPM/HSM) | L | PA | PA | PA | PA | PA | — | — | API enrollment, admin server codes |
| Virtual machine | S | U (vTPM is hypervisor-protected) | L (SEV-SNP/TDX) | L | PA | PA | PA | PA | — | — | API enrollment, always `virtual` |
| Raspberry Pi | S | HW (TPM module / ATECC608) | HW | L | PA | PA | PA | PA | — | — | API enrollment |
| Embedded / robotics / industrial / HCG hardware | L | HW (secure element) | HW | L | L | L | L | L | — | — | Future provisioning |
| Microcontroller / IoT | L | HW | HW | L | — | L | L | L | — | — | Future provisioning |

### Apple devices

| Device | Management capability |
|---|---|
| **Standard (unsupervised) iOS apps** | **No** device-management capability at all. They cannot see other apps, cannot read disk-encryption state, and cannot enforce anything. HCG UEM never claims otherwise. |
| **Supervised Apple devices** (Apple Business Manager + MDM) | Restrictions, managed updates and Managed Device Attestation, **through an MDM provider** |
| **Jailbroken devices** (as targeted by HCG Nexus) | Bypass platform security. Every observation is unreliable. They are registrable as `development` only, and are refused for `administrative`/`sovereign` by default (`TestVMAndJailbrokenNeverAdministrative`). HCG UEM never uses jailbreak privileges to manage a device and never bypasses OS protections. |

## Endpoint providers (interface plan)

HCG UEM's own layer is **identity, trust and governance**. It does not re-implement each operating system's
management framework. Platform management is delegated to interchangeable providers:

```go
// Planned (not in 0.1.0-dev): internal/providers
type ManagementProvider interface {
    Key() string                                   // "apple-mdm", "windows-mdm", "android-enterprise", "linux-agent"
    Capabilities() map[string]capabilities.Entry   // what this provider can do
    Link(ctx, deviceID string, ref ProviderRef) error         // bind an MDM enrollment to an HCG Device ID (admin, approved)
    Observe(ctx, deviceID string) ([]contracts.Observation, error) // returns independently_observed evidence
    Attest(ctx, deviceID string) (AttestationResult, error)        // e.g. Apple MDA, Android key attestation
    Request(ctx, Action) (ActionTicket, error)     // config, update, certificate, lock, wipe — each separately authorized
}
```

Future capabilities include:

- device compliance;
- managed configuration and configuration profiles;
- software inventory;
- approved application deployment;
- update management;
- certificate distribution;
- device grouping;
- security alerts;
- authorized remote diagnostics.

Each is delivered through a provider: Apple MDM, Windows management, Linux management or Android Enterprise.

### Destructive and privileged actions

Remote lock, wipe, privileged configuration and software installation will **each** be a separate operation with:

- its own central permission;
- a device proof from an administrative device;
- **independent approval**;
- an Audit Vault record.

None of them exist in 0.1.0-dev. Any future privileged agent (a macOS LaunchDaemon, Windows service or Linux daemon)
needs explicit installation approval and a security review. HCG UEM installs **no** background agents.
