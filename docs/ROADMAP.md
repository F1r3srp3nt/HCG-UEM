# HCG UEM Roadmap

| Milestone | Scope | Status |
|---|---|---|
| **0.1.0-dev** | Architecture discovery. Core service (registry, lifecycle, trust catalog, policy engine, enrollment codes, proof of possession, `hcg.uem.proof/1`, contexts and live introspection, provenance-aware posture and compliance, approvals, emergency restrictions, recovery, hash-chained Audit Vault, Platform Capability Registry). HCG Connect verifier and App Access adapter. Go SDK, development CLI, development console. macOS SwiftUI client source. Founder proposals. | This release |
| 0.2 | Founder decisions F1–F4: register `hcg.uem`, issue the macOS client, map features, ECC panel. First compile and test of the macOS client in macOS CI. First staging deployment. | Awaiting approval |
| 0.3 | PostgreSQL `Store` with a shared challenge and context store, for multiple instances. HCG Sentinel and HCG System Tester evidence channels (`independently_observed`). System Tester inventory import as supporting metadata. Compliance policy editing through approvals. | Planned |
| 0.4 | Attestation providers: Android key attestation, Apple Managed Device Attestation (via MDM), TPM 2.0 quotes. `hardware_attested` assurance. Windows and Linux endpoint clients (TPM signers). | Planned |
| 0.5 | `certificate` enrollment and mTLS for servers and VMs (requires an HCG UEM CA decision). Certificate Management section. | Planned |
| later | MDM provider interfaces (Apple MDM, Windows management, Android Enterprise, Linux agent). Embedded and secure-element provisioning for HCG hardware, robotics and industrial devices. Separately authorized remote diagnostics, lock, wipe, configuration and software deployment. | Planned |

## Brief coverage note

The HCG UEM brief received for 0.1.0-dev ended part-way through section 17, at "Remote lock, wipe, privileged
configuration and software installation must remain separately authorized and". Sections after that point were not
received. They are not implemented and should be supplied for the next milestone.
