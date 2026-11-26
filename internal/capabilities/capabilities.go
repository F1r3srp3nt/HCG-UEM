// Package capabilities is the HCG UEM Platform Capability Registry: what
// each endpoint platform can and cannot do, honestly, before HCG UEM makes
// any claim about a device on it.
//
// Levels describe the PLATFORM. Status describes what HCG UEM 0.1.0-dev
// actually implements. A platform supporting something does not mean a
// device has it: per-device evidence is always required.
package capabilities

// Level is a platform capability level.
type Level string

const (
	Supported               Level = "supported"
	Limited                 Level = "limited"
	RequiresMDM             Level = "requires_mdm"
	RequiresSupervision     Level = "requires_supervision"
	RequiresPrivilegedAgent Level = "requires_privileged_agent"
	RequiresHardware        Level = "requires_additional_hardware"
	Unreliable              Level = "unreliable"
	Unsupported             Level = "unsupported"
)

// Capability names.
const (
	DeviceIdentity = "device_identity"
	HardwareKeys   = "hardware_backed_keys"
	Attestation    = "attestation"
	Posture        = "posture_reporting"
	SoftwareInv    = "software_inventory"
	ConfigMgmt     = "configuration_management"
	UpdateMgmt     = "update_management"
	RemoteDiag     = "remote_diagnostics"
	MDM            = "mdm"
	RemoteLockWipe = "remote_lock_wipe"
)

// Entry is one capability on one platform.
type Entry struct {
	Level Level  `json:"level"`
	Notes string `json:"notes"`
}

// Platform is the capability profile of one platform.
type Platform struct {
	Key          string           `json:"key"`
	Name         string           `json:"name"`
	Capabilities map[string]Entry `json:"capabilities"`
	// UEMStatus is what HCG UEM 0.1.0-dev implements for this platform.
	UEMStatus string `json:"uemStatus"`
	// EligibilityNote: classification constraints that follow from the platform.
	EligibilityNote string `json:"eligibilityNote,omitempty"`
}

// Registry returns the platform capability registry.
func Registry() []Platform {
	return []Platform{
		{Key: "macos", Name: "macOS (Apple silicon / T2)", UEMStatus: "native client in development (SwiftUI, Secure Enclave signer); enrollment and proofs via API",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Supported, "Per-installation P-256 key; HCG Device ID assigned by HCG UEM."},
				HardwareKeys:   {Supported, "Secure Enclave via CryptoKit SecureEnclave.P256 (non-exportable, P-256 only). Intel Macs without T2 have no Secure Enclave."},
				Attestation:    {RequiresMDM, "Managed Device Attestation (ACME) needs MDM enrollment. App Attest attests an app instance, not the machine. No attestation provider in 0.1.0-dev: hardware keys are recorded as hardware_claimed."},
				Posture:        {Limited, "Unprivileged reads: OS version, FileVault (fdesetup status), SIP (csrutil status), Gatekeeper (spctl --status), application firewall state. All self-reported."},
				SoftwareInv:    {Limited, "HCG application versions only; HCG UEM does not inventory personal software."},
				ConfigMgmt:     {RequiresMDM, "Configuration profiles / Declarative Device Management via an MDM provider."},
				UpdateMgmt:     {RequiresMDM, "Software update enforcement via MDM / DDM."},
				RemoteDiag:     {Limited, "User-initiated diagnostics only; no privileged agent is installed."},
				MDM:            {RequiresMDM, "External Apple MDM provider (interface only)."},
				RemoteLockWipe: {RequiresMDM, "Only through MDM; separately authorized; not implemented."},
			}},
		{Key: "windows", Name: "Windows 10/11", UEMStatus: "interface only (planned provider)",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Supported, "Per-installation key via CNG."},
				HardwareKeys:   {Supported, "TPM 2.0 via Microsoft Platform Crypto Provider (ECDSA P-256 on TPM 2.0); only when a TPM is present and enabled."},
				Attestation:    {Limited, "TPM key attestation / Device Health Attestation require verification infrastructure; not implemented."},
				Posture:        {Limited, "BitLocker, Defender and firewall state via WMI/Security Center; some reads need elevation."},
				SoftwareInv:    {RequiresPrivilegedAgent, "Full inventory needs an elevated agent or MDM."},
				ConfigMgmt:     {RequiresMDM, "OMA-DM / Intune-class MDM or Group Policy."},
				UpdateMgmt:     {RequiresMDM, "Windows Update for Business via MDM."},
				RemoteDiag:     {RequiresPrivilegedAgent, "Requires a separately approved service."},
				MDM:            {RequiresMDM, "External Windows management provider (interface only)."},
				RemoteLockWipe: {RequiresMDM, "Only through MDM; separately authorized; not implemented."},
			}},
		{Key: "linux", Name: "Linux desktop/workstation", UEMStatus: "API enrollment (software or TPM key held by the client)",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Supported, "Per-installation key."},
				HardwareKeys:   {Limited, "TPM 2.0 via tpm2-tss / PKCS#11 when present and accessible to the user."},
				Attestation:    {Limited, "TPM quotes need EK certificate chain validation; not implemented."},
				Posture:        {Limited, "LUKS, Secure Boot (mokutil), firewall state; distribution-dependent; self-reported."},
				SoftwareInv:    {RequiresPrivilegedAgent, "Package databases are readable but full inventory is not collected."},
				ConfigMgmt:     {RequiresPrivilegedAgent, "Configuration management tooling with root."},
				UpdateMgmt:     {RequiresPrivilegedAgent, "Package manager with root."},
				RemoteDiag:     {RequiresPrivilegedAgent, "Requires a separately approved service."},
				MDM:            {Unsupported, "No native MDM framework."},
				RemoteLockWipe: {Unsupported, "Not available without a privileged agent."},
			}},
		{Key: "ios", Name: "iOS (standard, unsupervised)", UEMStatus: "API enrollment; HCGDeviceLink-style Secure Enclave key in HCG apps",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Supported, "Per-app-installation key; identifierForVendor is display metadata only."},
				HardwareKeys:   {Supported, "Secure Enclave via CryptoKit."},
				Attestation:    {Limited, "App Attest attests a genuine app instance, not a specific device identity; not implemented."},
				Posture:        {Limited, "Passcode set (LAContext), biometry, OS version. No disk-encryption, firewall or other-app visibility. Standard apps have NO device-management capability."},
				SoftwareInv:    {Unsupported, "Sandboxed apps cannot see other apps."},
				ConfigMgmt:     {RequiresMDM, "Apple MDM enrollment."},
				UpdateMgmt:     {RequiresSupervision, "Update enforcement needs supervised devices / DDM."},
				RemoteDiag:     {Limited, "User-initiated diagnostic reports (hcg.diagnostic-report/1)."},
				MDM:            {RequiresMDM, "External Apple MDM provider."},
				RemoteLockWipe: {RequiresMDM, "Only through MDM; separately authorized."},
			}},
		{Key: "ipados", Name: "iPadOS (standard, unsupervised)", UEMStatus: "as iOS",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Supported, "As iOS."}, HardwareKeys: {Supported, "Secure Enclave."},
				Attestation: {Limited, "As iOS."}, Posture: {Limited, "As iOS."}, SoftwareInv: {Unsupported, "As iOS."},
				ConfigMgmt: {RequiresMDM, "As iOS."}, UpdateMgmt: {RequiresSupervision, "As iOS."}, RemoteDiag: {Limited, "As iOS."},
				MDM: {RequiresMDM, "As iOS."}, RemoteLockWipe: {RequiresMDM, "As iOS."},
			}},
		{Key: "ios_supervised", Name: "iOS / iPadOS (supervised via Apple Business Manager + MDM)", UEMStatus: "interface only",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Supported, "MDM enrollment identity plus app keys."},
				HardwareKeys:   {Supported, "Secure Enclave."},
				Attestation:    {RequiresMDM, "Managed Device Attestation through the MDM provider."},
				Posture:        {RequiresMDM, "MDM device information queries."},
				SoftwareInv:    {RequiresMDM, "Installed application list via MDM."},
				ConfigMgmt:     {RequiresSupervision, "Full restrictions require supervision."},
				UpdateMgmt:     {RequiresSupervision, "Supervised update enforcement."},
				RemoteDiag:     {RequiresMDM, "MDM-provided."},
				MDM:            {RequiresMDM, "External Apple MDM provider."},
				RemoteLockWipe: {RequiresMDM, "MDM; separately authorized."},
			}},
		{Key: "ios_jailbroken", Name: "Jailbroken iOS (e.g. rootless /var/jb, as used by HCG Nexus)", UEMStatus: "registrable for development/research only",
			EligibilityNote: "Platform security protections are bypassed: every observation is unreliable and the device is never eligible for production administrative classifications by default.",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Limited, "Keys can be generated, but the OS can no longer be trusted to protect them."},
				HardwareKeys:   {Unreliable, "Secure Enclave keys exist but their use can be driven by any injected code."},
				Attestation:    {Unreliable, "App Attest / integrity results cannot be relied on."},
				Posture:        {Unreliable, "Self-reported by a modified OS."},
				SoftwareInv:    {Limited, "dpkg packages are readable; self-reported."},
				ConfigMgmt:     {Unsupported, "HCG UEM will not use jailbreak privileges to manage devices."},
				UpdateMgmt:     {Unsupported, "Not managed."},
				RemoteDiag:     {Limited, "User-initiated reports only."},
				MDM:            {Unsupported, "Not applicable."},
				RemoteLockWipe: {Unsupported, "Not applicable."},
			}},
		{Key: "android", Name: "Android", UEMStatus: "interface only (planned provider)",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Supported, "Per-installation Keystore key."},
				HardwareKeys:   {Supported, "Android Keystore (TEE) / StrongBox when available."},
				Attestation:    {Supported, "Key attestation certificate chains are verifiable; verifier not implemented in 0.1.0-dev."},
				Posture:        {Limited, "Play Integrity / device policy signals; limited without Android Enterprise."},
				SoftwareInv:    {RequiresMDM, "Android Enterprise work profile / fully managed."},
				ConfigMgmt:     {RequiresMDM, "Android Enterprise."},
				UpdateMgmt:     {RequiresMDM, "Android Enterprise system update policy."},
				RemoteDiag:     {Limited, "User-initiated."},
				MDM:            {RequiresMDM, "Android Enterprise provider."},
				RemoteLockWipe: {RequiresMDM, "Android Enterprise; separately authorized."},
			}},
		{Key: "server", Name: "Server (physical, Linux/Windows)", UEMStatus: "API enrollment with admin-issued server codes",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Supported, "Service key; HCG Server already uses a P-256 device identity key."},
				HardwareKeys:   {Limited, "TPM 2.0 or HSM when present."},
				Attestation:    {Limited, "TPM quotes; not implemented."},
				Posture:        {RequiresPrivilegedAgent, "Full posture needs an approved service account."},
				SoftwareInv:    {RequiresPrivilegedAgent, "Approved agent."},
				ConfigMgmt:     {RequiresPrivilegedAgent, "Existing configuration management."},
				UpdateMgmt:     {RequiresPrivilegedAgent, "Package manager."},
				RemoteDiag:     {RequiresPrivilegedAgent, "Separately approved."},
				MDM:            {Unsupported, "Not applicable."},
				RemoteLockWipe: {Unsupported, "Not applicable."},
			}},
		{Key: "virtual_machine", Name: "Virtual machine", UEMStatus: "API enrollment; always flagged virtual",
			EligibilityNote: "Not eligible for Sovereign or Administrative classifications by default: the hypervisor operator can read guest memory and keys.",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Supported, "Guest key."},
				HardwareKeys:   {Unreliable, "vTPM keys are protected by the hypervisor, not by physical hardware the device owner controls."},
				Attestation:    {Limited, "Confidential-computing attestation (SEV-SNP/TDX) possible on specific clouds; not implemented."},
				Posture:        {Limited, "As the guest OS."},
				SoftwareInv:    {RequiresPrivilegedAgent, "As the guest OS."},
				ConfigMgmt:     {RequiresPrivilegedAgent, "As the guest OS."},
				UpdateMgmt:     {RequiresPrivilegedAgent, "As the guest OS."},
				RemoteDiag:     {RequiresPrivilegedAgent, "As the guest OS."},
				MDM:            {Unsupported, "Not applicable."},
				RemoteLockWipe: {Unsupported, "Not applicable."},
			}},
		{Key: "raspberry_pi", Name: "Raspberry Pi", UEMStatus: "API enrollment (software key) ",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Supported, "Software key on storage."},
				HardwareKeys:   {RequiresHardware, "Add-on TPM 2.0 module or secure element (e.g. ATECC608) required."},
				Attestation:    {RequiresHardware, "Only with an add-on secure element/TPM; not implemented."},
				Posture:        {Limited, "Self-reported."},
				SoftwareInv:    {RequiresPrivilegedAgent, "Package manager."},
				ConfigMgmt:     {RequiresPrivilegedAgent, "Configuration tooling."},
				UpdateMgmt:     {RequiresPrivilegedAgent, "Package manager."},
				RemoteDiag:     {RequiresPrivilegedAgent, "Separately approved."},
				MDM:            {Unsupported, "Not applicable."},
				RemoteLockWipe: {Unsupported, "Not applicable."},
			}},
		{Key: "embedded", Name: "Embedded / robotics / industrial / HCG hardware", UEMStatus: "future provisioning provider",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Limited, "Factory-provisioned key in a secure element is the intended model."},
				HardwareKeys:   {RequiresHardware, "Secure element (P-256 capable, e.g. ATECC608 / SE050) required."},
				Attestation:    {RequiresHardware, "Manufacturer certificate chains; provisioning ceremony to be designed."},
				Posture:        {Limited, "Firmware version and integrity flags only."},
				SoftwareInv:    {Limited, "Firmware manifest."},
				ConfigMgmt:     {Limited, "Vendor-specific."},
				UpdateMgmt:     {Limited, "Signed firmware updates (separate, governed release process)."},
				RemoteDiag:     {Limited, "Vendor-specific; separately authorized."},
				MDM:            {Unsupported, "Not applicable."},
				RemoteLockWipe: {Unsupported, "Not applicable."},
			}},
		{Key: "microcontroller", Name: "Microcontroller / IoT", UEMStatus: "future provisioning provider",
			Capabilities: map[string]Entry{
				DeviceIdentity: {Limited, "Only with a secure element or protected flash region."},
				HardwareKeys:   {RequiresHardware, "Secure element required."},
				Attestation:    {RequiresHardware, "Manufacturer chain."},
				Posture:        {Limited, "Firmware version only."},
				SoftwareInv:    {Unsupported, "Not applicable."},
				ConfigMgmt:     {Limited, "Vendor-specific."},
				UpdateMgmt:     {Limited, "Signed OTA updates."},
				RemoteDiag:     {Limited, "Vendor-specific."},
				MDM:            {Unsupported, "Not applicable."},
				RemoteLockWipe: {Unsupported, "Not applicable."},
			}},
	}
}

// Known reports whether key is a registered platform.
func Known(key string) bool {
	for _, p := range Registry() {
		if p.Key == key {
			return true
		}
	}
	return false
}
