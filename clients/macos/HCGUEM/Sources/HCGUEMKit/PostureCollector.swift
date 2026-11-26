// Unprivileged, read-only macOS posture checks (hcg.uem.posture/1).
//
// Everything collected here is SELF-REPORTED: the server records it as
// self_reported whatever the client says, and it is never treated as
// independently verified evidence. Only keys on the server allow-list are
// produced. The collector never reads user files, browsing data, messages
// or other personal information, and needs no privileges or helper.
import CryptoKit
import Foundation

public enum PostureStatus {
    public static let pass = "pass", warning = "warning", fail = "fail", info = "info", unknown = "unknown"
}

/// Pure parsers for command output (unit-tested).
public enum PostureParsers {
    /// `/usr/bin/fdesetup status`
    public static func fileVault(_ out: String?) -> (String, String) {
        guard let o = out?.lowercased() else { return (PostureStatus.unknown, "not readable") }
        if o.contains("encryption in progress") || o.contains("decryption in progress") { return (PostureStatus.warning, "conversion in progress") }
        if o.contains("filevault is on") { return (PostureStatus.pass, "FileVault on") }
        if o.contains("filevault is off") { return (PostureStatus.fail, "FileVault off") }
        return (PostureStatus.unknown, "unrecognised output")
    }

    /// `/usr/bin/csrutil status`
    public static func sip(_ out: String?) -> (String, String) {
        guard let o = out?.lowercased(), o.contains("system integrity protection status") else { return (PostureStatus.unknown, "not readable") }
        if o.contains("custom configuration") || o.contains("unknown") { return (PostureStatus.warning, "custom configuration") }
        if o.contains("status: enabled") { return (PostureStatus.pass, "enabled") }
        if o.contains("status: disabled") { return (PostureStatus.fail, "disabled") }
        return (PostureStatus.unknown, "unrecognised output")
    }

    /// `/usr/sbin/spctl --status`
    public static func gatekeeper(_ out: String?) -> (String, String) {
        guard let o = out?.lowercased() else { return (PostureStatus.unknown, "not readable") }
        if o.contains("assessments enabled") { return (PostureStatus.pass, "enabled") }
        if o.contains("assessments disabled") { return (PostureStatus.fail, "disabled") }
        return (PostureStatus.unknown, "unrecognised output")
    }

    /// `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`
    public static func firewall(_ out: String?) -> (String, String) {
        guard let o = out?.lowercased() else { return (PostureStatus.unknown, "not readable") }
        if o.contains("state = 1") || o.contains("state = 2") || o.contains("firewall is enabled") { return (PostureStatus.pass, "enabled") }
        if o.contains("state = 0") || o.contains("firewall is disabled") { return (PostureStatus.warning, "disabled") }
        return (PostureStatus.unknown, "unrecognised output")
    }
}

/// Runs a fixed system command with a timeout. Returns nil on failure.
public enum CommandRunner {
    public static func run(_ path: String, _ args: [String], timeout: TimeInterval = 5) -> String? {
        guard FileManager.default.isExecutableFile(atPath: path) else { return nil }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        p.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        p.standardInput = FileHandle.nullDevice
        do { try p.run() } catch { return nil }
        let done = DispatchSemaphore(value: 0)
        var data = Data()
        DispatchQueue.global().async {
            data = pipe.fileHandleForReading.readDataToEndOfFile()
            done.signal()
        }
        if done.wait(timeout: .now() + timeout) == .timedOut {
            p.terminate()
            return nil
        }
        p.waitUntilExit()
        return String(data: data.prefix(4096), encoding: .utf8)
    }
}

public struct PostureCollector {
    public static let productID = "hcg.uem.client.macos"
    /// Must satisfy the server key pattern (at most five dotted segments).
    public static let appVersionKey = "app.version.hcg-uem-macos"

    public var appVersion: String
    public var run: (String, [String]) -> String?

    public init(appVersion: String = HCGUEMContract.version, run: @escaping (String, [String]) -> String? = { CommandRunner.run($0, $1) }) {
        self.appVersion = appVersion
        self.run = run
    }

    /// Collects observations. Nothing is sent; the caller previews and sends.
    public func collect(deviceId: String, now: Date = Date()) -> PostureReport {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        let version = "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
        var obs: [Observation] = [
            Observation(key: "os.name", value: "macOS", status: PostureStatus.info, observedAt: now),
            Observation(key: "os.version", value: version, status: PostureStatus.info, observedAt: now),
            Observation(key: "os.patch_level", value: version, status: PostureStatus.info, observedAt: now,
                        detail: "reported version; patch currency is not evaluated on the device"),
        ]
        func add(_ key: String, _ r: (String, String)) {
            obs.append(Observation(key: key, value: r.1, status: r.0, observedAt: now))
        }
        add("disk.encryption", PostureParsers.fileVault(run("/usr/bin/fdesetup", ["status"])))
        add("system.integrity_protection", PostureParsers.sip(run("/usr/bin/csrutil", ["status"])))
        add("gatekeeper.enabled", PostureParsers.gatekeeper(run("/usr/sbin/spctl", ["--status"])))
        add("firewall.enabled", PostureParsers.firewall(run("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"])))
        obs.append(Observation(key: "keystore.hardware", value: SecureEnclave.isAvailable ? "secure enclave available" : "no secure enclave",
                               status: SecureEnclave.isAvailable ? PostureStatus.pass : PostureStatus.warning, observedAt: now))
        obs.append(Observation(key: Self.appVersionKey, value: appVersion, status: PostureStatus.info, observedAt: now))
        return PostureReport(schema: HCGUEMContract.postureSchema, deviceId: deviceId, collectedAt: now,
                             collector: Collector(product: Self.productID, version: appVersion, platform: "macos"), observations: obs)
    }
}
